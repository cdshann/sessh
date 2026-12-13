import Darwin
import Foundation
import os
import SesshCore
import SesshSecurity

public enum SSHAgentServerError: Error, LocalizedError, Sendable {
    case socketPathTooLong(Int)
    case directoryCreationFailed(String)
    case socketCreationFailed(Int32)
    case bindFailed(Int32)
    case listenFailed(Int32)

    public var errorDescription: String? {
        switch self {
        case .socketPathTooLong(let length):
            return "Socket path is \(length) bytes; macOS AF_UNIX limit is 103 bytes."
        case .directoryCreationFailed(let reason):
            return "Failed to prepare socket directory: \(reason)"
        case .socketCreationFailed(let err):
            return "socket(AF_UNIX) failed (errno \(err))."
        case .bindFailed(let err):
            return "bind() failed (errno \(err))."
        case .listenFailed(let err):
            return "listen() failed (errno \(err))."
        }
    }
}

/// Hosts an OpenSSH-compatible `AF_UNIX` agent socket that enforces platform binary verification
/// on every accepted connection before delegating signatures to an `SSHIdentityProvider`.
public final class SSHAgentServer: Sendable {
    public let socketURL: URL

    private let identityProvider: any SSHIdentityProvider
    private let peerVerifier: any PeerVerifying
    private let onAuditEvent: @Sendable (AuditEvent) -> Void

    private let acceptQueue = DispatchQueue(label: "sessh.agent.accept", qos: .userInitiated)
    private let ioQueue = DispatchQueue(label: "sessh.agent.io", qos: .userInitiated, attributes: .concurrent)
    private let logger = Logger(subsystem: "com.sessh.app", category: "agent")

    private struct State {
        var policy: AgentPolicy
        var listenFD: Int32 = -1
        var acceptSource: DispatchSourceRead?
    }

    private let state: OSAllocatedUnfairLock<State>

    public static func defaultSocketURL() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return appSupport
            .appendingPathComponent("sessh", isDirectory: true)
            .appendingPathComponent("agent.sock", isDirectory: false)
    }

    public init(
        socketURL: URL = SSHAgentServer.defaultSocketURL(),
        identityProvider: any SSHIdentityProvider,
        peerVerifier: any PeerVerifying = PlatformSSHPeerVerifier(allowSSHAddList: true),
        policy: AgentPolicy = AgentPolicy(),
        onAuditEvent: @escaping @Sendable (AuditEvent) -> Void = { _ in }
    ) {
        self.socketURL = socketURL
        self.identityProvider = identityProvider
        self.peerVerifier = peerVerifier
        self.onAuditEvent = onAuditEvent
        self.state = OSAllocatedUnfairLock(initialState: State(policy: policy))
    }

    deinit {
        stop()
    }

    public var isRunning: Bool {
        state.withLock { $0.listenFD >= 0 }
    }

    public var policy: AgentPolicy {
        get { state.withLock { $0.policy } }
        set { state.withLock { $0.policy = newValue } }
    }

    public func start() throws {
        if isRunning { return }

        let path = socketURL.path
        let pathUTF8 = Array(path.utf8)
        let maxSunPath = MemoryLayout.size(ofValue: sockaddr_un().sun_path) - 1
        guard pathUTF8.count <= maxSunPath else {
            throw SSHAgentServerError.socketPathTooLong(pathUTF8.count)
        }

        try prepareSocketDirectory()

        // Remove any stale socket left behind by an unclean exit.
        _ = unlink(path)

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw SSHAgentServerError.socketCreationFailed(errno)
        }

        var addr = sockaddr_un()
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { dest in
            dest.initializeMemory(as: UInt8.self, repeating: 0)
            for (index, byte) in pathUTF8.enumerated() {
                dest[index] = byte
            }
        }

        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindResult == 0 else {
            let err = errno
            close(fd)
            throw SSHAgentServerError.bindFailed(err)
        }

        // Restrict socket file strictly to the current user.
        _ = chmod(path, 0o600)

        guard listen(fd, 16) == 0 else {
            let err = errno
            close(fd)
            _ = unlink(path)
            throw SSHAgentServerError.listenFailed(err)
        }

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: acceptQueue)
        source.setEventHandler { [weak self] in
            self?.acceptPendingConnection(listenFD: fd)
        }
        source.setCancelHandler {
            close(fd)
        }

        state.withLock {
            $0.listenFD = fd
            $0.acceptSource = source
        }

        source.resume()
        emit(AuditEvent(kind: .serverStarted, detail: "Listening on \(path)"))
    }

    public func stop() {
        let sourceToCancel: DispatchSourceRead? = state.withLock {
            let source = $0.acceptSource
            $0.acceptSource = nil
            $0.listenFD = -1
            return source
        }

        guard let sourceToCancel else { return }
        sourceToCancel.cancel()
        _ = unlink(socketURL.path)
        emit(AuditEvent(kind: .serverStopped, detail: "Stopped listening on \(socketURL.path)"))
    }

    // MARK: - Connection Handling

    private func acceptPendingConnection(listenFD: Int32) {
        let clientFD = accept(listenFD, nil, nil)
        guard clientFD >= 0 else { return }

        // Prevent SIGPIPE if a client closes early while we write a response.
        var noSigPipe: Int32 = 1
        _ = setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        let peer: VerifiedPeer
        do {
            peer = try peerVerifier.verify(socketFD: clientFD)
        } catch {
            close(clientFD)
            emit(AuditEvent(kind: .peerRejected, detail: error.localizedDescription))
            return
        }

        let currentPolicy = policy
        if peer.role == .sshAdd && !currentPolicy.allowSSHAddList {
            close(clientFD)
            emit(
                AuditEvent(
                    kind: .peerRejected,
                    peer: "\(peer.identifier) (pid \(peer.pid))",
                    detail: "Blocked ssh-add by policy"
                )
            )
            return
        }

        Task.detached { [weak self] in
            guard let self else {
                close(clientFD)
                return
            }
            await self.serveConnection(clientFD: clientFD, peer: peer)
        }
    }

    private func serveConnection(clientFD: Int32, peer: VerifiedPeer) async {
        defer { close(clientFD) }

        var isForwardedSession = false
        let peerLabel = "\(peer.identifier) (pid \(peer.pid))"

        while let payload = await readFrame(from: clientFD) {
            let response: SSHAgentResponse
            do {
                let request = try SSHAgentProtocol.parseRequest(payload: payload)
                response = await handleRequest(
                    request,
                    peer: peer,
                    peerLabel: peerLabel,
                    isForwardedSession: &isForwardedSession
                )
            } catch {
                let msgType = payload.first.map(String.init) ?? "empty"
                emit(
                    AuditEvent(
                        kind: .signDenied,
                        peer: peerLabel,
                        detail: "Malformed agent request (type=\(msgType)): \(error)"
                    )
                )
                response = .failure
            }

            let frame = response.encodeFrame()
            let wrote = await writeAll(frame, to: clientFD)
            if !wrote { break }
        }
    }

    private func handleRequest(
        _ request: SSHAgentRequest,
        peer: VerifiedPeer,
        peerLabel: String,
        isForwardedSession: inout Bool
    ) async -> SSHAgentResponse {
        let currentPolicy = policy

        switch request {
        case .requestIdentities:
            do {
                let identities = try await identityProvider.listIdentities()
                emit(
                    AuditEvent(
                        kind: .identitiesListed,
                        peer: peerLabel,
                        detail: "Returned \(identities.count) key(s)"
                    )
                )
                return .identities(identities.map(\.publicKey))
            } catch {
                emit(
                    AuditEvent(
                        kind: .signDenied,
                        peer: peerLabel,
                        detail: "Failed to list keys: \(error.localizedDescription)"
                    )
                )
                return .failure
            }

        case .sessionBind(let bind):
            guard peer.role.canSign else {
                emit(AuditEvent(kind: .signDenied, peer: peerLabel, detail: "session-bind denied for non-ssh peer"))
                return .failure
            }

            if bind.isForwarding {
                isForwardedSession = true
                if currentPolicy.blockAgentForwarding {
                    emit(
                        AuditEvent(
                            kind: .signDenied,
                            peer: peerLabel,
                            detail: "Blocked forwarded SSH agent session (ssh -A)"
                        )
                    )
                    return .failure
                }
            }

            emit(
                AuditEvent(
                    kind: .sessionBound,
                    peer: peerLabel,
                    detail: bind.isForwarding ? "Bound forwarded session" : "Bound direct SSH session"
                )
            )
            return .success

        case .signRequest(let keyBlob, let data, _):
            guard peer.role.canSign else {
                emit(
                    AuditEvent(
                        kind: .signDenied,
                        peer: peerLabel,
                        detail: "Denied SIGN_REQUEST from read-only peer (\(peer.role.rawValue))"
                    )
                )
                return .failure
            }

            if isForwardedSession && currentPolicy.blockAgentForwarding {
                emit(
                    AuditEvent(
                        kind: .signDenied,
                        peer: peerLabel,
                        detail: "Denied SIGN_REQUEST on forwarded session (ssh -A)"
                    )
                )
                return .failure
            }

            let parsedAuth = AuthRequestInspector.parse(data)
            if currentPolicy.requireUserAuthPayload {
                guard let parsedAuth, parsedAuth.publicKeyBlob == keyBlob else {
                    let reason = parsedAuth == nil
                        ? "payload is not a valid P-384 SSH userauth request (\(data.count)B)"
                        : "userauth public key blob does not match signing key"
                    emit(
                        AuditEvent(
                            kind: .signDenied,
                            peer: peerLabel,
                            detail: "Denied SIGN_REQUEST: \(reason)"
                        )
                    )
                    return .failure
                }
            }

            do {
                let context = SigningRequestContext(peer: peer, userAuth: parsedAuth)
                let signatureBlob = try await identityProvider.sign(
                    publicKeyBlob: keyBlob,
                    data: data,
                    context: context
                )
                let userDetail = parsedAuth.map { "for user '\($0.username)'" } ?? "(raw payload)"
                emit(
                    AuditEvent(
                        kind: .signAllowed,
                        peer: peerLabel,
                        detail: "Signed SSH authentication \(userDetail)"
                    )
                )
                return .signResponse(signatureBlob: signatureBlob)
            } catch {
                emit(
                    AuditEvent(
                        kind: .signDenied,
                        peer: peerLabel,
                        detail: "Signing failed: \(error.localizedDescription)"
                    )
                )
                return .failure
            }

        case .unsupportedExtension:
            return .extensionFailure

        case .unsupported:
            return .failure
        }
    }

    // MARK: - Socket Directory & Blocking Frame I/O (offloaded to ioQueue)

    private func prepareSocketDirectory() throws {
        let dirURL = socketURL.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(
                at: dirURL,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            try FileManager.default.setAttributes(
                [.posixPermissions: 0o700],
                ofItemAtPath: dirURL.path
            )
        } catch {
            throw SSHAgentServerError.directoryCreationFailed(error.localizedDescription)
        }
    }

    private func readFrame(from fd: Int32) async -> Data? {
        await withCheckedContinuation { continuation in
            ioQueue.async {
                guard let header = Self.readExact(4, from: fd) else {
                    continuation.resume(returning: nil)
                    return
                }
                let length =
                    (UInt32(header[0]) << 24) |
                    (UInt32(header[1]) << 16) |
                    (UInt32(header[2]) << 8) |
                    UInt32(header[3])

                guard length > 0, length <= SSHAgentProtocol.maxFrameLength else {
                    continuation.resume(returning: nil)
                    return
                }
                let payload = Self.readExact(Int(length), from: fd)
                continuation.resume(returning: payload)
            }
        }
    }

    private func writeAll(_ data: Data, to fd: Int32) async -> Bool {
        await withCheckedContinuation { continuation in
            ioQueue.async {
                let ok = data.withUnsafeBytes { rawBuffer -> Bool in
                    guard let base = rawBuffer.baseAddress else { return true }
                    var written = 0
                    while written < rawBuffer.count {
                        let n = Darwin.write(fd, base.advanced(by: written), rawBuffer.count - written)
                        if n > 0 {
                            written += n
                        } else if n < 0 && errno == EINTR {
                            continue
                        } else {
                            return false
                        }
                    }
                    return true
                }
                continuation.resume(returning: ok)
            }
        }
    }

    private static func readExact(_ count: Int, from fd: Int32) -> Data? {
        var buffer = Data(count: count)
        let success = buffer.withUnsafeMutableBytes { rawBuffer -> Bool in
            guard let base = rawBuffer.baseAddress else { return false }
            var total = 0
            while total < count {
                let n = Darwin.read(fd, base.advanced(by: total), count - total)
                if n > 0 {
                    total += n
                } else if n == 0 {
                    return false
                } else if errno == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
        return success ? buffer : nil
    }

    private func emit(_ event: AuditEvent) {
        let peerText = event.peer ?? "-"
        logger.notice("[\(event.kind.rawValue, privacy: .public)] peer=\(peerText, privacy: .public) \(event.detail, privacy: .public)")
        onAuditEvent(event)
    }
}
