import CryptoKit
import Darwin
import Foundation
import os
import Testing
@testable import SesshAgent
@testable import SesshCore
@testable import SesshSecurity

private final class MockIdentityProvider: SSHIdentityProvider, Sendable {
    let privateKey: P384.Signing.PrivateKey
    let descriptor: SSHIdentityDescriptor

    init() throws {
        self.privateKey = P384.Signing.PrivateKey()
        let pubKey = try SSHKeyFormat.makeECDSAP384PublicKey(
            x963Representation: privateKey.publicKey.x963Representation,
            comment: "mock@test"
        )
        self.descriptor = SSHIdentityDescriptor(
            id: pubKey.sha256Fingerprint,
            publicKey: pubKey,
            protection: .deviceUnlocked,
            source: "Mock"
        )
    }

    func listIdentities() async throws -> [SSHIdentityDescriptor] {
        [descriptor]
    }

    func sign(publicKeyBlob: Data, data: Data, context: SigningRequestContext) async throws -> Data {
        guard publicKeyBlob == descriptor.publicKey.wireBlob else {
            throw SecureEnclaveProviderError.keyNotFound
        }
        let der = try privateKey.signature(for: data).derRepresentation
        return try SSHKeyFormat.encodeECDSAP384Signature(derSignature: der)
    }
}

private struct FixedPeerVerifier: PeerVerifying {
    let role: PeerRole

    func verify(socketFD: Int32) throws -> VerifiedPeer {
        VerifiedPeer(
            role: role,
            identifier: role == .sshClient ? "com.apple.ssh" : "com.apple.ssh-add",
            pid: getpid(),
            euid: geteuid()
        )
    }
}

@Suite("SesshAgent")
struct SesshAgentTests {
    @Test("Real PlatformSSHPeerVerifier rejects non-platform test process")
    func realPeerVerifierRejectsTestProcess() throws {
        let provider = try MockIdentityProvider()
        let socketURL = makeTempSocketURL()
        let events = OSAllocatedUnfairLock<[AuditEvent]>(initialState: [])

        let server = SSHAgentServer(
            socketURL: socketURL,
            identityProvider: provider,
            peerVerifier: PlatformSSHPeerVerifier(allowSSHAddList: true),
            onAuditEvent: { event in events.withLock { $0.append(event) } }
        )
        try server.start()
        defer { server.stop() }

        let clientFD = try connectUnixSocket(socketURL)
        defer { close(clientFD) }

        // Server should close the socket immediately upon failing peer verification.
        var req = SSHWireWriter()
        req.writeByte(SSHAgentMessageType.requestIdentities)
        _ = sendFrame(req.data, to: clientFD)
        let response = readFrame(from: clientFD)
        #expect(response == nil)

        // Wait briefly for audit callback to be delivered.
        usleep(50_000)
        let recorded = events.withLock { $0 }
        #expect(recorded.contains { $0.kind == .peerRejected })
    }

    @Test("ssh-add role can list identities but is denied signing")
    func sshAddIsReadOnly() throws {
        let provider = try MockIdentityProvider()
        let socketURL = makeTempSocketURL()

        let server = SSHAgentServer(
            socketURL: socketURL,
            identityProvider: provider,
            peerVerifier: FixedPeerVerifier(role: .sshAdd)
        )
        try server.start()
        defer { server.stop() }

        let clientFD = try connectUnixSocket(socketURL)
        defer { close(clientFD) }

        // 1. REQUEST_IDENTITIES succeeds.
        var listReq = SSHWireWriter()
        listReq.writeByte(SSHAgentMessageType.requestIdentities)
        #expect(sendFrame(listReq.data, to: clientFD))
        let listReply = try #require(readFrame(from: clientFD))
        var reader = SSHWireReader(data: listReply)
        #expect(try reader.readByte() == SSHAgentMessageType.identitiesAnswer)
        #expect(try reader.readUInt32() == 1)

        // 2. SIGN_REQUEST is denied for ssh-add.
        let signPayload = makeUserAuthPayload(publicKey: provider.descriptor.publicKey)
        var signReq = SSHWireWriter()
        signReq.writeByte(SSHAgentMessageType.signRequest)
        signReq.writeData(provider.descriptor.publicKey.wireBlob)
        signReq.writeData(signPayload)
        signReq.writeUInt32(0)

        #expect(sendFrame(signReq.data, to: clientFD))
        let signReply = try #require(readFrame(from: clientFD))
        #expect(signReply == Data([SSHAgentMessageType.failure]))
    }

    @Test("ssh role signs valid userauth requests and blocks forwarded sessions")
    func sshSignsDirectAndBlocksForwarded() throws {
        let provider = try MockIdentityProvider()
        let socketURL = makeTempSocketURL()

        let server = SSHAgentServer(
            socketURL: socketURL,
            identityProvider: provider,
            peerVerifier: FixedPeerVerifier(role: .sshClient),
            policy: AgentPolicy(allowSSHAddList: true, blockAgentForwarding: true, requireUserAuthPayload: true)
        )
        try server.start()
        defer { server.stop() }

        let clientFD = try connectUnixSocket(socketURL)
        defer { close(clientFD) }

        let pubKey = provider.descriptor.publicKey
        let authPayload = makeUserAuthPayload(publicKey: pubKey)

        // 1. Direct SSH userauth request succeeds.
        var signReq = SSHWireWriter()
        signReq.writeByte(SSHAgentMessageType.signRequest)
        signReq.writeData(pubKey.wireBlob)
        signReq.writeData(authPayload)
        signReq.writeUInt32(0)
        #expect(sendFrame(signReq.data, to: clientFD))

        let signReply = try #require(readFrame(from: clientFD))
        var replyReader = SSHWireReader(data: signReply)
        #expect(try replyReader.readByte() == SSHAgentMessageType.signResponse)
        let sigBlob = try replyReader.readData()
        #expect(!sigBlob.isEmpty)

        // 2. Arbitrary non-userauth payload is denied.
        var rawSignReq = SSHWireWriter()
        rawSignReq.writeByte(SSHAgentMessageType.signRequest)
        rawSignReq.writeData(pubKey.wireBlob)
        rawSignReq.writeData(Data("not-an-ssh-auth-request".utf8))
        rawSignReq.writeUInt32(0)
        #expect(sendFrame(rawSignReq.data, to: clientFD))
        #expect(readFrame(from: clientFD) == Data([SSHAgentMessageType.failure]))

        // 3. Forwarded session-bind is rejected and subsequent signing on this connection is blocked.
        var bindReq = SSHWireWriter()
        bindReq.writeByte(SSHAgentMessageType.extensionRequest)
        bindReq.writeString(SSHAgentProtocol.sessionBindExtensionName)
        bindReq.writeData(Data("hostkey".utf8))
        bindReq.writeData(Data("session".utf8))
        bindReq.writeData(Data("sig".utf8))
        bindReq.writeBool(true) // is_forwarding = true
        #expect(sendFrame(bindReq.data, to: clientFD))
        #expect(readFrame(from: clientFD) == Data([SSHAgentMessageType.failure]))

        // Subsequent sign on the same connection is now blocked too.
        #expect(sendFrame(signReq.data, to: clientFD))
        #expect(readFrame(from: clientFD) == Data([SSHAgentMessageType.failure]))
    }

    @Test("Real /usr/bin/ssh-add passes PlatformSSHPeerVerifier for -L and is denied for -T")
    func realPlatformSSHAddEndToEnd() throws {
        let provider = try MockIdentityProvider()
        let socketURL = makeTempSocketURL()

        let server = SSHAgentServer(
            socketURL: socketURL,
            identityProvider: provider,
            peerVerifier: PlatformSSHPeerVerifier(allowSSHAddList: true)
        )
        try server.start()
        defer { server.stop() }

        // 1. /usr/bin/ssh-add -L must succeed and output our exact OpenSSH public key line.
        let listResult = try runProcess(
            "/usr/bin/ssh-add",
            arguments: ["-L"],
            environment: ["SSH_AUTH_SOCK": socketURL.path]
        )
        #expect(listResult.exitCode == 0, "ssh-add -L failed: \(listResult.stderr)")
        #expect(listResult.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == provider.descriptor.publicKey.authorizedKeysLine)

        // 2. /usr/bin/ssh-add -T <pubkey-file> triggers SIGN_REQUEST and must be denied.
        let pubFile = socketURL.deletingLastPathComponent().appendingPathComponent("test.pub")
        try (provider.descriptor.publicKey.authorizedKeysLine + "\n").write(to: pubFile, atomically: true, encoding: .utf8)
        let testSignResult = try runProcess(
            "/usr/bin/ssh-add",
            arguments: ["-T", pubFile.path],
            environment: ["SSH_AUTH_SOCK": socketURL.path]
        )
        #expect(testSignResult.exitCode != 0)
    }

    // MARK: - Socket Test Helpers

    private func runProcess(
        _ executablePath: String,
        arguments: [String],
        environment: [String: String]
    ) throws -> (exitCode: Int32, stdout: String, stderr: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executablePath)
        process.arguments = arguments
        process.environment = environment

        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe

        try process.run()
        process.waitUntilExit()

        let stdout = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        let stderr = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        return (process.terminationStatus, stdout, stderr)
    }

    private func makeTempSocketURL() -> URL {
        URL(fileURLWithPath: "/tmp")
            .appendingPathComponent("sessh-test-\(UUID().uuidString.prefix(8))", isDirectory: true)
            .appendingPathComponent("a.sock")
    }

    private func makeUserAuthPayload(publicKey: SSHPublicKey) -> Data {
        var writer = SSHWireWriter()
        writer.writeData(Data(repeating: 0x42, count: 32))
        writer.writeByte(50)
        writer.writeString("cds")
        writer.writeString("ssh-connection")
        writer.writeString("publickey")
        writer.writeBool(true)
        writer.writeString(publicKey.algorithm)
        writer.writeData(publicKey.wireBlob)
        return writer.data
    }

    private func connectUnixSocket(_ url: URL) throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(fd >= 0)
        var addr = sockaddr_un()
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathUTF8 = Array(url.path.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { dest in
            dest.initializeMemory(as: UInt8.self, repeating: 0)
            for (i, byte) in pathUTF8.enumerated() {
                dest[i] = byte
            }
        }
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        let connectErrno = errno
        #expect(rc == 0, "connect(\(url.path)) failed with errno \(connectErrno)")
        return fd
    }

    private func sendFrame(_ payload: Data, to fd: Int32) -> Bool {
        var writer = SSHWireWriter(capacity: payload.count + 4)
        writer.writeData(payload)
        let bytes = writer.data
        return bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return true }
            return Darwin.write(fd, base, raw.count) == raw.count
        }
    }

    private func readFrame(from fd: Int32) -> Data? {
        var header = Data(count: 4)
        let headerRead = header.withUnsafeMutableBytes { raw in
            Darwin.read(fd, raw.baseAddress!, 4)
        }
        guard headerRead == 4 else { return nil }
        let len =
            (UInt32(header[0]) << 24) |
            (UInt32(header[1]) << 16) |
            (UInt32(header[2]) << 8) |
            UInt32(header[3])
        var payload = Data(count: Int(len))
        let bodyRead = payload.withUnsafeMutableBytes { raw in
            Darwin.read(fd, raw.baseAddress!, Int(len))
        }
        guard bodyRead == Int(len) else { return nil }
        return payload
    }
}
