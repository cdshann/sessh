import Darwin
import Darwin.bsm.libbsm
import Foundation
import Security

/// The verified identity role of a process connected to the SSH agent socket.
public enum PeerRole: String, Sendable, Equatable {
    /// macOS platform `/usr/bin/ssh` (`com.apple.ssh`): allowed to list keys, bind sessions, and sign.
    case sshClient = "ssh"
    /// macOS platform `/usr/bin/ssh-add` (`com.apple.ssh-add`): read-only public key listing only.
    case sshAdd = "ssh-add"

    public var canSign: Bool {
        self == .sshClient
    }
}

public struct VerifiedPeer: Sendable, Equatable {
    public let role: PeerRole
    public let identifier: String
    public let pid: pid_t
    public let euid: uid_t

    public init(role: PeerRole, identifier: String, pid: pid_t, euid: uid_t) {
        self.role = role
        self.identifier = identifier
        self.pid = pid
        self.euid = euid
    }
}

public enum PeerVerificationError: Error, LocalizedError, Sendable, Equatable {
    case missingAuditToken(Int32)
    case userMismatch(expected: uid_t, actual: uid_t)
    case codeResolutionFailed(OSStatus)
    case signingInfoFailed(OSStatus)
    case invalidDynamicStatus(UInt32)
    case disallowedPeer(identifier: String?, pid: pid_t)
    case invalidRequirement(OSStatus)

    public var errorDescription: String? {
        switch self {
        case .missingAuditToken(let err):
            return "Failed to read peer audit token (errno \(err))."
        case .userMismatch(let expected, let actual):
            return "Peer UID \(actual) does not match current user \(expected)."
        case .codeResolutionFailed(let status):
            return "Failed to resolve peer SecCode (OSStatus \(status))."
        case .signingInfoFailed(let status):
            return "Failed to inspect peer signing status (OSStatus \(status))."
        case .invalidDynamicStatus(let status):
            return "Peer dynamic code-signing flags failed validation (0x\(String(status, radix: 16)))."
        case .disallowedPeer(let identifier, let pid):
            let name = identifier ?? "unsigned/unknown"
            return "Rejected non-platform SSH peer '\(name)' (pid \(pid))."
        case .invalidRequirement(let status):
            return "Failed to compile Apple code requirement (OSStatus \(status))."
        }
    }
}

public protocol PeerVerifying: Sendable {
    func verify(socketFD: Int32) throws -> VerifiedPeer
}

/// Verifies that an incoming `AF_UNIX` peer is an untampered Apple platform `ssh` (or optionally `ssh-add`)
/// binary running as the current user, using `LOCAL_PEERTOKEN` (`audit_token_t`) + `Security.framework`.
public struct PlatformSSHPeerVerifier: PeerVerifying {
    public static let sshRequirementString = #"identifier "com.apple.ssh" and anchor apple"#
    public static let sshAddRequirementString = #"identifier "com.apple.ssh-add" and anchor apple"#

    private let allowSSHAddList: Bool

    public init(allowSSHAddList: Bool = true) {
        self.allowSSHAddList = allowSSHAddList
    }

    public func verify(socketFD: Int32) throws -> VerifiedPeer {
        // 1. Read the kernel-attested audit_token_t (immune to PID reuse races).
        var auditToken = audit_token_t()
        var tokenLength = socklen_t(MemoryLayout<audit_token_t>.size)
        let rc = getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERTOKEN, &auditToken, &tokenLength)
        guard rc == 0, tokenLength == socklen_t(MemoryLayout<audit_token_t>.size) else {
            throw PeerVerificationError.missingAuditToken(errno)
        }

        let peerEUID = audit_token_to_euid(auditToken)
        let peerPID = audit_token_to_pid(auditToken)
        let currentEUID = geteuid()
        guard peerEUID == currentEUID else {
            throw PeerVerificationError.userMismatch(expected: currentEUID, actual: peerEUID)
        }

        // 2. Resolve the running process's live SecCode object from the audit token.
        let tokenData = withUnsafeBytes(of: &auditToken) { Data($0) }
        let attributes: [CFString: Any] = [kSecGuestAttributeAudit: tokenData]
        var guestCodeRef: SecCode?
        let copyStatus = SecCodeCopyGuestWithAttributes(
            nil,
            attributes as CFDictionary,
            [],
            &guestCodeRef
        )
        guard copyStatus == errSecSuccess, let guestCode = guestCodeRef else {
            throw PeerVerificationError.codeResolutionFailed(copyStatus)
        }

        // 3. Validate the process against Apple's exact designated requirements before trusting metadata.
        let matchedRole: PeerRole
        let matchedIdentifier: String
        if try matchesRequirement(Self.sshRequirementString, code: guestCode) {
            matchedRole = .sshClient
            matchedIdentifier = "com.apple.ssh"
        } else if allowSSHAddList, try matchesRequirement(Self.sshAddRequirementString, code: guestCode) {
            matchedRole = .sshAdd
            matchedIdentifier = "com.apple.ssh-add"
        } else {
            let bestEffortID = bestEffortSigningIdentifier(for: guestCode)
            throw PeerVerificationError.disallowedPeer(identifier: bestEffortID, pid: peerPID)
        }

        // 4. Verify live kernel dynamic code-signing status flags.
        // Security.framework's header types SecCodeCopySigningInformation as SecStaticCodeRef, while
        // documenting that kSecCSDynamicInformation requires passing the live SecCodeRef.
        var infoRef: CFDictionary?
        let infoStatus = SecCodeCopySigningInformation(
            unsafeBitCast(guestCode, to: SecStaticCode.self),
            SecCSFlags(rawValue: kSecCSDynamicInformation),
            &infoRef
        )
        guard infoStatus == errSecSuccess, let info = infoRef as? [CFString: Any] else {
            throw PeerVerificationError.signingInfoFailed(infoStatus)
        }

        guard let rawStatus = (info[kSecCodeInfoStatus] as? NSNumber)?.uint32Value else {
            throw PeerVerificationError.invalidDynamicStatus(0)
        }

        let dynamicStatus = SecCodeStatus(rawValue: rawStatus)
        guard
            dynamicStatus.contains(.valid),
            dynamicStatus.contains(.platform),
            !dynamicStatus.contains(.debugged)
        else {
            throw PeerVerificationError.invalidDynamicStatus(rawStatus)
        }

        return VerifiedPeer(
            role: matchedRole,
            identifier: matchedIdentifier,
            pid: peerPID,
            euid: peerEUID
        )
    }

    private func matchesRequirement(_ requirementString: String, code: SecCode) throws -> Bool {
        var requirementRef: SecRequirement?
        let createStatus = SecRequirementCreateWithString(
            requirementString as CFString,
            [],
            &requirementRef
        )
        guard createStatus == errSecSuccess, let requirement = requirementRef else {
            throw PeerVerificationError.invalidRequirement(createStatus)
        }

        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    private func bestEffortSigningIdentifier(for code: SecCode) -> String? {
        var infoRef: CFDictionary?
        let status = SecCodeCopySigningInformation(
            unsafeBitCast(code, to: SecStaticCode.self),
            [],
            &infoRef
        )
        guard status == errSecSuccess, let info = infoRef as? [CFString: Any] else {
            return nil
        }
        return info[kSecCodeInfoIdentifier] as? String
    }
}
