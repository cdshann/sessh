import Foundation
import Security
import SesshCore

/// Hardware access-control policy baked into a Secure Enclave key at creation time.
public enum KeyProtectionPolicy: String, Sendable, CaseIterable, Identifiable {
    /// Requires Touch ID, Apple Watch, or macOS login password on every sign operation.
    case userPresence = "user-presence"
    /// Requires Touch ID (invalidated if enrolled biometrics change).
    case biometryCurrentSet = "biometry-current-set"
    /// Usable whenever the Mac is unlocked (no per-sign biometric prompt).
    case deviceUnlocked = "device-unlocked"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .userPresence:
            return "Touch ID or Password"
        case .biometryCurrentSet:
            return "Touch ID Only (Current Set)"
        case .deviceUnlocked:
            return "When Mac Unlocked (No Prompt)"
        }
    }

    public var secAccessControlFlags: SecAccessControlCreateFlags {
        switch self {
        case .userPresence:
            return [.privateKeyUsage, .userPresence]
        case .biometryCurrentSet:
            return [.privateKeyUsage, .biometryCurrentSet]
        case .deviceUnlocked:
            return [.privateKeyUsage]
        }
    }
}

/// Context passed to an identity provider for Touch ID prompts and auditing.
public struct SigningRequestContext: Sendable {
    public let peer: VerifiedPeer
    public let userAuth: SSHUserAuthRequest?

    public init(peer: VerifiedPeer, userAuth: SSHUserAuthRequest?) {
        self.peer = peer
        self.userAuth = userAuth
    }

    public var promptReason: String {
        if let userAuth {
            return "Authenticate SSH session as '\(userAuth.username)' via /usr/bin/ssh"
        }
        return "Sign SSH authentication challenge via /usr/bin/ssh"
    }
}

/// Metadata describing an SSH key exposed by an `SSHIdentityProvider`.
public struct SSHIdentityDescriptor: Sendable, Equatable, Identifiable {
    public let id: String
    public let publicKey: SSHPublicKey
    public let protection: KeyProtectionPolicy
    public let source: String

    public init(
        id: String,
        publicKey: SSHPublicKey,
        protection: KeyProtectionPolicy,
        source: String
    ) {
        self.id = id
        self.publicKey = publicKey
        self.protection = protection
        self.source = source
    }
}

/// Abstraction over SSH signing identities.
/// Phase 1 uses `LocalSecureEnclaveProvider`; future ManagedApp integration drops in a
/// `ManagedAppIdentityProvider` backed by `ManagedAppIdentitiesProvider` (`SecIdentity` -> `SecKey`).
public protocol SSHIdentityProvider: Sendable {
    func listIdentities() async throws -> [SSHIdentityDescriptor]
    /// Signs `data` with the key matching `publicKeyBlob` and returns an OpenSSH-encoded signature blob.
    func sign(publicKeyBlob: Data, data: Data, context: SigningRequestContext) async throws -> Data
}
