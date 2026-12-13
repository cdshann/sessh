import CryptoKit
import Foundation
import LocalAuthentication
import Security
import SesshCore

public enum SecureEnclaveProviderError: Error, LocalizedError, Sendable {
    case secureEnclaveUnavailable
    case accessControlCreationFailed(String)
    case keyGenerationFailed(String)
    case publicKeyExportFailed(String)
    case keychainQueryFailed(OSStatus)
    case keyNotFound
    case signingFailed(String)
    case userCanceled

    public var errorDescription: String? {
        switch self {
        case .secureEnclaveUnavailable:
            return "Secure Enclave is not available on this Mac."
        case .accessControlCreationFailed(let detail):
            return "Failed to configure Secure Enclave access control: \(detail)"
        case .keyGenerationFailed(let detail):
            return "Failed to generate Secure Enclave key: \(detail)"
        case .publicKeyExportFailed(let detail):
            return "Failed to export public key: \(detail)"
        case .keychainQueryFailed(let status):
            return "Data Protection Keychain error (OSStatus \(status))."
        case .keyNotFound:
            return "No matching Secure Enclave SSH key was found."
        case .signingFailed(let detail):
            return "Secure Enclave signing failed: \(detail)"
        case .userCanceled:
            return "User canceled Touch ID / authentication prompt."
        }
    }
}

/// Manages a hardware-backed ECDSA P-384 SSH key in the macOS Secure Enclave and Data Protection Keychain.
public final class LocalSecureEnclaveProvider: SSHIdentityProvider, Sendable {
    private static let tagPrefix = "sessh.se.p384.v1."
    private static let keySizeInBits = 384
    private let signingQueue = DispatchQueue(label: "sessh.secure-enclave.signing", qos: .userInitiated)

    public init() {}

    public static var isHardwareAvailable: Bool {
        SecureEnclave.isAvailable
    }

    /// Generates a new Secure Enclave P-384 key, replacing any previous key managed by this provider.
    public func generateKey(
        protection: KeyProtectionPolicy = .userPresence,
        comment: String? = nil
    ) async throws -> SSHIdentityDescriptor {
        guard Self.isHardwareAvailable else {
            throw SecureEnclaveProviderError.secureEnclaveUnavailable
        }

        let resolvedComment = comment ?? defaultComment()
        return try await runOnSigningQueue {
            try self.deleteAllManagedKeysSync()

            var accessError: Unmanaged<CFError>?
            guard let accessControl = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                protection.secAccessControlFlags,
                &accessError
            ) else {
                let detail = accessError?.takeRetainedValue().localizedDescription ?? "unknown"
                throw SecureEnclaveProviderError.accessControlCreationFailed(detail)
            }

            let tag = Self.tagData(for: protection)
            let privateKeyAttrs: [String: Any] = [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
                kSecAttrLabel as String: resolvedComment,
                kSecAttrAccessControl as String: accessControl,
            ]
            let attributes: [String: Any] = [
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeySizeInBits as String: Self.keySizeInBits,
                kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
                kSecUseDataProtectionKeychain as String: true,
                kSecPrivateKeyAttrs as String: privateKeyAttrs,
            ]

            var keyError: Unmanaged<CFError>?
            guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &keyError) else {
                let detail = keyError?.takeRetainedValue().localizedDescription ?? "unknown"
                throw SecureEnclaveProviderError.keyGenerationFailed(detail)
            }

            return try self.makeDescriptor(
                privateKey: privateKey,
                protection: protection,
                comment: resolvedComment
            )
        }
    }

    /// Deletes all Secure Enclave keys managed by this provider from the Data Protection Keychain.
    public func deleteKeys() async throws {
        try await runOnSigningQueue {
            try self.deleteAllManagedKeysSync()
        }
    }

    public func listIdentities() async throws -> [SSHIdentityDescriptor] {
        try await runOnSigningQueue {
            let noUIContext = LAContext()
            noUIContext.interactionNotAllowed = true
            return try self.loadAllManagedKeysSync(authContext: noUIContext).map(\.descriptor)
        }
    }

    public func sign(
        publicKeyBlob: Data,
        data: Data,
        context: SigningRequestContext
    ) async throws -> Data {
        try await runOnSigningQueue {
            // Locate which managed key matches the requested public key without prompting.
            let noUIContext = LAContext()
            noUIContext.interactionNotAllowed = true
            let keys = try self.loadAllManagedKeysSync(authContext: noUIContext)
            guard let match = keys.first(where: { $0.descriptor.publicKey.wireBlob == publicKeyBlob }) else {
                throw SecureEnclaveProviderError.keyNotFound
            }

            // Re-fetch a single SecKeyRef with an interactive LAContext bound for signing.
            let laContext = LAContext()
            laContext.localizedReason = context.promptReason
            let signingKey = try self.loadSingleKeyRefSync(
                policy: match.descriptor.protection,
                authContext: laContext
            )

            var signError: Unmanaged<CFError>?
            guard let derSignature = SecKeyCreateSignature(
                signingKey,
                .ecdsaSignatureMessageX962SHA384,
                data as CFData,
                &signError
            ) as Data? else {
                if let cfError = signError?.takeRetainedValue() {
                    let nsError = cfError as Error as NSError
                    if nsError.code == Int(errSecUserCanceled) || nsError.code == LAError.userCancel.rawValue {
                        throw SecureEnclaveProviderError.userCanceled
                    }
                    throw SecureEnclaveProviderError.signingFailed(
                        "\(nsError.domain) (\(nsError.code)): \(nsError.localizedDescription)"
                    )
                }
                throw SecureEnclaveProviderError.signingFailed("unknown error")
            }

            return try SSHKeyFormat.encodeECDSAP384Signature(derSignature: derSignature)
        }
    }

    // MARK: - Private Helpers

    private struct LoadedKey {
        let privateKey: SecKey
        let descriptor: SSHIdentityDescriptor
    }

    private func loadSingleKeyRefSync(
        policy: KeyProtectionPolicy,
        authContext: LAContext
    ) throws -> SecKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: Self.keySizeInBits,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecAttrApplicationTag as String: Self.tagData(for: policy),
            kSecUseDataProtectionKeychain as String: true,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecUseAuthenticationContext as String: authContext,
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let ref = item else {
            if status == errSecItemNotFound {
                throw SecureEnclaveProviderError.keyNotFound
            }
            throw SecureEnclaveProviderError.keychainQueryFailed(status)
        }
        return ref as! SecKey
    }

    private func loadAllManagedKeysSync(authContext: LAContext?) throws -> [LoadedKey] {
        var results: [LoadedKey] = []

        for policy in KeyProtectionPolicy.allCases {
            var query: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeySizeInBits as String: Self.keySizeInBits,
                kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
                kSecAttrApplicationTag as String: Self.tagData(for: policy),
                kSecUseDataProtectionKeychain as String: true,
                kSecReturnRef as String: true,
                kSecReturnAttributes as String: true,
                kSecMatchLimit as String: kSecMatchLimitAll,
            ]
            if let authContext {
                query[kSecUseAuthenticationContext as String] = authContext
            }

            var item: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &item)
            if status == errSecItemNotFound {
                continue
            }
            guard status == errSecSuccess else {
                throw SecureEnclaveProviderError.keychainQueryFailed(status)
            }

            let dicts = (item as? [[String: Any]]) ?? []
            for dict in dicts {
                guard let ref = dict[kSecValueRef as String] else { continue }
                let privateKey = ref as! SecKey
                let comment = (dict[kSecAttrLabel as String] as? String) ?? defaultComment()
                let descriptor = try makeDescriptor(
                    privateKey: privateKey,
                    protection: policy,
                    comment: comment
                )
                results.append(LoadedKey(privateKey: privateKey, descriptor: descriptor))
            }
        }

        return results
    }

    private func deleteAllManagedKeysSync() throws {
        for policy in KeyProtectionPolicy.allCases {
            let query: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeySizeInBits as String: Self.keySizeInBits,
                kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
                kSecAttrApplicationTag as String: Self.tagData(for: policy),
                kSecUseDataProtectionKeychain as String: true,
            ]
            let status = SecItemDelete(query as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw SecureEnclaveProviderError.keychainQueryFailed(status)
            }
        }
    }

    private func makeDescriptor(
        privateKey: SecKey,
        protection: KeyProtectionPolicy,
        comment: String
    ) throws -> SSHIdentityDescriptor {
        guard let publicKeyRef = SecKeyCopyPublicKey(privateKey) else {
            throw SecureEnclaveProviderError.publicKeyExportFailed("SecKeyCopyPublicKey returned nil")
        }
        var exportError: Unmanaged<CFError>?
        guard let x963Data = SecKeyCopyExternalRepresentation(publicKeyRef, &exportError) as Data? else {
            let detail = exportError?.takeRetainedValue().localizedDescription ?? "unknown"
            throw SecureEnclaveProviderError.publicKeyExportFailed(detail)
        }

        let sshPublicKey = try SSHKeyFormat.makeECDSAP384PublicKey(
            x963Representation: x963Data,
            comment: comment
        )
        return SSHIdentityDescriptor(
            id: sshPublicKey.sha256Fingerprint,
            publicKey: sshPublicKey,
            protection: protection,
            source: "Secure Enclave"
        )
    }

    private static func tagData(for policy: KeyProtectionPolicy) -> Data {
        Data("\(tagPrefix)\(policy.rawValue)".utf8)
    }

    private func defaultComment() -> String {
        let host = Host.current().localizedName ?? ProcessInfo.processInfo.hostName
        let cleanHost = host.replacingOccurrences(of: " ", with: "-")
        return "sessh-se@\(cleanHost)"
    }

    private func runOnSigningQueue<T: Sendable>(
        _ work: @escaping @Sendable () throws -> T
    ) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            signingQueue.async {
                do {
                    continuation.resume(returning: try work())
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }
}
