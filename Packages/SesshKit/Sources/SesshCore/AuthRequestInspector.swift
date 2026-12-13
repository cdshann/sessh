import Foundation

/// Parsed fields from an SSH public-key authentication signing buffer (RFC 4252 §7 or
/// OpenSSH's `publickey-hostbound-v00@openssh.com` extension).
public struct SSHUserAuthRequest: Sendable, Equatable {
    public let sessionID: Data
    public let username: String
    public let service: String
    public let method: String
    public let algorithm: String
    public let publicKeyBlob: Data
    public let serverHostKeyBlob: Data?

    public init(
        sessionID: Data,
        username: String,
        service: String,
        method: String,
        algorithm: String,
        publicKeyBlob: Data,
        serverHostKeyBlob: Data? = nil
    ) {
        self.sessionID = sessionID
        self.username = username
        self.service = service
        self.method = method
        self.algorithm = algorithm
        self.publicKeyBlob = publicKeyBlob
        self.serverHostKeyBlob = serverHostKeyBlob
    }
}

/// Validates that an incoming `SSH_AGENTC_SIGN_REQUEST` buffer is a genuine SSH public-key
/// user authentication request rather than an arbitrary message.
public enum AuthRequestInspector {
    private static let sshMsgUserAuthRequest: UInt8 = 50
    private static let expectedService = "ssh-connection"
    private static let standardMethod = "publickey"
    private static let hostboundMethod = "publickey-hostbound-v00@openssh.com"

    public static func parse(_ data: Data) -> SSHUserAuthRequest? {
        var reader = SSHWireReader(data: data)
        do {
            let sessionID = try reader.readData()
            guard !sessionID.isEmpty else { return nil }

            let messageType = try reader.readByte()
            guard messageType == sshMsgUserAuthRequest else { return nil }

            let username = try reader.readString()
            let service = try reader.readString()
            let method = try reader.readString()
            let hasSignature = try reader.readBool()
            let algorithm = try reader.readString()
            let publicKeyBlob = try reader.readData()

            let serverHostKeyBlob: Data?
            switch method {
            case standardMethod:
                serverHostKeyBlob = nil
            case hostboundMethod:
                let hostKey = try reader.readData()
                guard !hostKey.isEmpty else { return nil }
                serverHostKeyBlob = hostKey
            default:
                return nil
            }

            guard
                service == expectedService,
                hasSignature,
                algorithm == SSHKeyFormat.ecdsaP384Algorithm,
                reader.isAtEnd
            else {
                return nil
            }

            return SSHUserAuthRequest(
                sessionID: sessionID,
                username: username,
                service: service,
                method: method,
                algorithm: algorithm,
                publicKeyBlob: publicKeyBlob,
                serverHostKeyBlob: serverHostKeyBlob
            )
        } catch {
            return nil
        }
    }
}
