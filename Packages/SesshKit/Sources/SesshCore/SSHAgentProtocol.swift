import Foundation

public enum SSHAgentMessageType {
    public static let failure: UInt8 = 5
    public static let success: UInt8 = 6
    public static let requestIdentities: UInt8 = 11
    public static let identitiesAnswer: UInt8 = 12
    public static let signRequest: UInt8 = 13
    public static let signResponse: UInt8 = 14
    public static let extensionRequest: UInt8 = 27
    public static let extensionFailure: UInt8 = 28
}

/// Payload of OpenSSH's `session-bind@openssh.com` agent extension.
public struct SessionBindRequest: Sendable, Equatable {
    public let hostKeyBlob: Data
    public let sessionID: Data
    public let signature: Data
    public let isForwarding: Bool

    public init(hostKeyBlob: Data, sessionID: Data, signature: Data, isForwarding: Bool) {
        self.hostKeyBlob = hostKeyBlob
        self.sessionID = sessionID
        self.signature = signature
        self.isForwarding = isForwarding
    }
}

public enum SSHAgentRequest: Sendable, Equatable {
    case requestIdentities
    case signRequest(keyBlob: Data, data: Data, flags: UInt32)
    case sessionBind(SessionBindRequest)
    case unsupportedExtension(name: String)
    case unsupported(messageType: UInt8)
}

public enum SSHAgentResponse: Sendable, Equatable {
    case failure
    case success
    case extensionFailure
    case identities([SSHPublicKey])
    case signResponse(signatureBlob: Data)

    public func encodePayload() -> Data {
        var writer = SSHWireWriter()
        switch self {
        case .failure:
            writer.writeByte(SSHAgentMessageType.failure)
        case .success:
            writer.writeByte(SSHAgentMessageType.success)
        case .extensionFailure:
            writer.writeByte(SSHAgentMessageType.extensionFailure)
        case .identities(let keys):
            writer.writeByte(SSHAgentMessageType.identitiesAnswer)
            writer.writeUInt32(UInt32(keys.count))
            for key in keys {
                writer.writeData(key.wireBlob)
                writer.writeString(key.comment)
            }
        case .signResponse(let signatureBlob):
            writer.writeByte(SSHAgentMessageType.signResponse)
            writer.writeData(signatureBlob)
        }
        return writer.data
    }

    public func encodeFrame() -> Data {
        let payload = encodePayload()
        var frame = SSHWireWriter(capacity: payload.count + 4)
        frame.writeData(payload)
        return frame.data
    }
}

public enum SSHAgentProtocol {
    public static let maxFrameLength: UInt32 = 256 * 1024
    public static let sessionBindExtensionName = "session-bind@openssh.com"

    public static func parseRequest(payload: Data) throws -> SSHAgentRequest {
        var reader = SSHWireReader(data: payload, maxFieldLength: maxFrameLength)
        let messageType = try reader.readByte()

        switch messageType {
        case SSHAgentMessageType.requestIdentities:
            return .requestIdentities

        case SSHAgentMessageType.signRequest:
            let keyBlob = try reader.readData()
            let data = try reader.readData()
            let flags = try reader.readUInt32()
            return .signRequest(keyBlob: keyBlob, data: data, flags: flags)

        case SSHAgentMessageType.extensionRequest:
            let name = try reader.readString()
            if name == sessionBindExtensionName {
                let hostKeyBlob = try reader.readData()
                let sessionID = try reader.readData()
                let signature = try reader.readData()
                let isForwarding = try reader.readBool()
                return .sessionBind(
                    SessionBindRequest(
                        hostKeyBlob: hostKeyBlob,
                        sessionID: sessionID,
                        signature: signature,
                        isForwarding: isForwarding
                    )
                )
            }
            return .unsupportedExtension(name: name)

        default:
            return .unsupported(messageType: messageType)
        }
    }
}
