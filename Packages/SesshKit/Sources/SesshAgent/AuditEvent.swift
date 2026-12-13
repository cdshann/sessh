import Foundation

public struct AuditEvent: Sendable, Identifiable, Equatable {
    public enum Kind: String, Sendable {
        case serverStarted
        case serverStopped
        case peerRejected
        case identitiesListed
        case sessionBound
        case signAllowed
        case signDenied
    }

    public let id: UUID
    public let timestamp: Date
    public let kind: Kind
    public let peer: String?
    public let detail: String

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        kind: Kind,
        peer: String? = nil,
        detail: String
    ) {
        self.id = id
        self.timestamp = timestamp
        self.kind = kind
        self.peer = peer
        self.detail = detail
    }
}
