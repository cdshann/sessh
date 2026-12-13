import Foundation

public enum SSHWireError: Error, Equatable, Sendable {
    case truncated
    case invalidUTF8
    case invalidBoolean(UInt8)
    case lengthExceeded(UInt32)
}

/// Writes RFC 4251 SSH binary primitives in network byte order (big-endian).
public struct SSHWireWriter: Sendable {
    public private(set) var data = Data()

    public init(capacity: Int = 0) {
        if capacity > 0 {
            data.reserveCapacity(capacity)
        }
    }

    public mutating func writeByte(_ value: UInt8) {
        data.append(value)
    }

    public mutating func writeBool(_ value: Bool) {
        data.append(value ? 1 : 0)
    }

    public mutating func writeUInt32(_ value: UInt32) {
        var bigEndian = value.bigEndian
        withUnsafeBytes(of: &bigEndian) { data.append(contentsOf: $0) }
    }

    public mutating func writeData(_ bytes: Data) {
        writeUInt32(UInt32(bytes.count))
        data.append(bytes)
    }

    public mutating func writeString(_ string: String) {
        writeData(Data(string.utf8))
    }

    /// Writes a non-negative big-endian integer encoded as an SSH `mpint` (RFC 4251 §5).
    public mutating func writeUnsignedMPInt(_ rawBigEndian: Data) {
        let trimmed = rawBigEndian.drop { $0 == 0 }
        guard let first = trimmed.first else {
            writeUInt32(0)
            return
        }

        if (first & 0x80) != 0 {
            writeUInt32(UInt32(trimmed.count + 1))
            data.append(0x00)
            data.append(trimmed)
        } else {
            writeUInt32(UInt32(trimmed.count))
            data.append(trimmed)
        }
    }
}

/// Reads RFC 4251 SSH binary primitives in network byte order (big-endian).
public struct SSHWireReader: Sendable {
    public static let defaultMaxFieldLength: UInt32 = 1024 * 1024

    private let data: Data
    private var offset: Int
    private let maxFieldLength: UInt32

    public init(data: Data, maxFieldLength: UInt32 = Self.defaultMaxFieldLength) {
        self.data = data
        self.offset = data.startIndex
        self.maxFieldLength = maxFieldLength
    }

    public var remainingCount: Int {
        data.endIndex - offset
    }

    public var isAtEnd: Bool {
        offset == data.endIndex
    }

    public mutating func readByte() throws -> UInt8 {
        guard remainingCount >= 1 else { throw SSHWireError.truncated }
        let value = data[offset]
        offset += 1
        return value
    }

    public mutating func readBool() throws -> Bool {
        // RFC 4251 §5: 0 is false; all non-zero values MUST be interpreted as true.
        try readByte() != 0
    }

    public mutating func readUInt32() throws -> UInt32 {
        guard remainingCount >= 4 else { throw SSHWireError.truncated }
        let b0 = UInt32(data[offset]) << 24
        let b1 = UInt32(data[offset + 1]) << 16
        let b2 = UInt32(data[offset + 2]) << 8
        let b3 = UInt32(data[offset + 3])
        offset += 4
        return b0 | b1 | b2 | b3
    }

    public mutating func readData() throws -> Data {
        let length = try readUInt32()
        guard length <= maxFieldLength else {
            throw SSHWireError.lengthExceeded(length)
        }
        let intLength = Int(length)
        guard remainingCount >= intLength else {
            throw SSHWireError.truncated
        }
        let slice = data[offset ..< (offset + intLength)]
        offset += intLength
        return Data(slice)
    }

    public mutating func readString() throws -> String {
        let bytes = try readData()
        guard let string = String(data: bytes, encoding: .utf8) else {
            throw SSHWireError.invalidUTF8
        }
        return string
    }
}
