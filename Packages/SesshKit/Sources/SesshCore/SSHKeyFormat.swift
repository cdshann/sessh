import CryptoKit
import Foundation

public enum SSHKeyFormatError: Error, Equatable, Sendable {
    case invalidX963PublicKey
    case invalidDERSignature
}

/// An OpenSSH public key ready to advertise over ssh-agent or copy into `authorized_keys`.
public struct SSHPublicKey: Sendable, Equatable, Hashable {
    public let algorithm: String
    public let wireBlob: Data
    public let comment: String

    public init(algorithm: String, wireBlob: Data, comment: String) {
        self.algorithm = algorithm
        self.wireBlob = wireBlob
        self.comment = comment
    }

    public var authorizedKeysLine: String {
        let encoded = wireBlob.base64EncodedString()
        if comment.isEmpty {
            return "\(algorithm) \(encoded)"
        }
        return "\(algorithm) \(encoded) \(comment)"
    }

    /// OpenSSH-style SHA-256 fingerprint (`SHA256:...` with trailing `=` stripped).
    public var sha256Fingerprint: String {
        let digest = Data(SHA256.hash(data: wireBlob))
        let base64 = digest.base64EncodedString().trimmingCharacters(in: CharacterSet(charactersIn: "="))
        return "SHA256:\(base64)"
    }
}

public enum SSHKeyFormat {
    public static let ecdsaP384Algorithm = "ecdsa-sha2-nistp384"
    public static let nistP384CurveName = "nistp384"
    /// Uncompressed ANSI X9.63 P-384 point length: `0x04 || X(48) || Y(48)`.
    public static let p384X963ByteCount = 97

    /// Encodes an uncompressed ANSI X9.63 P-384 public key (`0x04 || X(48) || Y(48)`) into OpenSSH wire format.
    public static func makeECDSAP384PublicKey(
        x963Representation: Data,
        comment: String
    ) throws -> SSHPublicKey {
        guard x963Representation.count == p384X963ByteCount, x963Representation.first == 0x04 else {
            throw SSHKeyFormatError.invalidX963PublicKey
        }

        var writer = SSHWireWriter(capacity: 136)
        writer.writeString(ecdsaP384Algorithm)
        writer.writeString(nistP384CurveName)
        writer.writeData(x963Representation)

        return SSHPublicKey(
            algorithm: ecdsaP384Algorithm,
            wireBlob: writer.data,
            comment: comment
        )
    }

    /// Converts an ASN.1 DER ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`) returned by
    /// `SecKeyCreateSignature(..., .ecdsaSignatureMessageX962SHA384, ...)` into an OpenSSH signature blob.
    public static func encodeECDSAP384Signature(derSignature: Data) throws -> Data {
        let (r, s) = try parseDERECDSASignature(derSignature)

        var inner = SSHWireWriter(capacity: 112)
        inner.writeUnsignedMPInt(r)
        inner.writeUnsignedMPInt(s)

        var outer = SSHWireWriter(capacity: 148)
        outer.writeString(ecdsaP384Algorithm)
        outer.writeData(inner.data)
        return outer.data
    }

    /// Minimal, strict ASN.1 DER parser for `SEQUENCE { INTEGER r, INTEGER s }`.
    static func parseDERECDSASignature(_ der: Data) throws -> (r: Data, s: Data) {
        var cursor = der.startIndex
        let end = der.endIndex

        func readByte() throws -> UInt8 {
            guard cursor < end else { throw SSHKeyFormatError.invalidDERSignature }
            let byte = der[cursor]
            cursor += 1
            return byte
        }

        func readLength() throws -> Int {
            let first = try readByte()
            if (first & 0x80) == 0 {
                return Int(first)
            }
            let octetCount = Int(first & 0x7F)
            guard octetCount == 1 || octetCount == 2 else {
                throw SSHKeyFormatError.invalidDERSignature
            }
            var length = 0
            for _ in 0 ..< octetCount {
                length = (length << 8) | Int(try readByte())
            }
            guard length >= 0x80 else {
                // Non-canonical DER length encoding.
                throw SSHKeyFormatError.invalidDERSignature
            }
            return length
        }

        func readPositiveInteger(limit: Int) throws -> Data {
            guard try readByte() == 0x02 else { throw SSHKeyFormatError.invalidDERSignature }
            let length = try readLength()
            guard length > 0, cursor + length <= limit else {
                throw SSHKeyFormatError.invalidDERSignature
            }
            let bytes = Data(der[cursor ..< (cursor + length)])
            cursor += length

            // Negative ASN.1 integers have the high bit set without a leading 0x00 sign byte.
            guard let first = bytes.first, (first & 0x80) == 0 else {
                throw SSHKeyFormatError.invalidDERSignature
            }
            // Strip optional DER sign-padding zero byte; values must be non-zero.
            let normalized = Data(bytes.drop { $0 == 0 })
            guard !normalized.isEmpty else {
                throw SSHKeyFormatError.invalidDERSignature
            }
            return normalized
        }

        guard try readByte() == 0x30 else { throw SSHKeyFormatError.invalidDERSignature }
        let sequenceLength = try readLength()
        let sequenceEnd = cursor + sequenceLength
        guard sequenceEnd == end else { throw SSHKeyFormatError.invalidDERSignature }

        let r = try readPositiveInteger(limit: sequenceEnd)
        let s = try readPositiveInteger(limit: sequenceEnd)
        guard cursor == sequenceEnd else { throw SSHKeyFormatError.invalidDERSignature }

        return (r, s)
    }
}
