import CryptoKit
import Foundation
import Testing
@testable import SesshCore

@Suite("SesshCore")
struct SesshCoreTests {
    @Test("Wire writer/reader round-trip including mpint edge cases")
    func wireRoundTrip() throws {
        var writer = SSHWireWriter()
        writer.writeByte(0x2A)
        writer.writeBool(true)
        writer.writeBool(false)
        writer.writeUInt32(0x0102_0304)
        writer.writeString("ecdsa-sha2-nistp384")
        // mpint: zero -> 0-length
        writer.writeUnsignedMPInt(Data([0x00, 0x00]))
        // mpint: high bit set -> leading 0x00 prepended
        writer.writeUnsignedMPInt(Data([0x00, 0x80, 0x01]))
        // mpint: high bit clear -> leading zeros stripped
        writer.writeUnsignedMPInt(Data([0x00, 0x7F, 0xFF]))

        var reader = SSHWireReader(data: writer.data)
        #expect(try reader.readByte() == 0x2A)
        #expect(try reader.readBool() == true)
        #expect(try reader.readBool() == false)
        #expect(try reader.readUInt32() == 0x0102_0304)
        #expect(try reader.readString() == "ecdsa-sha2-nistp384")
        #expect(try reader.readData() == Data())
        #expect(try reader.readData() == Data([0x00, 0x80, 0x01]))
        #expect(try reader.readData() == Data([0x7F, 0xFF]))
        #expect(reader.isAtEnd)
    }

    @Test("P-384 public key OpenSSH encoding and rejection of P-256 keys")
    func publicKeyEncoding() throws {
        let p384Key = P384.Signing.PrivateKey()
        let x963 = p384Key.publicKey.x963Representation
        let sshKey = try SSHKeyFormat.makeECDSAP384PublicKey(
            x963Representation: x963,
            comment: "alice@mac"
        )

        #expect(sshKey.algorithm == "ecdsa-sha2-nistp384")
        #expect(sshKey.authorizedKeysLine.hasPrefix("ecdsa-sha2-nistp384 "))
        #expect(sshKey.authorizedKeysLine.hasSuffix(" alice@mac"))
        #expect(sshKey.sha256Fingerprint.hasPrefix("SHA256:"))
        #expect(!sshKey.sha256Fingerprint.hasSuffix("="))

        var reader = SSHWireReader(data: sshKey.wireBlob)
        #expect(try reader.readString() == "ecdsa-sha2-nistp384")
        #expect(try reader.readString() == "nistp384")
        #expect(try reader.readData() == x963)
        #expect(reader.isAtEnd)

        // P-256 (65-byte) public keys must be rejected.
        let p256Key = P256.Signing.PrivateKey()
        #expect(throws: SSHKeyFormatError.invalidX963PublicKey) {
            try SSHKeyFormat.makeECDSAP384PublicKey(
                x963Representation: p256Key.publicKey.x963Representation,
                comment: "rejected"
            )
        }
    }

    @Test("DER ECDSA P-384 signature converts cleanly into OpenSSH signature blob and verifies")
    func derToOpenSSHSignature() throws {
        let key = P384.Signing.PrivateKey()
        let payload = Data("ssh-userauth-test-payload".utf8)
        let der = try key.signature(for: payload).derRepresentation

        let sshSig = try SSHKeyFormat.encodeECDSAP384Signature(derSignature: der)

        var outer = SSHWireReader(data: sshSig)
        #expect(try outer.readString() == "ecdsa-sha2-nistp384")
        let innerBytes = try outer.readData()
        #expect(outer.isAtEnd)

        var inner = SSHWireReader(data: innerBytes)
        let rMPInt = try inner.readData()
        let sMPInt = try inner.readData()
        #expect(inner.isAtEnd)

        // Convert mpints back into fixed 48-byte raw (r || s) and verify with CryptoKit P384.
        func toFixed48(_ mpint: Data) -> Data {
            let trimmed = Data(mpint.drop { $0 == 0 })
            if trimmed.count >= 48 {
                return Data(trimmed.suffix(48))
            }
            return Data(repeating: 0, count: 48 - trimmed.count) + trimmed
        }

        let rawSig = toFixed48(rMPInt) + toFixed48(sMPInt)
        let reconstructed = try P384.Signing.ECDSASignature(rawRepresentation: rawSig)
        #expect(key.publicKey.isValidSignature(reconstructed, for: payload))
    }

    @Test("Parses session-bind@openssh.com extension and forwarding flag")
    func sessionBindParsing() throws {
        var writer = SSHWireWriter()
        writer.writeByte(SSHAgentMessageType.extensionRequest)
        writer.writeString(SSHAgentProtocol.sessionBindExtensionName)
        writer.writeData(Data("hostkey".utf8))
        writer.writeData(Data("session-id".utf8))
        writer.writeData(Data("sig".utf8))
        writer.writeBool(true)

        let parsed = try SSHAgentProtocol.parseRequest(payload: writer.data)
        #expect(
            parsed == .sessionBind(
                SessionBindRequest(
                    hostKeyBlob: Data("hostkey".utf8),
                    sessionID: Data("session-id".utf8),
                    signature: Data("sig".utf8),
                    isForwarding: true
                )
            )
        )
    }

    @Test("AuthRequestInspector accepts P-384 SSH_MSG_USERAUTH_REQUEST and rejects non-P-384 or arbitrary bytes")
    func authRequestInspection() throws {
        let key = P384.Signing.PrivateKey()
        let sshKey = try SSHKeyFormat.makeECDSAP384PublicKey(
            x963Representation: key.publicKey.x963Representation,
            comment: "test"
        )

        var writer = SSHWireWriter()
        writer.writeData(Data(repeating: 0xAB, count: 32))
        writer.writeByte(50) // SSH_MSG_USERAUTH_REQUEST
        writer.writeString("alice")
        writer.writeString("ssh-connection")
        writer.writeString("publickey")
        writer.writeBool(true)
        writer.writeString(sshKey.algorithm)
        writer.writeData(sshKey.wireBlob)

        let parsed = AuthRequestInspector.parse(writer.data)
        #expect(parsed?.username == "alice")
        #expect(parsed?.service == "ssh-connection")
        #expect(parsed?.method == "publickey")
        #expect(parsed?.algorithm == "ecdsa-sha2-nistp384")
        #expect(parsed?.publicKeyBlob == sshKey.wireBlob)
        #expect(parsed?.serverHostKeyBlob == nil)

        // OpenSSH host-bound publickey authentication (`publickey-hostbound-v00@openssh.com`).
        let fakeHostKey = Data(repeating: 0x55, count: 51)
        var hostbound = SSHWireWriter()
        hostbound.writeData(Data(repeating: 0xAB, count: 32))
        hostbound.writeByte(50)
        hostbound.writeString("alice")
        hostbound.writeString("ssh-connection")
        hostbound.writeString("publickey-hostbound-v00@openssh.com")
        hostbound.writeBool(true)
        hostbound.writeString(sshKey.algorithm)
        hostbound.writeData(sshKey.wireBlob)
        hostbound.writeData(fakeHostKey)

        let parsedHostbound = AuthRequestInspector.parse(hostbound.data)
        #expect(parsedHostbound?.username == "alice")
        #expect(parsedHostbound?.method == "publickey-hostbound-v00@openssh.com")
        #expect(parsedHostbound?.publicKeyBlob == sshKey.wireBlob)
        #expect(parsedHostbound?.serverHostKeyBlob == fakeHostKey)

        // Non-P-384 algorithm in userauth request must be rejected.
        var p256Writer = SSHWireWriter()
        p256Writer.writeData(Data(repeating: 0xAB, count: 32))
        p256Writer.writeByte(50)
        p256Writer.writeString("alice")
        p256Writer.writeString("ssh-connection")
        p256Writer.writeString("publickey")
        p256Writer.writeBool(true)
        p256Writer.writeString("ecdsa-sha2-nistp256")
        p256Writer.writeData(sshKey.wireBlob)
        #expect(AuthRequestInspector.parse(p256Writer.data) == nil)

        // Arbitrary random payload (such as ssh-add -T test challenge) must be rejected.
        #expect(AuthRequestInspector.parse(Data("arbitrary-data".utf8)) == nil)
    }
}
