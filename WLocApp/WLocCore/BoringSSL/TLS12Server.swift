import Foundation
import CryptoKit
import Security

struct TLSRecord {
    let type: UInt8
    let version: UInt16
    let payload: Data
}

struct ParsedClientHello {
    var legacyVersion: UInt16
    var random: Data
    var sessionID: Data
    var cipherSuites: [UInt16]
    var serverName: String?
    var supportedGroups: [UInt16]
    var signatureAlgorithms: [UInt16]
    var alpnProtocols: [String]
    var offersEMS: Bool
    var offersRenegotiation: Bool
    var offersECPointFormats: Bool
}

struct TLSHandshakeInfo {
    var tlsVersion: UInt16
    var cipherSuite: UInt16
    var sni: String
    var alpn: String?
    var clientRandom: Data
    var serverRandom: Data
    var masterSecret: Data
}


private enum ECDHEServerKey {
    case x25519(Curve25519.KeyAgreement.PrivateKey)
    case p256(P256.KeyAgreement.PrivateKey)

    var groupID: UInt16 {
        switch self {
        case .x25519: return 0x001d
        case .p256: return 0x0017
        }
    }

    var publicKeyData: Data {
        switch self {
        case .x25519(let key): return key.publicKey.rawRepresentation
        case .p256(let key): return key.publicKey.x963Representation
        }
    }

    func sharedSecret(peerPublic: Data) throws -> Data {
        switch self {
        case .x25519(let key):
            let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPublic)
            let shared = try key.sharedSecretFromKeyAgreement(with: peer)
            return shared.withUnsafeBytes { Data($0) }
        case .p256(let key):
            let peer = try P256.KeyAgreement.PublicKey(x963Representation: peerPublic)
            let shared = try key.sharedSecretFromKeyAgreement(with: peer)
            return shared.withUnsafeBytes { Data($0) }
        }
    }
}

/// A deliberately tiny TLS 1.2 server. It is the Swift equivalent of the
/// original Go `tls.Server` usage: Go does not inspect the leaf certificate it
/// sends, and neither do we. The certificate list we put on the wire is
/// [malformed leaf] + [origin chain], and the handshake signature comes from
/// the attacker's RSA key (the SPKI embedded in the malformed leaf).
final class TLS12Server {
    let sock: BufferedSocket
    let leafDER: Data
    let originChain: [Data]
    let privateKey: SecKey
    let onKeyLog: ((String) -> Void)?

    private var transcript = Data()
    private var clientRandom = Data()
    private var serverRandom = Data()
    private var masterSecret = Data()
    private var clientKey = Data()
    private var serverKey = Data()
    private var clientIV = Data()
    private var serverIV = Data()
    private var readSequence: UInt64 = 0
    private var writeSequence: UInt64 = 0
    private var handshakeBuffer = Data()
    private var sawClientCCS = false

    private(set) var info: TLSHandshakeInfo?

    init(sock: BufferedSocket, leafDER: Data, originChain: [Data], privateKey: SecKey,
         onKeyLog: ((String) -> Void)? = nil) {
        self.sock = sock
        self.leafDER = leafDER
        self.originChain = originChain
        self.privateKey = privateKey
        self.onKeyLog = onKeyLog
    }

    // MARK: - Record helpers

    private func readRecord() throws -> TLSRecord {
        let h = try sock.readExactly(5)
        let type = h[0]
        let version = h.uint16(at: 1)
        let length = Int(h.uint16(at: 3))
        if type < 20 || type > 23 { throw TLSError.badRecord("invalid type \(type)") }
        if length > 18432 { throw TLSError.badRecord("record too large \(length)") }
        let payload = try sock.readExactly(length)
        return TLSRecord(type: type, version: version, payload: payload)
    }

    private func writePlainRecord(type: UInt8, version: UInt16 = 0x0303, payload: Data) throws {
        var out = Data([type]); out.appendUInt16(version); out.appendUInt16(UInt16(payload.count))
        out.append(payload)
        try sock.writeAll(out)
    }

    private func writeEncryptedRecord(type: UInt8, payload: Data) throws {
        guard payload.count <= 16384 else { throw TLSError.badRecord("plaintext too large") }
        let body = TLSCrypto.sealGCM(key: serverKey, fixedIV: serverIV, sequence: writeSequence,
                                      type: type, version: 0x0303, plaintext: payload)
        guard !body.isEmpty else { throw TLSError.badRecord("AES-GCM seal failed") }
        writeSequence += 1
        var out = Data([type]); out.appendUInt16(0x0303); out.appendUInt16(UInt16(body.count)); out.append(body)
        try sock.writeAll(out)
    }

    private func decryptClientRecord(_ rec: TLSRecord) throws -> Data {
        let plain = try TLSCrypto.openGCM(key: clientKey, fixedIV: clientIV, sequence: readSequence,
                                          type: rec.type, version: rec.version, fragment: rec.payload)
        readSequence += 1
        return plain
    }

    private static func handshakeMessage(_ type: UInt8, _ body: Data) -> Data {
        var m = Data([type])
        m.appendUInt24(body.count)
        m.append(body)
        return m
    }

    // MARK: - Handshake

    func handshake() throws -> TLSHandshakeInfo {
        // ClientHello
        let clientHelloMessage = try readNextPlainHandshake()
        guard clientHelloMessage.first == 1 else {
            throw TLSError.badHandshake("expected ClientHello, got type \(clientHelloMessage.first ?? 0)")
        }
        let ch = try Self.parseClientHello(clientHelloMessage)
        clientRandom = ch.random
        transcript.append(clientHelloMessage)

        guard ch.cipherSuites.contains(0xC02F) else {
            try? sendAlert(40) // handshake_failure
            throw TLSError.unsupported("client did not offer TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
        }
        let offeredGroups = ch.supportedGroups.isEmpty ? [UInt16(0x0017)] : ch.supportedGroups
        let ecdheGroup: UInt16
        if offeredGroups.contains(0x001d) {
            ecdheGroup = 0x001d
        } else if offeredGroups.contains(0x0017) {
            ecdheGroup = 0x0017
        } else {
            try? sendAlert(40)
            throw TLSError.unsupported("client offered none of X25519 / secp256r1")
        }

        let sigAlg = pickSignatureAlgorithm(from: ch.signatureAlgorithms)
        serverRandom = TLSCrypto.randomBytes(32)

        // ServerHello
        var shExtensions = Data()
        if ch.offersRenegotiation { shExtensions += Self.ext(0xff01, Data([0x00])) }
        if ch.offersEMS { shExtensions += Self.ext(0x0017, Data()) }
        if ch.offersECPointFormats { shExtensions += Self.ext(0x000b, Data([0x01, 0x00])) }
        var alpn: String? = nil
        if let chosen = ch.alpnProtocols.first(where: { $0 == "http/1.1" }) ?? ch.alpnProtocols.first {
            alpn = chosen
            var list = Data(); list.appendUInt16(UInt16(1 + chosen.utf8.count)); list.appendUInt8(UInt8(chosen.utf8.count)); list.append(Data(chosen.utf8))
            shExtensions += Self.ext(0x0010, list)
        }
        var shBody = Data(); shBody.appendUInt16(0x0303); shBody.append(serverRandom)
        shBody.appendUInt8(0) // empty session id
        shBody.appendUInt16(0xC02F)
        shBody.appendUInt8(0) // null compression
        shBody.appendUInt16(UInt16(shExtensions.count)); shBody.append(shExtensions)
        let sh = Self.handshakeMessage(2, shBody)
        transcript.append(sh)
        try writePlainRecord(type: 22, payload: sh)

        // Certificate
        var certBody = Data()
        let total = (leafDER.count + 3) + originChain.reduce(0) { $0 + 3 + $1.count }
        certBody.appendUInt24(total)
        certBody.appendUInt24(leafDER.count); certBody.append(leafDER)
        for c in originChain { certBody.appendUInt24(c.count); certBody.append(c) }
        let certMsg = Self.handshakeMessage(11, certBody)
        transcript.append(certMsg)
        try writePlainRecord(type: 22, payload: certMsg)

        // ServerKeyExchange (ECDHE)
        let ecdheKey: ECDHEServerKey = ecdheGroup == 0x001d
            ? .x25519(Curve25519.KeyAgreement.PrivateKey())
            : .p256(P256.KeyAgreement.PrivateKey())
        let serverPub = ecdheKey.publicKeyData
        var params = Data([3]); params.appendUInt16(ecdheGroup); params.appendUInt8(UInt8(serverPub.count)); params.append(serverPub)
        let signed = clientRandom + serverRandom + params
        let signature = try sign(signed, sigAlg: sigAlg)
        var skeBody = params
        skeBody.appendUInt16(sigAlg); skeBody.appendUInt16(UInt16(signature.count)); skeBody.append(signature)
        let ske = Self.handshakeMessage(12, skeBody)
        transcript.append(ske)
        try writePlainRecord(type: 22, payload: ske)

        let helloDone = Self.handshakeMessage(14, Data())
        transcript.append(helloDone)
        try writePlainRecord(type: 22, payload: helloDone)

        // Read ClientKeyExchange → CCS → encrypted Finished
        var gotCKE = false
        var clientFinishedSeen = false
        var preMaster = Data()
        var keyBlock = Data()

        while !clientFinishedSeen {
            let rec = try readRecord()
            switch rec.type {
            case 20: // ChangeCipherSpec
                if rec.payload == Data([0x01]) { sawClientCCS = true; }
            case 21: // Alert
                let level = rec.payload.first ?? 0
                let desc = rec.payload.count > 1 ? rec.payload[1] : 0
                throw TLSError.protocolAlert(level, desc)
            case 22:
                let plain: Data
                if sawClientCCS {
                    plain = try decryptClientRecord(rec)
                } else {
                    plain = rec.payload
                }
                handshakeBuffer.append(plain)
                while let msg = popHandshakeMessage() {
                    if msg[0] == 16 { // ClientKeyExchange
                        guard !gotCKE else { throw TLSError.badHandshake("duplicate ClientKeyExchange") }
                        var c = ByteCursor(data: Data(msg.dropFirst(4)))
                        guard let n = c.u8(), let pub = c.take(Int(n)), n == (ecdheGroup == 0x001d ? 32 : 65) else {
                            throw TLSError.badHandshake("bad ClientKeyExchange")
                        }
                        do {
                            preMaster = try ecdheKey.sharedSecret(peerPublic: pub)
                        } catch {
                            throw TLSError.badHandshake("ECDHE key agreement failed")
                        }
                        transcript.append(msg)
                        gotCKE = true
                        // Derive master secret and keys once CKE is in the transcript.
                        if ch.offersEMS {
                            let sessionHash = TLSCrypto.sha256(transcript)
                            masterSecret = TLSCrypto.prfSHA256(secret: preMaster, label: "extended master secret", seed: sessionHash, length: 48)
                        } else {
                            masterSecret = TLSCrypto.prfSHA256(secret: preMaster, label: "master secret", seed: clientRandom + serverRandom, length: 48)
                        }
                        keyBlock = TLSCrypto.prfSHA256(secret: masterSecret, label: "key expansion", seed: serverRandom + clientRandom, length: 40)
                        clientKey = keyBlock.subdata(in: 0..<16)
                        serverKey = keyBlock.subdata(in: 16..<32)
                        clientIV = keyBlock.subdata(in: 32..<36)
                        serverIV = keyBlock.subdata(in: 36..<40)
                        writeKeyLog()
                    } else if msg[0] == 20 { // Finished
                        guard gotCKE, sawClientCCS else {
                            throw TLSError.badHandshake("Finished before ClientKeyExchange/CCS")
                        }
                        let expected = TLSCrypto.prfSHA256(secret: masterSecret, label: "client finished",
                                                           seed: TLSCrypto.sha256(transcript), length: 12)
                        let verify = Data(msg.dropFirst(4))
                        guard verify.count == 12, verify == expected else {
                            throw TLSError.badHandshake("client Finished verify_data mismatch")
                        }
                        transcript.append(msg)
                        clientFinishedSeen = true
                        break
                    } else if msg[0] == 13 { // CertificateStatus — ignore
                        continue
                    } else if msg[0] == 1 {
                        throw TLSError.badHandshake("renegotiation is not supported")
                    } else {
                        // Unknown/optional messages are ignored for robustness.
                    }
                }
            default:
                throw TLSError.badRecord("unexpected record type \(rec.type) during handshake")
            }
        }

        guard gotCKE else { throw TLSError.badHandshake("no ClientKeyExchange received") }

        // Server CCS + Finished
        try writePlainRecord(type: 20, payload: Data([0x01]))
        let th = TLSCrypto.sha256(transcript)
        let serverVerify = TLSCrypto.prfSHA256(secret: masterSecret, label: "server finished",
                                                seed: th, length: 12)
        let serverFinished = Self.handshakeMessage(20, serverVerify)
        try writeEncryptedRecord(type: 22, payload: serverFinished)

        let info = TLSHandshakeInfo(tlsVersion: 0x0303, cipherSuite: 0xC02F,
                                    sni: ch.serverName ?? "", alpn: alpn,
                                    clientRandom: clientRandom, serverRandom: serverRandom,
                                    masterSecret: masterSecret)
        self.info = info
        return info
    }

    private func writeKeyLog() {
        guard let onKeyLog = onKeyLog else { return }
        onKeyLog("CLIENT_RANDOM \(clientRandom.hexString) \(masterSecret.hexString)\n")
    }

    private func sendAlert(_ description: UInt8) throws {
        let payload = Data([2, description])
        try writePlainRecord(type: 21, payload: payload)
    }

    /// Reads a plaintext handshake message, collating fragments across records.
    private func readNextPlainHandshake() throws -> Data {
        while true {
            if let msg = popHandshakeMessage() { return msg }
            let rec = try readRecord()
            switch rec.type {
            case 22:
                handshakeBuffer.append(rec.payload)
            case 21:
                let level = rec.payload.first ?? 0
                let desc = rec.payload.count > 1 ? rec.payload[1] : 0
                throw TLSError.protocolAlert(level, desc)
            default:
                throw TLSError.badRecord("unexpected record type \(rec.type) before handshake")
            }
        }
    }

    private func popHandshakeMessage() -> Data? {
        guard handshakeBuffer.count >= 4 else { return nil }
        let length = Int(handshakeBuffer[1]) << 16 | Int(handshakeBuffer[2]) << 8 | Int(handshakeBuffer[3])
        guard handshakeBuffer.count >= 4 + length else { return nil }
        let msg = Data(handshakeBuffer.prefix(4 + length))
        handshakeBuffer = Data(handshakeBuffer.dropFirst(4 + length))
        return msg
    }

    // MARK: - Application data

    func readApplicationData() throws -> Data? {
        while true {
            let rec = try readRecord()
            switch rec.type {
            case 23:
                let plain = try decryptClientRecord(rec)
                return plain
            case 21:
                return nil
            case 20:
                continue
            case 22:
                // Post-handshake handshake messages (e.g. renegotiation requests) are not supported.
                continue
            default:
                throw TLSError.badRecord("unexpected record type \(rec.type)")
            }
        }
    }

    func writeApplicationData(_ data: Data) throws {
        var offset = 0
        while offset < data.count {
            let n = min(16384, data.count - offset)
            let chunk = data.subdata(in: offset..<(offset + n))
            try writeEncryptedRecord(type: 23, payload: chunk)
            offset += n
        }
    }

    func closeNotify() {
        if let empty = try? writeEncryptedRecord(type: 21, payload: Data([1, 0])) {
            _ = empty
        }
        sock.close()
    }

    // MARK: - Parsing / selection

    static func parseClientHello(_ msg: Data) throws -> ParsedClientHello {
        guard msg.count >= 4, msg[0] == 1 else { throw TLSError.badHandshake("not a ClientHello") }
        let body = Data(msg.dropFirst(4))
        var c = ByteCursor(data: body)
        guard let legacy = c.u16(), let random = c.take(32), let sidLen = c.u8(),
              let sid = c.take(Int(sidLen)) else {
            throw TLSError.badHandshake("ClientHello truncated")
        }
        guard let csLen = c.u16(), let csData = c.take(Int(csLen)) else {
            throw TLSError.badHandshake("ClientHello cipher suites truncated")
        }
        var suites: [UInt16] = []
        var i = 0
        while i + 1 < csData.count { suites.append(csData.uint16(at: i)); i += 2 }
        guard let compLen = c.u8(), c.skip(Int(compLen)) else { return ParsedClientHello(legacyVersion: legacy, random: random, sessionID: sid, cipherSuites: suites, serverName: nil, supportedGroups: [], signatureAlgorithms: [], alpnProtocols: [], offersEMS: false, offersRenegotiation: false, offersECPointFormats: false) }

        var suite = ParsedClientHello(legacyVersion: legacy, random: random, sessionID: sid,
                                      cipherSuites: suites, serverName: nil, supportedGroups: [],
                                      signatureAlgorithms: [], alpnProtocols: [],
                                      offersEMS: false, offersRenegotiation: false, offersECPointFormats: false)

        if c.remaining >= 2, let extTotal = c.u16() {
            guard let extBlock = c.take(Int(extTotal)) else { throw TLSError.badHandshake("extensions truncated") }
            var ec = ByteCursor(data: extBlock)
            while ec.remaining >= 4 {
                guard let type = ec.u16(), let len = ec.u16(), let data = ec.take(Int(len)) else { break }
                switch type {
                case 0: // server_name
                    var sc = ByteCursor(data: data)
                    if let listLen = sc.u16() {
                        _ = sc.take(Int(listLen))
                    }
                    // redo cleanly: parse the actual list sequentially
                    var sc2 = ByteCursor(data: data)
                    if let _ = sc2.u16() {
                        while sc2.remaining >= 3 {
                            guard let nameType = sc2.u8(), let nlen = sc2.u16(), let nameData = sc2.take(Int(nlen)) else { break }
                            if nameType == 0, let name = String(data: nameData, encoding: .utf8), !name.isEmpty {
                                suite.serverName = name; break
                            }
                        }
                    }
                case 10: // supported_groups
                    guard data.count >= 2, let glen = data.uint16(at: 0) as UInt16? else { break }
                    var p = 2
                    let end = min(data.count, 2 + Int(glen))
                    while p + 1 < end { suite.supportedGroups.append(data.uint16(at: p)); p += 2 }
                case 13: // signature_algorithms
                    guard data.count >= 2, let slen = data.uint16(at: 0) as UInt16? else { break }
                    var p = 2
                    let end = min(data.count, 2 + Int(slen))
                    while p + 1 < end { suite.signatureAlgorithms.append(data.uint16(at: p)); p += 2 }
                case 16: // ALPN
                    guard data.count >= 2, let alen = data.uint16(at: 0) as UInt16? else { break }
                    var p = 2
                    let end = min(data.count, 2 + Int(alen))
                    while p < end {
                        let l = Int(data[p]); p += 1
                        guard p + l <= end else { break }
                        if let s = String(data: data.subdata(in: p..<(p + l)), encoding: .utf8) { suite.alpnProtocols.append(s) }
                        p += l
                    }
                case 0x0017: suite.offersEMS = true
                case 0xff01: suite.offersRenegotiation = true
                case 0x000b: suite.offersECPointFormats = true
                default: break
                }
            }
        }
        return suite
    }

    static func ext(_ type: UInt16, _ data: Data) -> Data {
        var d = Data(); d.appendUInt16(type); d.appendUInt16(UInt16(data.count)); d.append(data)
        return d
    }

    private func pickSignatureAlgorithm(from offered: [UInt16]) -> UInt16 {
        let candidates: [UInt16] = [0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601]
        if offered.isEmpty { return 0x0401 }
        for c in candidates where offered.contains(c) { return c }
        return 0x0401
    }

    private func sign(_ data: Data, sigAlg: UInt16) throws -> Data {
        let algorithm: SecKeyAlgorithm
        switch sigAlg {
        case 0x0804: algorithm = .rsaSignatureMessagePSSSHA256
        case 0x0805: algorithm = .rsaSignatureMessagePSSSHA384
        case 0x0806: algorithm = .rsaSignatureMessagePSSSHA512
        case 0x0401: algorithm = .rsaSignatureMessagePKCS1v15SHA256
        case 0x0501: algorithm = .rsaSignatureMessagePKCS1v15SHA384
        case 0x0601: algorithm = .rsaSignatureMessagePKCS1v15SHA512
        default: algorithm = .rsaSignatureMessagePKCS1v15SHA256
        }
        var error: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(privateKey, algorithm, data as CFData, &error) as Data? else {
            throw TLSError.badHandshake("SecKeyCreateSignature failed: \(error?.takeRetainedValue().localizedDescription ?? "?")")
        }
        return sig
    }
}
