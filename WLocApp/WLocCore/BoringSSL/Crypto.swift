import Foundation
import CryptoKit

enum TLSCrypto {
    // TLS 1.2 PRF for SHA-256 based cipher suites.
    static func prfSHA256(secret: Data, label: String, seed: Data, length: Int) -> Data {
        let labelSeed = Data(label.utf8) + seed
        var a = hmac(key: secret, data: labelSeed)
        var out = Data()
        while out.count < length {
            out.append(hmac(key: secret, data: a + labelSeed))
            a = hmac(key: secret, data: a)
        }
        return out.prefix(length)
    }

    static func hmac(key: Data, data: Data) -> Data {
        let mac = HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key))
        return Data(mac)
    }

    static func sha256(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }

    static func randomBytes(_ count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        if status != errSecSuccess {
            for i in 0..<count { bytes[i] = UInt8.random(in: 0...255) }
        }
        return Data(bytes)
    }

    /// Encrypts one TLS 1.2 AES-GCM record body (no 5-byte record header).
    /// The explicit nonce is the 8-byte sequence number.
    static func sealGCM(key: Data, fixedIV: Data, sequence: UInt64, type: UInt8,
                        version: UInt16, plaintext: Data) -> Data {
        var explicit = Data(); explicit.appendUInt64(sequence)
        var nonceBytes = Data(fixedIV.prefix(4)); nonceBytes.append(explicit)
        var aad = Data(); aad.appendUInt64(sequence); aad.append(type)
        aad.appendUInt16(version); aad.appendUInt16(UInt16(plaintext.count))

        let symmetric = SymmetricKey(data: key)
        do {
            let nonce = try AES.GCM.Nonce(data: nonceBytes)
            let sealed = try AES.GCM.seal(plaintext, using: symmetric, nonce: nonce, authenticating: aad)
            var out = explicit
            out.append(sealed.ciphertext)
            out.append(sealed.tag)
            return out
        } catch {
            return Data()
        }
    }

    static func openGCM(key: Data, fixedIV: Data, sequence: UInt64, type: UInt8,
                        version: UInt16, fragment: Data) throws -> Data {
        guard fragment.count >= 8 + 16 else { throw TLSError.decryptFailed }
        let explicit = fragment.prefix(8)
        let nonceBytes = Data(fixedIV.prefix(4)) + explicit
        let ct = Data(fragment.dropFirst(8))
        let ciphertext = Data(ct.dropLast(16))
        let tag = Data(ct.suffix(16))
        let plainLen = ciphertext.count
        var aad = Data(); aad.appendUInt64(sequence); aad.append(type)
        aad.appendUInt16(version); aad.appendUInt16(UInt16(plainLen))

        do {
            let nonce = try AES.GCM.Nonce(data: nonceBytes)
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad)
        } catch {
            throw TLSError.decryptFailed
        }
    }
}

enum TLSError: Error, LocalizedError {
    case connectionClosed
    case badRecord(String)
    case badHandshake(String)
    case unsupported(String)
    case decryptFailed
    case protocolAlert(UInt8, UInt8)
    case timeout

    var errorDescription: String? {
        switch self {
        case .connectionClosed: return "连接已关闭"
        case .badRecord(let s): return "TLS 记录错误：\(s)"
        case .badHandshake(let s): return "TLS 握手错误：\(s)"
        case .unsupported(let s): return "不支持的 TLS 参数：\(s)"
        case .decryptFailed: return "TLS 记录解密失败"
        case .protocolAlert(let level, let desc): return "TLS Alert level=\(level) desc=\(desc)"
        case .timeout: return "连接超时"
        }
    }
}
