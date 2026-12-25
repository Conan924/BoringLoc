import Foundation

extension Data {
    var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }

    init(hex: String) {
        var d = Data()
        var i = hex.startIndex
        while i < hex.endIndex {
            let j = hex.index(i, offsetBy: 2, limitedBy: hex.endIndex) ?? hex.endIndex
            if let b = UInt8(hex[i..<j], radix: 16) { d.append(b) }
            i = j
        }
        self = d
    }

    mutating func appendUInt8(_ v: UInt8) { append(v) }
    mutating func appendUInt16(_ v: UInt16) { append(UInt8(v >> 8)); append(UInt8(v & 0xff)) }
    mutating func appendUInt24(_ v: Int) {
        append(UInt8((v >> 16) & 0xff)); append(UInt8((v >> 8) & 0xff)); append(UInt8(v & 0xff))
    }
    mutating func appendUInt32(_ v: UInt32) {
        append(UInt8((v >> 24) & 0xff)); append(UInt8((v >> 16) & 0xff))
        append(UInt8((v >> 8) & 0xff)); append(UInt8(v & 0xff))
    }
    mutating func appendUInt64(_ v: UInt64) {
        for i in stride(from: 56, through: 0, by: -8) { append(UInt8((v >> UInt64(i)) & 0xff)) }
    }

    func uint16(at i: Int) -> UInt16 { UInt16(self[i]) << 8 | UInt16(self[i + 1]) }
    func uint24(at i: Int) -> Int { Int(self[i]) << 16 | Int(self[i + 1]) << 8 | Int(self[i + 2]) }
    func uint32(at i: Int) -> UInt32 {
        UInt32(self[i]) << 24 | UInt32(self[i + 1]) << 16 | UInt32(self[i + 2]) << 8 | UInt32(self[i + 3])
    }
}

struct ByteCursor {
    let data: Data
    var position: Int = 0

    var remaining: Int { data.count - position }
    var isAtEnd: Bool { position >= data.count }

    mutating func u8() -> UInt8? {
        guard position < data.count else { return nil }
        defer { position += 1 }
        return data[position]
    }

    mutating func u16() -> UInt16? {
        guard position + 2 <= data.count else { return nil }
        defer { position += 2 }
        return data.uint16(at: position)
    }

    mutating func u24() -> Int? {
        guard position + 3 <= data.count else { return nil }
        defer { position += 3 }
        return data.uint24(at: position)
    }

    mutating func take(_ n: Int) -> Data? {
        guard n >= 0, position + n <= data.count else { return nil }
        defer { position += n }
        return data.subdata(in: position..<(position + n))
    }

    mutating func skip(_ n: Int) -> Bool {
        guard n >= 0, position + n <= data.count else { return false }
        position += n
        return true
    }
}

enum TLSVersion {
    static let tls10: UInt16 = 0x0301
    static let tls11: UInt16 = 0x0302
    static let tls12: UInt16 = 0x0303
    static let tls13: UInt16 = 0x0304
}
