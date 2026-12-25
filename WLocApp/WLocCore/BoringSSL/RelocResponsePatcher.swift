import Foundation

struct RelocTarget {
    var latitude: Double
    var longitude: Double
    var accuracy: Int
}

struct RelocPatchStats {
    var wifi = 0
    var cell = 0
    var locations = 0
    var skipped = 0
    var total: Int { wifi + cell + locations }
}

/// Swift port of Reukix/Reloc2's `patchRelocResponse` (AGPL-3.0).
/// Patches Wi-Fi (top-level field 2) and cell (fields 22/24) location records
/// inside a captured `/clls/wloc` response, including the 8-byte frame header
/// and 2-byte big-endian length used by iOS 26.x.
enum RelocResponsePatcher {
    private struct ProtoField {
        var number: Int
        var wire: Int
        var value: [UInt8] = []
        var num: UInt64 = 0
        var raw: [UInt8] = []
    }

    private enum ParseError: Error { case malformed }

    static func patch(_ input: Data, target: RelocTarget) -> (data: Data, stats: RelocPatchStats)? {
        let bytes = [UInt8](input)
        guard bytes.count >= 10 else { return nil }
        if bytes[0] == 0x1f && bytes[1] == 0x8b { return nil } // gzip: caller forwards instead

        var offsets = [0, 2, 4, 6, 8, 10, 12, 14, 16]
        let maxOffset = min(96, bytes.count - 10)
        if maxOffset >= 0 {
            for i in 0...maxOffset where !offsets.contains(i) { offsets.append(i) }
        }

        for off in offsets {
            guard off + 10 <= bytes.count else { continue }
            let n = Int(bytes[off + 8]) << 8 | Int(bytes[off + 9])
            guard n > 0, off + 10 + n <= bytes.count else { continue }
            let payload = Array(bytes[(off + 10)..<(off + 10 + n)])
            var stats = RelocPatchStats()
            guard let patched = try? patchPayload(payload, target: target, stats: &stats),
                  stats.total > 0, patched != payload, patched.count <= 65535 else { continue }
            var out = Array(bytes[..<(off + 8)])
            out.append(UInt8((patched.count >> 8) & 0xff))
            out.append(UInt8(patched.count & 0xff))
            out.append(contentsOf: patched)
            out.append(contentsOf: bytes[(off + 10 + n)...])
            return (Data(out), stats)
        }

        // Raw/unframed fallback (mirrors Reloc2's scan up to 256 bytes).
        let rawLimit = min(256, bytes.count)
        for i in 0..<rawLimit {
            var stats = RelocPatchStats()
            let payload = Array(bytes[i...])
            guard let patched = try? patchPayload(payload, target: target, stats: &stats),
                  stats.total > 0, patched != payload else { continue }
            var out = Array(bytes[..<i]); out.append(contentsOf: patched)
            return (Data(out), stats)
        }
        return nil
    }

    private static func patchPayload(_ payload: [UInt8], target: RelocTarget,
                                     stats: inout RelocPatchStats) throws -> [UInt8] {
        let fields = try parseProtobuf(payload)
        var out: [UInt8] = []
        out.reserveCapacity(payload.count)
        for f in fields {
            switch (f.number, f.wire) {
            case (2, 2):
                out += appendBytesField(2, try patchWiFi(f.value, target: target, stats: &stats))
            case (22, 2), (24, 2):
                out += appendBytesField(f.number, try patchCell(f.value, target: target, stats: &stats))
            default:
                out += f.raw
            }
        }
        return out
    }

    private static func patchWiFi(_ entry: [UInt8], target: RelocTarget,
                                  stats: inout RelocPatchStats) throws -> [UInt8] {
        let fields = try parseProtobuf(entry)
        var isWiFi = false
        for f in fields where f.number == 1 && f.wire == 2 {
            isWiFi = isMACAddress(f.value)
        }
        guard isWiFi else { return entry }
        var out: [UInt8] = []
        var changed = false
        for f in fields {
            guard f.number == 2 && f.wire == 2 else { out += f.raw; continue }
            if let patched = try? patchLocation(f.value, target: target, stats: &stats) {
                if patched != f.value { changed = true }
                out += appendBytesField(2, patched)
            } else {
                stats.skipped += 1
                out += f.raw
            }
        }
        if changed { stats.wifi += 1 }
        return out
    }

    private static func patchCell(_ entry: [UInt8], target: RelocTarget,
                                  stats: inout RelocPatchStats) throws -> [UInt8] {
        let fields = try parseProtobuf(entry)
        var out: [UInt8] = []
        var changed = false
        for f in fields {
            guard f.number == 5 && f.wire == 2 else { out += f.raw; continue }
            if let patched = try? patchLocation(f.value, target: target, stats: &stats) {
                if patched != f.value { changed = true }
                out += appendBytesField(5, patched)
            } else {
                stats.skipped += 1
                out += f.raw
            }
        }
        if changed { stats.cell += 1 }
        return out
    }

    private static func patchLocation(_ loc: [UInt8], target: RelocTarget,
                                      stats: inout RelocPatchStats) throws -> [UInt8] {
        let fields = try parseProtobuf(loc)
        let hasLat = fields.contains { $0.number == 1 && $0.wire == 0 }
        let hasLon = fields.contains { $0.number == 2 && $0.wire == 0 }
        guard hasLat, hasLon else { return loc }
        let lat = Int64((target.latitude * 100_000_000).rounded())
        let lon = Int64((target.longitude * 100_000_000).rounded())
        let acc = Int64(max(0, target.accuracy))
        var out: [UInt8] = []
        out.reserveCapacity(loc.count)
        for f in fields {
            if f.wire == 0 && f.number == 1 { out += appendVarintField(1, UInt64(bitPattern: lat)) }
            else if f.wire == 0 && f.number == 2 { out += appendVarintField(2, UInt64(bitPattern: lon)) }
            else if f.wire == 0 && f.number == 3 { out += appendVarintField(3, UInt64(acc)) }
            else { out += f.raw }
        }
        stats.locations += 1
        return out
    }

    private static func isMACAddress(_ bytes: [UInt8]) -> Bool {
        let s = String(decoding: bytes, as: UTF8.self)
        let parts = s.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 6 else { return false }
        return parts.allSatisfy { p in
            (1...2).contains(p.count) && p.allSatisfy { $0.isHexDigit }
        }
    }

    private static func parseProtobuf(_ b: [UInt8]) throws -> [ProtoField] {
        var fields: [ProtoField] = []
        var pos = 0
        while pos < b.count {
            let start = pos
            guard let (key, n) = readVarint(b, &pos), n > 0 else { throw ParseError.malformed }
            let fieldNo = Int(key >> 3); let wire = Int(key & 7)
            guard fieldNo > 0 else { throw ParseError.malformed }
            var f = ProtoField(number: fieldNo, wire: wire)
            switch wire {
            case 0:
                guard let (v, n2) = readVarint(b, &pos), n2 > 0 else { throw ParseError.malformed }
                f.num = v
            case 1:
                guard pos + 8 <= b.count else { throw ParseError.malformed }
                f.value = Array(b[pos..<(pos + 8)]); pos += 8
            case 2:
                guard let (l, n2) = readVarint(b, &pos), n2 > 0 else { throw ParseError.malformed }
                guard l <= UInt64(b.count - pos) else { throw ParseError.malformed }
                let n = Int(l); f.value = Array(b[pos..<(pos + n)]); pos += n
            case 5:
                guard pos + 4 <= b.count else { throw ParseError.malformed }
                f.value = Array(b[pos..<(pos + 4)]); pos += 4
            default:
                throw ParseError.malformed
            }
            f.raw = Array(b[start..<pos]); fields.append(f)
        }
        return fields
    }

    private static func readVarint(_ b: [UInt8], _ pos: inout Int) -> (UInt64, Int)? {
        var value: UInt64 = 0; var shift: UInt64 = 0; let start = pos
        while pos < b.count {
            let c = b[pos]; pos += 1
            value |= UInt64(c & 0x7f) << shift
            if c & 0x80 == 0 { return (value, pos - start) }
            shift += 7
            if shift >= 64 { return nil }
        }
        return nil
    }

    private static func appendVarintField(_ fieldNo: Int, _ value: UInt64) -> [UInt8] {
        var out = encodeVarint(UInt64(fieldNo) << 3)
        out += encodeVarint(value)
        return out
    }

    private static func appendBytesField(_ fieldNo: Int, _ value: [UInt8]) -> [UInt8] {
        var out = encodeVarint(UInt64(fieldNo) << 3 | 2)
        out += encodeVarint(UInt64(value.count))
        out += value
        return out
    }

    private static func encodeVarint(_ value: UInt64) -> [UInt8] {
        var v = value; var out: [UInt8] = []
        repeat {
            var byte = UInt8(v & 0x7f); v >>= 7
            if v != 0 { byte |= 0x80 }
            out.append(byte)
        } while v != 0
        return out
    }
}
