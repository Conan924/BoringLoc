import Foundation

struct HTTPRequestMessage {
    var method: String
    var target: String
    var version: String
    var headers: [(name: String, value: String)]
    var body: Data

    func header(_ name: String) -> String? {
        let lower = name.lowercased()
        return headers.first(where: { $0.name.lowercased() == lower })?.value
    }

    var headerDictionary: [String: [String]] {
        HTTPMessageUtil.dictionary(headers)
    }
}

enum HTTPMessageUtil {
    static func dictionary(_ headers: [(name: String, value: String)]) -> [String: [String]] {
        var out: [String: [String]] = [:]
        for h in headers { out[h.name, default: []].append(h.value) }
        return out
    }

    static let hopByHop = ["connection", "proxy-connection", "keep-alive", "proxy-authenticate",
                           "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"]

    static func withoutHopByHop(_ headers: [(name: String, value: String)]) -> [(name: String, value: String)] {
        var drop = Set(hopByHop)
        if let conn = headers.first(where: { $0.name.lowercased() == "connection" })?.value {
            for token in conn.split(separator: ",") {
                drop.insert(token.trimmingCharacters(in: .whitespaces).lowercased())
            }
        }
        return headers.filter { !drop.contains($0.name.lowercased()) }
    }

    static func statusText(_ code: Int) -> String {
        switch code {
        case 100: return "Continue"
        case 101: return "Switching Protocols"
        case 200: return "OK"
        case 201: return "Created"
        case 202: return "Accepted"
        case 204: return "No Content"
        case 206: return "Partial Content"
        case 301: return "Moved Permanently"
        case 302: return "Found"
        case 303: return "See Other"
        case 304: return "Not Modified"
        case 307: return "Temporary Redirect"
        case 308: return "Permanent Redirect"
        case 400: return "Bad Request"
        case 401: return "Unauthorized"
        case 403: return "Forbidden"
        case 404: return "Not Found"
        case 405: return "Method Not Allowed"
        case 408: return "Request Timeout"
        case 409: return "Conflict"
        case 410: return "Gone"
        case 413: return "Payload Too Large"
        case 414: return "URI Too Long"
        case 415: return "Unsupported Media Type"
        case 429: return "Too Many Requests"
        case 500: return "Internal Server Error"
        case 502: return "Bad Gateway"
        case 503: return "Service Unavailable"
        case 504: return "Gateway Timeout"
        default: return ""
        }
    }

    static func responseData(status: Int, headers: [(name: String, value: String)], body: Data,
                             closeConnection: Bool) -> Data {
        var out = Data()
        let reason = statusText(status)
        out.append(Data("HTTP/1.1 \(status) \(reason)\r\n".utf8))
        for h in headers { out.append(Data("\(h.name): \(h.value)\r\n".utf8)) }
        if closeConnection { out.append(Data("Connection: close\r\n".utf8)) }
        out.append(Data("\r\n".utf8))
        out.append(body)
        return out
    }
}

/// Reads HTTP requests out of an arbitrary byte stream (TLS application data
/// or a plain TCP socket).
final class HTTPStreamReader {
    var buffer = Data()
    private var sentContinueForCurrentRequest = false
    private let readChunk: () throws -> Data?
    private let writeChunk: (Data) throws -> Void

    init(read: @escaping () throws -> Data?, write: @escaping (Data) throws -> Void) {
        self.readChunk = read
        self.writeChunk = write
    }

    func readRequest() throws -> HTTPRequestMessage? {
        while true {
            if let range = buffer.range(of: Data("\r\n\r\n".utf8)) {
                let headerBlock = Data(buffer[..<range.lowerBound])
                let headerLen = range.upperBound
                guard let parsed = Self.parseHeaderBlock(headerBlock) else {
                    throw TLSError.badRecord("invalid HTTP request")
                }
                let headers = parsed.headers

                var expectedLength: Int? = nil
                if let cl = self.header(headers, "content-length"), let n = Int(cl.trimmingCharacters(in: .whitespaces)) {
                    expectedLength = n
                }
                let chunked = (self.header(headers, "transfer-encoding") ?? "").lowercased().contains("chunked")

                if !sentContinueForCurrentRequest,
                   (self.header(headers, "expect") ?? "").lowercased().contains("100-continue") {
                    sentContinueForCurrentRequest = true
                    try writeChunk(Data("HTTP/1.1 100 Continue\r\n\r\n".utf8))
                }

                if chunked {
                    if let (body, consumed) = Self.decodeChunked(buffer, from: headerLen) {
                        buffer = Data(buffer.dropFirst(consumed))
                        sentContinueForCurrentRequest = false
                        return HTTPRequestMessage(method: parsed.method, target: parsed.target,
                                                  version: parsed.version, headers: headers, body: body)
                    }
                } else if let n = expectedLength, n >= 0 {
                    if buffer.count - headerLen >= n {
                        let body = Data(buffer[headerLen..<(headerLen + n)])
                        buffer = Data(buffer.dropFirst(headerLen + n))
                        sentContinueForCurrentRequest = false
                        return HTTPRequestMessage(method: parsed.method, target: parsed.target,
                                                  version: parsed.version, headers: headers, body: body)
                    }
                } else {
                    buffer = Data(buffer.dropFirst(headerLen))
                    sentContinueForCurrentRequest = false
                    return HTTPRequestMessage(method: parsed.method, target: parsed.target,
                                              version: parsed.version, headers: headers, body: Data())
                }
            }
            guard let more = try readChunk() else { return nil }
            buffer.append(more)
            if buffer.count > 64 * 1024 * 1024 { throw TLSError.badRecord("HTTP request too large") }
        }
    }

    private func header(_ headers: [(name: String, value: String)], _ name: String) -> String? {
        headers.first(where: { $0.name.lowercased() == name })?.value
    }

    private static func parseHeaderBlock(_ block: Data) -> (method: String, target: String, version: String,
                                                              headers: [(name: String, value: String)])? {
        guard let text = String(data: block, encoding: .utf8) else { return nil }
        let lines = text.components(separatedBy: "\r\n")
        guard let first = lines.first else { return nil }
        let parts = first.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard parts.count >= 2 else { return nil }
        let method = String(parts[0])
        let target = String(parts[1])
        let version = parts.count >= 3 ? String(parts[2]) : "HTTP/1.0"
        var headers: [(name: String, value: String)] = []
        for line in lines.dropFirst() where !line.isEmpty {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            headers.append((name, value))
        }
        return (method, target, version, headers)
    }

    /// Decodes a complete chunked body starting at `start`. Returns nil when more
    /// bytes are needed.
    static func decodeChunked(_ buffer: Data, from start: Int) -> (Data, Int)? {
        var pos = start
        var out = Data()
        let crlf = Data([13, 10])
        while true {
            guard let lineRange = buffer.range(of: crlf, options: [], in: pos..<buffer.count) else { return nil }
            guard let sizeLine = String(data: buffer[pos..<lineRange.lowerBound], encoding: .utf8) else { return nil }
            let sizePart = sizeLine.split(separator: ";").first.map(String.init)?.trimmingCharacters(in: .whitespaces) ?? ""
            guard let size = Int(sizePart, radix: 16), size >= 0 else { return nil }
            pos = lineRange.upperBound
            if size == 0 {
                if pos + 2 <= buffer.count, buffer[pos] == 13, buffer[pos + 1] == 10 {
                    return (out, pos + 2)
                }
                if let end = buffer.range(of: Data("\r\n\r\n".utf8), options: [], in: pos..<buffer.count) {
                    return (out, end.upperBound)
                }
                return nil
            }
            guard pos + size + 2 <= buffer.count else { return nil }
            out.append(buffer.subdata(in: pos..<(pos + size)))
            guard buffer[pos + size] == 13, buffer[pos + size + 1] == 10 else { return nil }
            pos += size + 2
        }
    }
}
