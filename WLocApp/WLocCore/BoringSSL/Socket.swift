import Foundation
import Darwin

final class BufferedSocket {
    let fd: Int32
    private var buffer = Data()
    private var closed = false
    /// Called with (fromClient, bytes) for the synthetic pcap stream.
    var tap: ((Bool, Data) -> Void)?

    init(fd: Int32) {
        self.fd = fd
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    }

    deinit { close() }

    func setReadTimeout(seconds: Int) {
        var tv = timeval(tv_sec: seconds, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    func setWriteTimeout(seconds: Int) {
        var tv = timeval(tv_sec: seconds, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    /// Reads more bytes from the socket into the internal buffer. Returns false on EOF.
    @discardableResult
    func readMore() throws -> Bool {
        var tmp = [UInt8](repeating: 0, count: 65536)
        while true {
            let n = recv(fd, &tmp, tmp.count, 0)
            if n > 0 {
                let chunk = Data(tmp[0..<n])
                buffer.append(chunk)
                tap?(true, chunk)
                return true
            }
            if n == 0 { return false }
            if errno == EINTR { continue }
            if errno == EAGAIN || errno == EWOULDBLOCK { throw TLSError.timeout }
            throw TLSError.connectionClosed
        }
    }

    func available() -> Int { buffer.count }

    /// Returns the bytes currently buffered (or the next socket chunk), or nil on EOF.
    func readChunk() throws -> Data? {
        if !buffer.isEmpty { let d = buffer; buffer = Data(); return d }
        let ok = try readMore()
        if !ok { return nil }
        let d = buffer; buffer = Data(); return d
    }

    func peek(_ n: Int) -> Data? {
        guard buffer.count >= n else { return nil }
        return buffer.prefix(n)
    }

    func consume(_ n: Int) -> Data {
        let d = Data(buffer.prefix(n))
        buffer = Data(buffer.dropFirst(n))
        return d
    }

    /// Append extra bytes to the front of the buffered stream (used after a
    /// CONNECT handshake consumed pipelined TLS data).
    func prepend(_ d: Data) { buffer = Data(d + buffer) }

    func readExactly(_ n: Int) throws -> Data {
        while buffer.count < n {
            if try readMore() == false { throw TLSError.connectionClosed }
        }
        return consume(n)
    }

    func readUntil(_ delimiter: Data, limit: Int = 65536) throws -> Data {
        while buffer.count < limit {
            if let r = buffer.range(of: delimiter) {
                let end = r.upperBound
                return consume(end)
            }
            if try readMore() == false { throw TLSError.connectionClosed }
        }
        throw TLSError.badRecord("request header too large")
    }

    func writeAll(_ data: Data) throws {
        var sent = 0
        try data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return }
            while sent < data.count {
                let n = send(fd, base + sent, data.count - sent, 0)
                if n > 0 {
                    tap?(false, data.subdata(in: sent..<(sent + n)))
                    sent += n; continue
                }
                if n < 0 && errno == EINTR { continue }
                if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) { throw TLSError.timeout }
                throw TLSError.connectionClosed
            }
        }
    }

    func close() {
        if !closed {
            closed = true
            _ = Darwin.close(fd)
        }
    }

    var peerDescription: String { Self.description(of: fd, peer: true) }
    var localDescription: String { Self.description(of: fd, peer: false) }

    static func description(of fd: Int32, peer: Bool) -> String {
        var storage = sockaddr_storage()
        var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let rc = withUnsafeMutablePointer(to: &storage) { ptr -> Int32 in
            let sa = UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: sockaddr.self)
            return peer ? getpeername(fd, sa, &len) : getsockname(fd, sa, &len)
        }
        guard rc == 0 else { return "?" }
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        var serv = [CChar](repeating: 0, count: Int(NI_MAXSERV))
        let r = withUnsafePointer(to: &storage) { ptr -> Int32 in
            let sa = UnsafeRawPointer(ptr).assumingMemoryBound(to: sockaddr.self)
            return getnameinfo(sa, len, &host, socklen_t(host.count), &serv, socklen_t(serv.count),
                               NI_NUMERICHOST | NI_NUMERICSERV)
        }
        guard r == 0 else { return "?" }
        return "\(String(cString: host)):\(String(cString: serv))"
    }

    static func peerPort(_ fd: Int32) -> UInt16 {
        var storage = sockaddr_storage()
        var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let rc = withUnsafeMutablePointer(to: &storage) { ptr -> Int32 in
            let sa = UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: sockaddr.self)
            return getpeername(fd, sa, &len)
        }
        guard rc == 0 else { return 0 }
        return withUnsafePointer(to: &storage) { ptr -> UInt16 in
            let sa = UnsafeRawPointer(ptr).assumingMemoryBound(to: sockaddr.self)
            if sa.pointee.sa_family == sa_family_t(AF_INET) {
                let inet = UnsafeRawPointer(ptr).assumingMemoryBound(to: sockaddr_in.self)
                return UInt16(bigEndian: inet.pointee.sin_port)
            }
            if sa.pointee.sa_family == sa_family_t(AF_INET6) {
                let inet6 = UnsafeRawPointer(ptr).assumingMemoryBound(to: sockaddr_in6.self)
                return UInt16(bigEndian: inet6.pointee.sin6_port)
            }
            return 0
        }
    }
}

final class TCPListener {
    let fd: Int32
    let host: String
    let requestedPort: Int
    private(set) var port: Int
    private var closed = false

    init(host: String, port: Int) throws {
        self.host = host
        self.requestedPort = port
        let s = socket(AF_INET, SOCK_STREAM, 0)
        guard s >= 0 else { throw TLSError.badRecord("socket() failed: \(errno)") }
        var yes: Int32 = 1
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        if host.isEmpty || host == "0.0.0.0" || host == "*" {
            addr.sin_addr.s_addr = INADDR_ANY
        } else if host == "localhost" || host == "127.0.0.1" {
            addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        } else {
            var inaddr = in_addr()
            if inet_pton(AF_INET, host, &inaddr) != 1 {
                // Let the caller fall back to a host name resolution if needed.
                var hints = addrinfo()
                hints.ai_family = AF_INET
                hints.ai_socktype = SOCK_STREAM
                var res: UnsafeMutablePointer<addrinfo>?
                let gai = getaddrinfo(host, nil, &hints, &res)
                if gai == 0, let first = res {
                    memcpy(&addr.sin_addr, first.pointee.ai_addr, MemoryLayout<in_addr>.size)
                    freeaddrinfo(res)
                } else {
                    _ = Darwin.close(s)
                    throw TLSError.badRecord("地址解析失败：\(host)")
                }
            } else {
                addr.sin_addr = inaddr
            }
        }

        let bindResult = withUnsafePointer(to: &addr) { ptr -> Int32 in
            let raw = UnsafeRawPointer(ptr).assumingMemoryBound(to: sockaddr.self)
            return bind(s, raw, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
        guard bindResult == 0 else {
            let e = errno
            _ = Darwin.close(s)
            throw TLSError.badRecord("bind \(host):\(port) 失败: \(String(cString: strerror(e)))")
        }
        guard listen(s, 128) == 0 else {
            let e = errno
            _ = Darwin.close(s)
            throw TLSError.badRecord("listen 失败: \(String(cString: strerror(e)))")
        }
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) { ptr -> Int32 in
            let sa = UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: sockaddr.self)
            return getsockname(s, sa, &len)
        }
        self.port = Int(UInt16(bigEndian: bound.sin_port))
        self.fd = s
    }

    func accept() throws -> Int32 {
        while true {
            let c = Darwin.accept(fd, nil, nil)
            if c >= 0 { return c }
            if errno == EINTR { continue }
            throw TLSError.badRecord("accept failed: \(errno)")
        }
    }

    func close() {
        if !closed {
            closed = true
            _ = Darwin.close(fd)
        }
    }
}
