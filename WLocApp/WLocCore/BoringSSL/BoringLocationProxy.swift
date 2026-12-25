import Foundation
import Darwin

enum BoringLocationProxyError: Error, LocalizedError {
    case identityUnavailable
    case invalidConnectRequest
    case hostNotAllowed(String)
    case upstream(Int, Data, [(name: String, value: String)])
    case malformedResponse

    var errorDescription: String? {
        switch self {
        case .identityUnavailable: return "BoringSSL 身份生成失败"
        case .invalidConnectRequest: return "无效的 CONNECT 请求"
        case .hostNotAllowed(let h): return "不处理该域名：\(h)"
        case .upstream(let code, _, _): return "上游返回 HTTP \(code)"
        case .malformedResponse: return "无效的 HTTP 响应"
        }
    }
}

/// PacketTunnel 内的本地 HTTPS 代理。
/// 使用 CVE-2026-114015：TLS 1.2 服务端发送「畸形叶证书 + 真实源站证书链」，
/// 不再依赖用户安装的根证书，因此可越过 Apple 的证书信任 / 受信任资产限制。
final class BoringLocationProxy {
    private let port: UInt16
    private let queue = DispatchQueue(label: "com.wloc8.boring.proxy.worker", qos: .utility, attributes: .concurrent)
    private let acceptQueue = DispatchQueue(label: "com.wloc8.boring.proxy.accept")
    private let chainCache = OriginChainCache()
    private var listener: TCPListener?
    private var acceptThread: Thread?
    private var running = false
    private let lock = NSLock()
    private var identity: AttackerIdentity?

    init(port: UInt16) {
        self.port = port
    }

    func start() throws {
        lock.lock()
        if running { lock.unlock(); return }
        if identity == nil {
            identity = try? AttackerIdentityGenerator.generate(control: false)
        }
        let ident = identity
        lock.unlock()
        guard ident != nil else { throw BoringLocationProxyError.identityUnavailable }

        let listener = try TCPListener(host: "127.0.0.1", port: Int(port))
        self.listener = listener
        lock.lock(); running = true; lock.unlock()

        let thread = Thread { [weak self] in
            guard let self = self else { return }
            while self.isRunning {
                do {
                    let fd = try listener.accept()
                    self.queue.async { self.handleClient(fd) }
                } catch {
                    break
                }
            }
        }
        thread.name = "wloc-boring-accept"
        thread.start()
        acceptThread = thread
        AppWLocUtils.debugLog("[BoringSSL] 本地 TLS 代理已监听 127.0.0.1:\(port)")
    }

    func stop() {
        lock.lock(); running = false; lock.unlock()
        listener?.close()
        listener = nil
    }

    private var isRunning: Bool {
        lock.lock(); defer { lock.unlock() }
        return running
    }

    // MARK: - Connection handling

    private func handleClient(_ fd: Int32) {
        let sock = BufferedSocket(fd: fd)
        sock.setReadTimeout(seconds: 30)
        sock.setWriteTimeout(seconds: 30)
        defer { sock.close() }
        var host = ""
        do {
            let head = try sock.readUntil(Data("\r\n\r\n".utf8), limit: 65536)
            guard let text = String(data: head, encoding: .utf8),
                  let first = text.components(separatedBy: "\r\n").first else {
                throw BoringLocationProxyError.invalidConnectRequest
            }
            let parts = first.split(separator: " ", omittingEmptySubsequences: true)
            guard parts.count >= 2, parts[0].uppercased() == "CONNECT",
                  let hp = Self.splitHostPort(String(parts[1])) else {
                throw BoringLocationProxyError.invalidConnectRequest
            }
            host = hp.0
            let port = hp.1
            guard AppWLocConfig.appWLocHosts.contains(host) else {
                throw BoringLocationProxyError.hostNotAllowed(host)
            }
            let chain = try chainCache.get(host: host, port: port)
            try sock.writeAll(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))

            guard let ident = identity else { throw BoringLocationProxyError.identityUnavailable }
            let tls = TLS12Server(sock: sock, leafDER: ident.leafDER, originChain: chain,
                                  privateKey: ident.privateKey, onKeyLog: nil)
            let info = try tls.handshake()
            sock.setReadTimeout(seconds: 30)

            let reader = HTTPStreamReader(read: { try tls.readApplicationData() },
                                          write: { try tls.writeApplicationData($0) })
            if let req = try reader.readRequest() {
                let response = try forward(req, host: host, port: port)
                try send(response, to: tls)
                AppWLocUtils.debugLog("[BoringSSL] \(host)\(req.target) -> \(response.status) (\(response.body.count) B)")
            }
        } catch {
            AppWLocUtils.debugLog("[BoringSSL] 连接结束 host=\(host): \(error.localizedDescription)")
        }
    }

    // MARK: - Upstream + response rewrite

    private struct RelayResponse {
        var status: Int
        var headers: [(name: String, value: String)]
        var body: Data
    }

    private func forward(_ req: HTTPRequestMessage, host: String, port: Int) throws -> RelayResponse {
        do {
            let r = try OriginHTTPClient.request(method: req.method, host: host, port: port,
                                                 target: req.target, headers: req.headers,
                                                 body: req.body, timeout: 20)
            var body = r.body
            let isWLoc = req.target == AppWLocConfig.wlocPath || req.target.hasPrefix(AppWLocConfig.wlocPath + "?")
            let encoding = r.headers.first(where: { $0.name.lowercased() == "content-encoding" })?.value.lowercased() ?? ""
            let isGzip = body.count >= 2 && body[body.startIndex] == 0x1f && body[body.startIndex + 1] == 0x8b
            if isWLoc, r.status == 200, encoding.isEmpty, !isGzip,
               let state = AppWLocStateStore.shared.load() {
                let target = RelocTarget(latitude: state.latitude, longitude: state.longitude,
                                         accuracy: Int(state.horizontalAccuracy))
                if let patched = RelocResponsePatcher.patch(body, target: target) {
                    body = patched.data
                    AppWLocUtils.debugLog("[BoringSSL] RELOC 已改写 \(host)\(req.target): wifi=\(patched.stats.wifi) cell=\(patched.stats.cell) locations=\(patched.stats.locations)")
                }
            }
            return RelayResponse(status: r.status, headers: r.headers, body: body)
        } catch {
            AppWLocUtils.debugLog("[BoringSSL] 上游失败 \(host)\(req.target): \(error.localizedDescription)")
            let text = Data("Bad Gateway: \(error.localizedDescription)".utf8)
            return RelayResponse(status: 502,
                                 headers: [(name: "Content-Type", value: "text/plain; charset=utf-8")],
                                 body: text)
        }
    }

    private func send(_ response: RelayResponse, to tls: TLS12Server) throws {
        let reason = HTTPMessageUtil.statusText(response.status)
        var out = Data("HTTP/1.1 \(response.status) \(reason)\r\n".utf8)
        let skip: Set<String> = ["content-length", "transfer-encoding", "connection", "content-encoding", "keep-alive"]
        for h in response.headers where !skip.contains(h.name.lowercased()) {
            out.append(Data("\(h.name): \(h.value)\r\n".utf8))
        }
        out.append(Data("Content-Length: \(response.body.count)\r\nConnection: close\r\n\r\n".utf8))
        out.append(response.body)
        try tls.writeApplicationData(out)
    }

    private static func splitHostPort(_ s: String) -> (String, Int)? {
        let t = s.trimmingCharacters(in: .whitespaces)
        guard !t.isEmpty else { return nil }
        if t.hasPrefix("[") {
            if let close = t.firstIndex(of: "]") {
                let host = String(t[t.index(after: t.startIndex)..<close])
                let rest = t[t.index(after: close)...]
                if rest.hasPrefix(":"), let p = Int(rest.dropFirst()) { return (host, p) }
                return (host, 443)
            }
            return nil
        }
        let parts = t.split(separator: ":", omittingEmptySubsequences: false)
        if parts.count == 2, let p = Int(parts[1]), !parts[0].isEmpty { return (String(parts[0]), p) }
        if parts.count == 1 { return (t, 443) }
        return nil
    }
}
