import Foundation
import Security

struct OriginResponse {
    var status: Int
    var headers: [(name: String, value: String)]
    var body: Data
}

enum OriginClientError: Error, LocalizedError {
    case badURL(String)
    case timeout
    case failed(String)
    case noCertificates

    var errorDescription: String? {
        switch self {
        case .badURL(let u): return "非法 URL：\(u)"
        case .timeout: return "源站请求超时"
        case .failed(let s): return "源站请求失败：\(s)"
        case .noCertificates: return "源站没有返回证书"
        }
    }
}

/// Synchronous URLSession wrapper that accepts any server certificate and
/// exposes the peer chain via the authentication challenge.
final class OriginURLSessionDelegate: NSObject, URLSessionDelegate, URLSessionTaskDelegate {
    let acceptTrust: Bool
    private let lock = NSLock()
    private var trusted: SecTrust?

    init(acceptTrust: Bool) {
        self.acceptTrust = acceptTrust
    }

    var capturedTrust: SecTrust? {
        lock.lock(); defer { lock.unlock() }
        return trusted
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust {
            lock.lock(); trusted = trust; lock.unlock()
            if acceptTrust {
                completionHandler(.useCredential, URLCredential(trust: trust))
            } else {
                completionHandler(.cancelAuthenticationChallenge, nil)
            }
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        // Return redirects to the caller untouched.
        completionHandler(nil)
    }
}

enum OriginHTTPClient {
    private static func makeSession(delegate: OriginURLSessionDelegate, timeout: TimeInterval) -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout + 5
        config.httpShouldSetCookies = false
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.connectionProxyDictionary = [:]
        config.httpAdditionalHeaders = [:]
        config.waitsForConnectivity = false
        return URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }

    static func chainCertificates(from trust: SecTrust?) -> [Data] {
        guard let trust = trust else { return [] }
        var out: [Data] = []
        if let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate] {
            for cert in chain { out.append(SecCertificateCopyData(cert) as Data) }
        } else {
            let count = SecTrustGetCertificateCount(trust)
            for i in 0..<count {
                if let cert = SecTrustGetCertificateAtIndex(trust, i) {
                    out.append(SecCertificateCopyData(cert) as Data)
                }
            }
        }
        return out
    }

    /// Fetch the origin certificate chain without leaving a validated session
    /// behind. We use a HEAD request; the TLS challenge arrives before the
    /// HTTP request is sent.
    static func fetchChain(host: String, port: Int, timeout: TimeInterval = 15) throws -> [Data] {
        var hostForURL = host
        if host.contains(":") && !host.hasPrefix("[") { hostForURL = "[\(host)]" }
        guard let url = URL(string: "https://\(hostForURL):\(port)/") else {
            throw OriginClientError.badURL("\(host):\(port)")
        }
        let delegate = OriginURLSessionDelegate(acceptTrust: false)
        let session = makeSession(delegate: delegate, timeout: timeout)
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: url)
        request.httpMethod = "HEAD"
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")

        let sem = DispatchSemaphore(value: 0)
        var failure: Error?
        let task = session.dataTask(with: request) { _, _, error in
            failure = error
            sem.signal()
        }
        task.resume()
        if sem.wait(timeout: .now() + timeout + 2) == .timedOut {
            task.cancel()
            throw OriginClientError.timeout
        }
        let certs = chainCertificates(from: delegate.capturedTrust)
        if !certs.isEmpty { return certs }
        throw OriginClientError.failed(failure?.localizedDescription ?? "no TLS challenge / certificates")
    }

    static func request(method: String, scheme: String = "https", host: String, port: Int, target: String,
                        headers: [(name: String, value: String)], body: Data,
                        timeout: TimeInterval = 30) throws -> OriginResponse {
        var hostForURL = host
        if host.contains(":") && !host.hasPrefix("[") { hostForURL = "[\(host)]" }

        let fullString: String
        if target.hasPrefix("http://") || target.hasPrefix("https://") {
            if let comps = URLComponents(string: target), let h = comps.host {
                var c = URLComponents()
                c.scheme = scheme
                c.host = h
                c.port = comps.port ?? port
                c.path = comps.path.isEmpty ? "/" : comps.path
                c.query = comps.query
                fullString = c.string ?? "\(scheme)://\(hostForURL):\(port)/"
            } else { fullString = "https://\(hostForURL):\(port)/" }
        } else if target.hasPrefix("/") {
            fullString = "\(scheme)://\(hostForURL):\(port)\(target)"
        } else {
            fullString = "\(scheme)://\(hostForURL):\(port)/\(target)"
        }
        guard let url = URL(string: fullString) else { throw OriginClientError.badURL(fullString) }

        let delegate = OriginURLSessionDelegate(acceptTrust: true)
        let session = makeSession(delegate: delegate, timeout: timeout)
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: url)
        request.httpMethod = method
        request.timeoutInterval = timeout

        for h in headers {
            let lower = h.name.lowercased()
            if HTTPMessageUtil.hopByHop.contains(lower) { continue }
            if lower == "host" || lower == "content-length" || lower == "accept-encoding" { continue }
            request.setValue(h.value, forHTTPHeaderField: h.name)
        }
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")

        if method.uppercased() != "GET" && method.uppercased() != "HEAD" && !body.isEmpty {
            request.httpBody = body
        }

        let sem = DispatchSemaphore(value: 0)
        var resultData: Data?
        var resultResponse: URLResponse?
        var resultError: Error?
        let task = session.dataTask(with: request) { data, response, error in
            resultData = data
            resultResponse = response
            resultError = error
            sem.signal()
        }
        task.resume()
        if sem.wait(timeout: .now() + timeout + 2) == .timedOut {
            task.cancel()
            throw OriginClientError.timeout
        }
        if let error = resultError { throw OriginClientError.failed(error.localizedDescription) }
        guard let http = resultResponse as? HTTPURLResponse else {
            throw OriginClientError.failed("not an HTTP response")
        }
        var headersOut: [(name: String, value: String)] = []
        for (k, v) in http.allHeaderFields {
            let name = String(describing: k)
            let value = String(describing: v)
            headersOut.append((name, value))
        }
        return OriginResponse(status: http.statusCode, headers: headersOut, body: resultData ?? Data())
    }
}

final class OriginChainCache {
    private let lock = NSLock()
    private var cache: [String: (certs: [Data], at: Date)] = [:]

    func get(host: String, port: Int, maxAge: TimeInterval = 300) throws -> [Data] {
        let key = "\(host):\(port)"
        lock.lock()
        if let c = cache[key], Date().timeIntervalSince(c.at) < maxAge {
            lock.unlock()
            return c.certs
        }
        lock.unlock()
        let certs = try OriginHTTPClient.fetchChain(host: host, port: port)
        lock.lock()
        cache[key] = (certs, Date())
        lock.unlock()
        return certs
    }

    func invalidate(host: String, port: Int) {
        lock.lock()
        cache.removeValue(forKey: "\(host):\(port)")
        lock.unlock()
    }
}
