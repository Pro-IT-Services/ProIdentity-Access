import Foundation
import CryptoKit

/// HTTP client for the management server — replaces ManagedClient.kt
class ManagedClient {
    static let shared = ManagedClient()
    private let session: URLSession
    /// For calls the server forwards to another service (ProIdentity
    /// enrolment), which may take up to 20 seconds on the server alone.
    private let slowSession: URLSession

    init() {
        let config = URLSessionConfiguration.default
        // Fail fast on a dead server instead of waiting in silence.
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 20
        self.session = URLSession(configuration: config)
        let slow = URLSessionConfiguration.default
        slow.timeoutIntervalForRequest = 40
        slow.timeoutIntervalForResource = 45
        self.slowSession = URLSession(configuration: slow)
    }

    // MARK: - Request builder
    private func makeRequest(_ path: String, method: String = "GET", body: Any? = nil,
                              token: String? = nil, deviceID: String? = nil,
                              aesKey: SymmetricKey? = nil) throws -> URLRequest {
        let serverURL = AppSettings.shared.serverURL
        try validateBaseURL(serverURL)
        guard let url = URL(string: serverURL.trimmingCharacters(in: .whitespaces) + "/api/v1" + path) else {
            throw APIError.invalidURL
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("ProIdentity-Access", forHTTPHeaderField: "User-Agent")
        if let t = token { req.setValue("Bearer \(t)", forHTTPHeaderField: "Authorization") }
        if let d = deviceID { req.setValue(d, forHTTPHeaderField: "X-Device-ID") }

        if let body = body {
            if let key = aesKey {
                let aad = (deviceID ?? AppSettings.shared.deviceID).data(using: .utf8) ?? Data()
                let encrypted = try DeviceCrypto.shared.encryptJSON(body, key: key, aad: aad)
                req.httpBody = encrypted.data(using: .utf8)
            } else {
                req.httpBody = try JSONSerialization.data(withJSONObject: body)
            }
        }
        return req
    }

    /// `relayedErrors`: a 502 from this call carries our server's own message
    /// about the service behind it (show it), not a proxy failure.
    private func perform(_ req: URLRequest, aesKey: SymmetricKey? = nil, slow: Bool = false,
                         relayedErrors: Bool = false) async throws -> Any {
        let (data, response) = try await (slow ? slowSession : session).data(for: req)
        guard let http = response as? HTTPURLResponse else { throw APIError.invalidResponse }
        let authenticatedRequest = req.value(forHTTPHeaderField: "Authorization")?.isEmpty == false
        let aad = AppSettings.shared.deviceID.data(using: .utf8) ?? Data()

        // Encrypted endpoints encrypt their errors too, so decrypt before
        // reading either. Some errors (e.g. a revoked device) come back plain.
        var decrypted: Data?
        if let key = aesKey, !data.isEmpty, let envelope = String(data: data, encoding: .utf8),
           let plain = try? DeviceCrypto.shared.decrypt(envelope: envelope, key: key, aad: aad) {
            decrypted = plain.data(using: .utf8)
        }
        let body = decrypted ?? data

        guard (200..<300).contains(http.statusCode) else {
            let json = try? JSONSerialization.jsonObject(with: body) as? [String: Any]
            // The account must be set up (own password, 2FA) before anything
            // else works: open the setup wizard, keep the session.
            if http.statusCode == 403, authenticatedRequest, json?["code"] as? String == "setup_required" {
                throw APIError.setupRequired(AccountSetup(json?["setup"] as? [String: Any]))
            }
            throw Self.classifyError(status: http.statusCode, message: json?["error"] as? String,
                                     authenticated: authenticatedRequest, relayed: relayedErrors)
        }

        // A success that isn't ours: a captive portal's login page, for example.
        if decrypted == nil, (try? JSONSerialization.jsonObject(with: data)) == nil {
            throw APIError.unavailable(status: http.statusCode)
        }
        if let key = aesKey {
            if let decrypted { return try JSONSerialization.jsonObject(with: decrypted) }
            // Surface the decryption error itself.
            let plain = try DeviceCrypto.shared.decrypt(envelope: String(data: data, encoding: .utf8) ?? "", key: key, aad: aad)
            return try JSONSerialization.jsonObject(with: plain.data(using: .utf8)!)
        }
        return try JSONSerialization.jsonObject(with: data)
    }

    /// The 401 messages that mean the login itself is no longer valid
    /// (Authenticate on the server). Every other 401 is about the request, such
    /// as a wrong 2FA code, and must not sign the user out.
    private static let sessionRejected: Set<String> = ["missing token", "invalid token", "user disabled", "decryption failed"]

    /// What an error response means for the app. `message` is the "error" field
    /// of our server's JSON; it is nil when something else answered, so a proxy's
    /// 401 or 403 page can't end a session or wipe the device.
    static func classifyError(status: Int, message: String?, authenticated: Bool, relayed: Bool = false) -> APIError {
        let lower = message?.lowercased() ?? ""
        if status == 401, lower == "device revoked" || lower == "unknown device" {
            return .deviceRevoked
        }
        if status == 401, authenticated, sessionRejected.contains(lower) {
            return .authInvalid
        }
        guard let message, !message.isEmpty, status < 500 || (relayed && status == 502) else {
            return .unavailable(status: status)
        }
        return .requestFailed(status: status, message: message.prefix(1).uppercased() + message.dropFirst())
    }

    /// Whether `error` means the server couldn't be used right now. It says
    /// nothing about the session or this device: keep both and try again later.
    static func isUnavailable(_ error: Error) -> Bool {
        if let urlError = error as? URLError { return urlError.code != .cancelled }
        if case APIError.unavailable(_) = error { return true }
        return false
    }

    /// The HTTP status behind an outage, 0 when nothing answered.
    static func unavailableStatus(_ error: Error) -> Int {
        if case APIError.unavailable(let status) = error { return status }
        return 0
    }

    // MARK: - Endpoints
    func register(serverURL: String, deviceName: String, publicKey: String) async throws -> [String: Any] {
        try validateBaseURL(serverURL)
        guard let url = URL(string: serverURL.trimmingCharacters(in: .whitespaces) + "/api/v1/register") else {
            throw APIError.invalidURL
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("ProIdentity-Access", forHTTPHeaderField: "User-Agent")
        req.httpBody = try JSONSerialization.data(withJSONObject: [
            "device_name": deviceName,
            "client_public_key": publicKey
        ])
        let (data, response) = try await session.data(for: req)
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            throw APIError.serverError(Self.errorMessage(data, status: http.statusCode))
        }
        return try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
    }

    /// The server replies {"error": "..."}; show that instead of raw JSON.
    private static func errorMessage(_ data: Data, status: Int) -> String {
        if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let msg = json["error"] as? String, !msg.isEmpty {
            return msg.prefix(1).uppercased() + msg.dropFirst()
        }
        if let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !text.isEmpty, text.count < 200, !text.hasPrefix("<"), !text.hasPrefix("{\"ct\"") {
            return text
        }
        return String(localized: "The server returned an error (HTTP \(status)).")
    }

    func login(username: String, password: String, totpCode: String, pushAuthID: String = "", aesKey: SymmetricKey) async throws -> [String: Any] {
        var body: [String: Any] = ["username": username, "password": password]
        if !totpCode.isEmpty { body["totp_code"] = totpCode }
        if !pushAuthID.isEmpty { body["push_auth_request_id"] = pushAuthID }
        let req = try makeRequest("/auth/login", method: "POST", body: body,
                                   deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        return try await perform(req, aesKey: aesKey) as? [String: Any] ?? [:]
    }

    func getInfo(aesKey: SymmetricKey) async throws -> [String: Any] {
        let req = try makeRequest("/info", token: AppSettings.shared.token,
                                   deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        return try await perform(req, aesKey: aesKey) as? [String: Any] ?? [:]
    }

    func listServers(aesKey: SymmetricKey) async throws -> [[String: Any]] {
        let req = try makeRequest("/servers", token: AppSettings.shared.token,
                                   deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        return try await perform(req, aesKey: aesKey) as? [[String: Any]] ?? []
    }

    /// GET /dashboards: the decrypted reply as JSON data, for `DashboardReply`
    /// and for the offline copy.
    func listDashboards(aesKey: SymmetricKey) async throws -> Data {
        let req = try makeRequest("/dashboards", token: AppSettings.shared.token,
                                   deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        let json = try await perform(req, aesKey: aesKey)
        guard json is [String: Any], JSONSerialization.isValidJSONObject(json) else {
            throw APIError.invalidResponse
        }
        return try JSONSerialization.data(withJSONObject: json)
    }

    /// GET /local-network: the decrypted reply as JSON data, for `LocalNetworkReply`.
    /// Older servers answer 404.
    func localNetwork(aesKey: SymmetricKey) async throws -> Data {
        let req = try makeRequest("/local-network", token: AppSettings.shared.token,
                                   deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        let json = try await perform(req, aesKey: aesKey)
        guard json is [String: Any], JSONSerialization.isValidJSONObject(json) else {
            throw APIError.invalidResponse
        }
        return try JSONSerialization.data(withJSONObject: json)
    }

    func createSession(serverID: String, clientPublicKey: String, totpCode: String, pushAuthID: String = "", aesKey: SymmetricKey) async throws -> [String: Any] {
        var body: [String: Any] = ["server_id": serverID, "client_public_key": clientPublicKey]
        if !totpCode.isEmpty { body["totp_code"] = totpCode }
        if !pushAuthID.isEmpty { body["push_auth_request_id"] = pushAuthID }
        let req = try makeRequest("/sessions", method: "POST", body: body,
                                   token: AppSettings.shared.token,
                                   deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        return try await perform(req, aesKey: aesKey) as? [String: Any] ?? [:]
    }

    func keepalive(sessionID: String, aesKey: SymmetricKey) async throws {
        let req = try makeRequest("/sessions/\(sessionID)/keepalive", method: "POST", body: [:],
                                   token: AppSettings.shared.token,
                                   deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        _ = try await perform(req, aesKey: aesKey)
    }

    func deleteSession(sessionID: String, aesKey: SymmetricKey) async {
        let req = try? makeRequest("/sessions/\(sessionID)", method: "DELETE",
                                    token: AppSettings.shared.token,
                                    deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        if let req = req { _ = try? await perform(req, aesKey: aesKey) }
    }

    func deleteAuthSession(aesKey: SymmetricKey) async throws {
        let req = try makeRequest("/auth/logout", method: "POST",
                                   token: AppSettings.shared.token,
                                   deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        _ = try? await perform(req, aesKey: aesKey)
    }

    // Push auth — public poll (no auth/device headers, plain JSON)
    func pollPushStatus(requestID: String) async throws -> String {
        let serverURL = AppSettings.shared.serverURL
        guard let url = URL(string: serverURL.trimmingCharacters(in: .whitespaces) + "/api/v1/auth/push-status/" + requestID) else {
            throw APIError.invalidURL
        }
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("ProIdentity-Access", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await session.data(for: req)
        let code = (response as? HTTPURLResponse)?.statusCode ?? 200
        // 404: the server no longer knows the request (expired, or restarted).
        // Other failures are transient: keep waiting.
        if code == 404 { return "expired" }
        guard (200..<300).contains(code) else { return "pending" }
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
        return json["status"] as? String ?? "pending"
    }

    // Push auth — create request (authenticated, for connect flow)
    func createPushAuth(context: String, aesKey: SymmetricKey) async throws -> [String: Any] {
        let req = try makeRequest("/auth/push", method: "POST", body: ["context": context],
                                   token: AppSettings.shared.token,
                                   deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        return try await perform(req, aesKey: aesKey) as? [String: Any] ?? [:]
    }

    // Auth check — verifies token is still valid
    func checkAuth(aesKey: SymmetricKey) async throws {
        let req = try makeRequest("/auth/me", token: AppSettings.shared.token,
                                   deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        _ = try await perform(req, aesKey: aesKey)
    }

    // MARK: - Account setup (servers that require 2FA)

    /// GET /auth/setup: what this account still has to do.
    func setupStatus(aesKey: SymmetricKey) async throws -> [String: Any] {
        let req = try makeRequest("/auth/setup", token: AppSettings.shared.token,
                                   deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        return try await perform(req, aesKey: aesKey) as? [String: Any] ?? [:]
    }

    /// Replies {"ok": true, "token": "..."}: the old token stops working.
    func changePassword(current: String, new: String, aesKey: SymmetricKey) async throws -> [String: Any] {
        let req = try makeRequest("/auth/change-password", method: "POST",
                                   body: ["current_password": current, "new_password": new],
                                   token: AppSettings.shared.token,
                                   deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        return try await perform(req, aesKey: aesKey) as? [String: Any] ?? [:]
    }

    /// Replies {"secret": "BASE32", "uri": "otpauth://..."}.
    func totpSetup(aesKey: SymmetricKey) async throws -> [String: Any] {
        let req = try makeRequest("/auth/totp/setup", method: "POST", body: [String: Any](),
                                   token: AppSettings.shared.token,
                                   deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        return try await perform(req, aesKey: aesKey) as? [String: Any] ?? [:]
    }

    /// Replies {"ok": true, "token": "..."}.
    func totpConfirm(code: String, aesKey: SymmetricKey) async throws -> [String: Any] {
        let req = try makeRequest("/auth/totp/confirm", method: "POST", body: ["code": code],
                                   token: AppSettings.shared.token,
                                   deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        return try await perform(req, aesKey: aesKey) as? [String: Any] ?? [:]
    }

    /// Replies {"email", "account_created", "otpauth_url", "qr_data_url"}.
    func proIdentityEnroll(aesKey: SymmetricKey) async throws -> [String: Any] {
        let req = try makeRequest("/auth/proidentity/enroll", method: "POST", body: [String: Any](),
                                   token: AppSettings.shared.token,
                                   deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        return try await perform(req, aesKey: aesKey, slow: true, relayedErrors: true) as? [String: Any] ?? [:]
    }

    /// Replies {"ok": true, "token": "..."}.
    func proIdentityConfirm(code: String, aesKey: SymmetricKey) async throws -> [String: Any] {
        let req = try makeRequest("/auth/proidentity/confirm", method: "POST", body: ["code": code],
                                   token: AppSettings.shared.token,
                                   deviceID: AppSettings.shared.deviceID, aesKey: aesKey)
        return try await perform(req, aesKey: aesKey, slow: true, relayedErrors: true) as? [String: Any] ?? [:]
    }

    // Helper: build AES key from stored credentials
    func aesKey() throws -> SymmetricKey {
        try DeviceCrypto.shared.deriveSharedKey(
            privateKeyB64: AppSettings.shared.clientPrivateKey,
            serverPublicKeyB64: AppSettings.shared.serverPublicKey
        )
    }

    private func validateBaseURL(_ value: String) throws {
        guard let comps = URLComponents(string: value.trimmingCharacters(in: .whitespacesAndNewlines)),
              let scheme = comps.scheme?.lowercased(),
              let host = comps.host,
              !host.isEmpty else {
            throw APIError.invalidURL
        }
        let localhost = host == "localhost" || host == "127.0.0.1" || host == "::1"
        guard scheme == "https" || (scheme == "http" && localhost) else {
            throw APIError.serverError(String(localized: "Server URL must use HTTPS"))
        }
        guard comps.query == nil && comps.fragment == nil else {
            throw APIError.invalidURL
        }
    }
}

/// What an account still has to do before the server lets it do anything
/// else (`setup` in the sign-in reply and in a 403 "setup_required").
struct AccountSetup: Equatable {
    var password: Bool
    var twoFactor: Bool
    /// "totp" (any authenticator app) or "proidentity" (the ProIdentity app).
    var method: String
    var email: String

    init(password: Bool = false, twoFactor: Bool = false, method: String = "totp", email: String = "") {
        self.password = password
        self.twoFactor = twoFactor
        self.method = method
        self.email = email
    }

    init(_ json: [String: Any]?) {
        let method = json?["method"] as? String ?? ""
        self.init(
            password: json?["password"] as? Bool ?? false,
            twoFactor: json?["two_factor"] as? Bool ?? false,
            method: method.isEmpty ? "totp" : method,
            email: json?["email"] as? String ?? ""
        )
    }

    var isProIdentity: Bool { method == "proidentity" }
    var pending: Bool { password || twoFactor }
}

enum APIError: LocalizedError {
    case invalidURL, invalidResponse, deviceRevoked, authInvalid, serverError(String)
    /// The account must finish setting up (own password, 2FA) first.
    case setupRequired(AccountSetup)
    /// The server answered and refused this request.
    case requestFailed(status: Int, message: String)
    /// A proxy or captive portal answered instead of the server, or it reported
    /// a failure of its own (5xx).
    case unavailable(status: Int)
    var errorDescription: String? {
        switch self {
        case .invalidURL: return String(localized: "Invalid URL")
        case .invalidResponse: return String(localized: "Invalid response")
        case .deviceRevoked: return String(localized: "Device revoked")
        case .authInvalid: return String(localized: "Login expired or revoked")
        case .setupRequired: return String(localized: "Finish setting up your account first.")
        case .serverError(let m): return m
        case .requestFailed(_, let m): return m
        case .unavailable(let status):
            return String(localized: "The server has a problem right now (HTTP \(status)). Try again in a moment.")
        }
    }
}
