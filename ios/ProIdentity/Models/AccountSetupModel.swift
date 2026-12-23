import Foundation
import Observation
import CryptoKit
import UIKit
import CoreImage
import CoreImage.CIFilterBuiltins

/// Account setup required by the server (`require_2fa`): the person's own
/// password, then two-factor authentication, before anything else works.
/// Only the steps the server asks for are shown.
@MainActor
@Observable
final class AccountSetupModel {
    enum Step: Equatable { case intro, password, twoFactor, done }

    /// What the ProIdentity enrolment returned.
    struct Enrollment {
        var email: String
        var accountCreated: Bool
        var otpauthURL: String
        var qrImage: UIImage?
    }

    private(set) var step: Step = .intro
    private(set) var needs: AccountSetup
    private(set) var loading = false
    var error: String?

    // Own password. The current one is the password typed at sign-in, kept in
    // memory only; asked for when there was no sign-in (e.g. after a relaunch).
    var currentPassword: String
    let hasSignInPassword: Bool
    var newPassword = ""
    var confirmPassword = ""

    // Authenticator app
    private(set) var totpSecret: String?
    private(set) var totpURI: String?
    private(set) var totpQR: UIImage?

    // ProIdentity app
    private(set) var enrollment: Enrollment?

    var code = ""

    @ObservationIgnored var onFinished: (() -> Void)?
    @ObservationIgnored var onSignOut: (() -> Void)?
    /// The session ended while setting up: `true` = device revoked.
    @ObservationIgnored var onSessionEnded: ((Bool) -> Void)?

    init(needs: AccountSetup, signInPassword: String) {
        self.needs = needs
        currentPassword = signInPassword
        hasSignInPassword = !signInPassword.isEmpty
    }

    var email: String {
        if let enrolled = enrollment?.email, !enrolled.isEmpty { return enrolled }
        return needs.email
    }

    /// The server said more about what's needed (another 403, or GET /auth/setup).
    func update(_ new: AccountSetup) {
        var merged = new
        if merged.email.isEmpty { merged.email = needs.email }
        needs = merged
    }

    // MARK: - Steps

    /// Refreshes what's needed (and the email) from the server.
    func loadStatus() async {
        do {
            let key = try ManagedClient.shared.aesKey()
            let resp = try await ManagedClient.shared.setupStatus(aesKey: key)
            update(AccountSetup(resp))
            if resp["required"] as? Bool == false, step == .intro {
                step = .done
            }
        } catch {
            // The intro works with what's known; only a lost session matters here.
            if endsSession(error) { return }
        }
    }

    func begin() {
        error = nil
        advance()
    }

    private func advance() {
        code = ""
        error = nil
        if needs.password { step = .password }
        else if needs.twoFactor { step = .twoFactor }
        else { step = .done }
    }

    func finish() {
        onFinished?()
    }

    func signOut() {
        onSignOut?()
    }

    // MARK: - Own password

    func changePassword() async {
        error = nil
        guard !currentPassword.isEmpty else {
            error = String(localized: "Enter the password you signed in with.")
            return
        }
        guard newPassword.count >= 8 else {
            error = String(localized: "Use at least 8 characters.")
            return
        }
        guard newPassword == confirmPassword else {
            error = String(localized: "The passwords don't match.")
            return
        }
        guard newPassword != currentPassword else {
            error = String(localized: "Choose a password different from the one you were given.")
            return
        }
        loading = true
        defer { loading = false }
        do {
            let key = try ManagedClient.shared.aesKey()
            let resp = try await ManagedClient.shared.changePassword(current: currentPassword, new: newPassword, aesKey: key)
            try storeToken(resp)
            currentPassword = ""
            newPassword = ""
            confirmPassword = ""
            needs.password = false
            advance()
        } catch {
            report(error)
        }
    }

    // MARK: - Authenticator app (TOTP)

    func startTOTP() async {
        guard totpURI == nil, !loading else { return }
        error = nil
        loading = true
        defer { loading = false }
        do {
            let key = try ManagedClient.shared.aesKey()
            let resp = try await ManagedClient.shared.totpSetup(aesKey: key)
            guard let uri = resp["uri"] as? String, !uri.isEmpty else {
                throw APIError.serverError(String(localized: "The server didn't send an authenticator key. Try again."))
            }
            totpSecret = resp["secret"] as? String ?? ""
            totpURI = uri
            totpQR = Self.qrCode(for: uri)
        } catch {
            report(error)
        }
    }

    func confirmTOTP() async {
        await confirm { code, key in
            try await ManagedClient.shared.totpConfirm(code: code, aesKey: key)
        } wrongCode: {
            String(localized: "That code didn't work. Check your authenticator and try again.")
        }
    }

    // MARK: - ProIdentity app

    func enrollProIdentity() async {
        guard !loading else { return }
        error = nil
        loading = true
        defer { loading = false }
        do {
            let key = try ManagedClient.shared.aesKey()
            let resp = try await ManagedClient.shared.proIdentityEnroll(aesKey: key)
            let url = resp["otpauth_url"] as? String ?? ""
            let dataURL = resp["qr_data_url"] as? String ?? ""
            guard !url.isEmpty || !dataURL.isEmpty else {
                throw APIError.serverError(String(localized: "The server didn't send an enrolment. Try again."))
            }
            enrollment = Enrollment(
                email: resp["email"] as? String ?? "",
                accountCreated: resp["account_created"] as? Bool ?? false,
                otpauthURL: url,
                qrImage: Self.image(fromDataURL: dataURL) ?? (url.isEmpty ? nil : Self.qrCode(for: url))
            )
        } catch {
            report(error)
        }
    }

    func confirmProIdentity() async {
        await confirm { code, key in
            try await ManagedClient.shared.proIdentityConfirm(code: code, aesKey: key)
        } wrongCode: {
            String(localized: "That code didn't work. Check the code in the ProIdentity app and try again.")
        }
    }

    // MARK: - Helpers

    private func confirm(_ call: (String, SymmetricKey) async throws -> [String: Any],
                         wrongCode: () -> String) async {
        let digits = code.filter(\.isNumber)
        guard digits.count == 6 else {
            error = String(localized: "Enter the 6-digit code.")
            return
        }
        guard !loading else { return }
        error = nil
        loading = true
        defer { loading = false }
        do {
            let key = try ManagedClient.shared.aesKey()
            let resp = try await call(digits, key)
            try storeToken(resp)
            needs.twoFactor = false
            advance()
        } catch {
            code = ""
            if case APIError.requestFailed(let status, _) = error, status == 400 {
                self.error = wrongCode()
            } else {
                report(error)
            }
        }
    }

    /// Each step replaces the session token: the old one stops working.
    private func storeToken(_ resp: [String: Any]) throws {
        guard let token = resp["token"] as? String, !token.isEmpty else {
            throw APIError.serverError(String(localized: "The server didn't return a session. Try again."))
        }
        AppSettings.shared.token = token
    }

    private func report(_ error: Error) {
        if endsSession(error) { return }
        if case APIError.setupRequired(let new) = error {
            update(new)
        }
        self.error = UserMessage.from(error)
    }

    /// A revoked device or an invalid session can't continue setting up.
    private func endsSession(_ error: Error) -> Bool {
        switch error {
        case APIError.deviceRevoked:
            onSessionEnded?(true)
            return true
        case APIError.authInvalid:
            onSessionEnded?(false)
            return true
        default:
            return false
        }
    }

    /// QR code of `text`, rendered on the device (the key never leaves it).
    static func qrCode(for text: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        guard let cgImage = CIContext().createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }

    /// Decodes "data:image/png;base64,...".
    static func image(fromDataURL value: String) -> UIImage? {
        guard value.hasPrefix("data:"), let comma = value.firstIndex(of: ",") else { return nil }
        let base64 = String(value[value.index(after: comma)...])
        guard let data = Data(base64Encoded: base64, options: .ignoreUnknownCharacters) else { return nil }
        return UIImage(data: data)
    }
}
