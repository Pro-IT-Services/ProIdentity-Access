import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Setup the organization requires before the account can be used: the
/// person's own password, then two-factor authentication. Shown after
/// sign-in, or when any call answers 403 "setup_required".
struct AccountSetupView: View {
    @Bindable var model: AccountSetupModel

    var body: some View {
        NavigationStack {
            Group {
                switch model.step {
                case .intro:     SetupIntroStep(model: model)
                case .password:  SetupPasswordStep(model: model)
                case .twoFactor:
                    if model.needs.isProIdentity {
                        SetupProIdentityStep(model: model)
                    } else {
                        SetupAuthenticatorStep(model: model)
                    }
                case .done:      SetupDoneStep(model: model)
                }
            }
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Sign out") { model.signOut() }
                        .disabled(model.loading)
                }
            }
        }
        .tint(Brand.primary)
        .animation(.easeInOut(duration: 0.2), value: model.step)
    }
}

// MARK: - Intro

private struct SetupIntroStep: View {
    let model: AccountSetupModel

    var body: some View {
        StepLayout(
            title: "Finish setting up your account",
            subtitle: "Your organization requires a few steps before you can use this account."
        ) {
            VStack(alignment: .leading, spacing: 12) {
                if model.needs.password {
                    SetupTaskRow(icon: "key", title: "Choose your own password",
                                 message: "Replace the password you were given.")
                }
                if model.needs.twoFactor {
                    if model.needs.isProIdentity {
                        SetupTaskRow(icon: "checkmark.shield", title: "Set up two-factor authentication",
                                     message: "Link the ProIdentity app to your account.")
                    } else {
                        SetupTaskRow(icon: "checkmark.shield", title: "Set up two-factor authentication",
                                     message: "Add your account to an authenticator app.")
                    }
                }
            }
            if let error = model.error {
                NoticeCard(tone: .error, title: error)
            }
        } footer: {
            LoadingButton(title: "Continue") { model.begin() }
        }
        .task { await model.loadStatus() }
    }
}

private struct SetupTaskRow: View {
    let icon: String
    let title: LocalizedStringKey
    let message: LocalizedStringKey

    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: icon)
                .font(.title3)
                .foregroundStyle(Brand.primary)
                .frame(width: 44, height: 44)
                .background(Brand.primary.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.body.weight(.semibold))
                Text(message).font(.subheadline).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(16)
        .card(radius: 16)
        .accessibilityElement(children: .combine)
    }
}

// MARK: - Own password

private struct SetupPasswordStep: View {
    @Bindable var model: AccountSetupModel
    @FocusState private var focus: Field?
    private enum Field { case current, new, confirm }

    var body: some View {
        StepLayout(
            title: "Choose your password",
            subtitle: "Use at least 8 characters, different from the password you were given."
        ) {
            VStack(spacing: 14) {
                if !model.hasSignInPassword {
                    BrandField(label: "Password you signed in with") {
                        SecureField("Current password", text: $model.currentPassword)
                            .textContentType(.password)
                            .submitLabel(.next)
                            .focused($focus, equals: .current)
                            .onSubmit { focus = .new }
                    }
                }
                BrandField(label: "New password") {
                    SecureField("New password", text: $model.newPassword)
                        .textContentType(.newPassword)
                        .submitLabel(.next)
                        .focused($focus, equals: .new)
                        .onSubmit { focus = .confirm }
                }
                BrandField(label: "Confirm new password") {
                    SecureField("Confirm new password", text: $model.confirmPassword)
                        .textContentType(.newPassword)
                        .submitLabel(.done)
                        .focused($focus, equals: .confirm)
                        .onSubmit { save() }
                }
            }
            if let error = model.error {
                NoticeCard(tone: .error, title: String(localized: "Couldn't change the password"), message: error)
            }
        } footer: {
            LoadingButton(title: "Save password", loading: model.loading) { save() }
                .disabled(model.newPassword.isEmpty || model.confirmPassword.isEmpty)
        }
        .onAppear { focus = model.hasSignInPassword ? .new : .current }
    }

    private func save() {
        focus = nil
        Task { await model.changePassword() }
    }
}

// MARK: - Authenticator app

private struct SetupAuthenticatorStep: View {
    @Bindable var model: AccountSetupModel
    @Environment(\.openURL) private var openURL
    @State private var openFailed = false
    @State private var copied = false
    @FocusState private var codeFocused: Bool

    var body: some View {
        StepLayout(
            title: "Set up your authenticator",
            subtitle: "Add your account to an authenticator app, such as Google Authenticator or Microsoft Authenticator."
        ) {
            if let uri = model.totpURI {
                if let url = URL(string: uri) {
                    Button {
                        openFailed = false
                        openURL(url) { accepted in openFailed = !accepted }
                    } label: {
                        Label("Open in authenticator app", systemImage: "arrow.up.forward.app")
                            .frame(maxWidth: .infinity, minHeight: 44)
                    }
                    .buttonStyle(.bordered)
                }
                if openFailed {
                    NoticeCard(tone: .warning, title: String(localized: "No authenticator app opened the link"),
                               message: String(localized: "Install an authenticator app, or scan the QR code or enter the key below."))
                }
                if let qr = model.totpQR {
                    SetupQRCard(image: qr, caption: "Or scan this code with an authenticator on another device.")
                }
                if let secret = model.totpSecret, !secret.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Key for typing in").font(.subheadline.weight(.medium)).foregroundStyle(.secondary)
                        HStack(spacing: 12) {
                            Text(verbatim: Self.grouped(secret))
                                .font(.mono)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                            Button {
                                UIPasteboard.general.setItems(
                                    [[UTType.plainText.identifier: secret]],
                                    options: [.expirationDate: Date().addingTimeInterval(120)]
                                )
                                copied = true
                            } label: {
                                Label(copied ? "Copied" : "Copy", systemImage: copied ? "checkmark" : "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                        }
                        .padding(14)
                        .card(radius: 12)
                    }
                }
                SetupCodeEntry(model: model, prompt: "Enter the 6-digit code your authenticator app shows.",
                               focused: $codeFocused) {
                    Task { await model.confirmTOTP() }
                }
            } else if model.loading {
                ProgressView().frame(maxWidth: .infinity).padding(.vertical, 32)
            }
            if let error = model.error {
                NoticeCard(tone: .error, title: error)
            }
        } footer: {
            if model.totpURI == nil {
                if !model.loading {
                    LoadingButton(title: "Try again") { Task { await model.startTOTP() } }
                }
            } else {
                LoadingButton(title: "Verify", loading: model.loading) {
                    Task { await model.confirmTOTP() }
                }
                .disabled(model.code.count != 6)
            }
        }
        .task { await model.startTOTP() }
    }

    /// "ABCD EFGH ..." for easier typing.
    private static func grouped(_ secret: String) -> String {
        var out = ""
        for (i, ch) in secret.enumerated() {
            if i > 0 && i % 4 == 0 { out.append(" ") }
            out.append(ch)
        }
        return out
    }
}

// MARK: - ProIdentity app

private struct SetupProIdentityStep: View {
    @Bindable var model: AccountSetupModel
    @Environment(\.openURL) private var openURL
    @State private var openFailed = false
    @FocusState private var codeFocused: Bool

    var body: some View {
        if let enrollment = model.enrollment {
            enrolled(enrollment)
        } else {
            explain
        }
    }

    // Before enrolment: what to prepare.
    private var explain: some View {
        StepLayout(
            title: "Set up the ProIdentity app",
            subtitle: "Your organization uses the ProIdentity app for two-factor authentication."
        ) {
            VStack(alignment: .leading, spacing: 12) {
                SetupTaskRow(icon: "arrow.down.app", title: "Install the ProIdentity app",
                             message: "Get it from the App Store on this or another phone.")
                if model.email.isEmpty {
                    SetupTaskRow(icon: "person.crop.circle", title: "Sign in with your work email",
                                 message: "Use the email address of your work account.")
                } else {
                    SetupTaskRow(icon: "person.crop.circle", title: "Sign in with your work email",
                                 message: "Use \(model.email).")
                }
                SetupTaskRow(icon: "link", title: "Link it to this account",
                             message: "Continue here to get the code that links the app.")
            }
            if let error = model.error {
                NoticeCard(tone: .error, title: String(localized: "Couldn't start the setup"), message: error)
            }
        } footer: {
            LoadingButton(title: "Continue", loading: model.loading) {
                Task { await model.enrollProIdentity() }
            }
        }
    }

    // After enrolment: link the app, then confirm with its code.
    private func enrolled(_ enrollment: AccountSetupModel.Enrollment) -> some View {
        StepLayout(
            title: "Link the ProIdentity app",
            subtitle: "Add this account in the ProIdentity app, then enter the code it shows."
        ) {
            if enrollment.accountCreated {
                NoticeCard(
                    tone: .info,
                    title: String(localized: "Your ProIdentity account was just created"),
                    message: enrollment.email.isEmpty
                        ? String(localized: "Set up the ProIdentity app with your work email first, then continue here.")
                        : String(localized: "Set up the ProIdentity app with \(enrollment.email) first, then continue here.")
                )
            }
            if let url = URL(string: enrollment.otpauthURL), !enrollment.otpauthURL.isEmpty {
                Button {
                    openFailed = false
                    openURL(url) { accepted in openFailed = !accepted }
                } label: {
                    Label("Open in ProIdentity", systemImage: "arrow.up.forward.app")
                        .frame(maxWidth: .infinity, minHeight: 44)
                }
                .buttonStyle(.bordered)
            }
            if openFailed {
                NoticeCard(tone: .warning, title: String(localized: "The ProIdentity app didn't open"),
                           message: String(localized: "Install the ProIdentity app, or scan the QR code below with it on another phone."))
            }
            if let qr = enrollment.qrImage {
                SetupQRCard(image: qr, caption: "Or scan this code in the ProIdentity app on another phone.")
            }
            SetupCodeEntry(model: model, prompt: "Enter the 6-digit code the ProIdentity app shows.",
                           focused: $codeFocused) {
                Task { await model.confirmProIdentity() }
            }
            if let error = model.error {
                NoticeCard(tone: .error, title: error)
            }
        } footer: {
            LoadingButton(title: "Verify", loading: model.loading) {
                Task { await model.confirmProIdentity() }
            }
            .disabled(model.code.count != 6)
        }
    }
}

// MARK: - Done

private struct SetupDoneStep: View {
    let model: AccountSetupModel

    var body: some View {
        StepLayout(
            title: "Your account is ready",
            subtitle: "Setup is complete. You can now use your organization's connections."
        ) {
            Image(systemName: "checkmark.shield.fill")
                .font(.system(size: 48))
                .foregroundStyle(Brand.connected)
                .frame(width: 96, height: 96)
                .background(Brand.connected.opacity(0.12), in: Circle())
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
                .accessibilityHidden(true)
        } footer: {
            LoadingButton(title: "Continue") { model.finish() }
        }
    }
}

// MARK: - Shared pieces

/// A QR code on white with a quiet zone, readable in dark mode too.
private struct SetupQRCard: View {
    let image: UIImage
    let caption: LocalizedStringKey

    var body: some View {
        VStack(spacing: 10) {
            Image(uiImage: image)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .frame(maxWidth: 200, maxHeight: 200)
                .padding(14)
                .background(Color.white, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .accessibilityLabel("QR code")
            Text(caption)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity)
        .padding(16)
        .card(radius: 16)
    }
}

/// Six-digit code entry that submits itself when complete.
private struct SetupCodeEntry: View {
    @Bindable var model: AccountSetupModel
    let prompt: LocalizedStringKey
    var focused: FocusState<Bool>.Binding
    let submit: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(prompt).font(.subheadline.weight(.medium)).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            OTPField(code: $model.code, isError: model.error != nil)
                .focused(focused)
                .onChange(of: model.code) { _, new in
                    if new.count == 6 && !model.loading { submit() }
                }
        }
    }
}
