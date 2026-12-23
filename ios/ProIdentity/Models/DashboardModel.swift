import Foundation
import Observation
import UIKit
import CryptoKit

// MARK: - Reply (GET /api/v1/dashboards)

/// The server's reply. Every field is read leniently: the server leaves out
/// fields that don't apply, and a Go nil slice or map arrives as `null`.
struct DashboardReply: Decodable {
    let dashboards: [Dashboard]
    /// Image id -> data URL.
    let images: [String: String]
    /// Server id -> name, for "Connect to <name> first?".
    let servers: [String: String]
    /// Changes whenever anything in the reply changes.
    let version: String

    init(dashboards: [Dashboard], images: [String: String], servers: [String: String], version: String) {
        self.dashboards = dashboards
        self.images = images
        self.servers = servers
        self.version = version
    }

    static let empty = DashboardReply(dashboards: [], images: [:], servers: [:], version: "")

    private enum CodingKeys: String, CodingKey { case dashboards, images, servers, version }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        dashboards = try c.decodeIfPresent([Dashboard].self, forKey: .dashboards) ?? []
        images = try c.decodeIfPresent([String: String].self, forKey: .images) ?? [:]
        servers = try c.decodeIfPresent([String: String].self, forKey: .servers) ?? [:]
        version = try c.decodeIfPresent(String.self, forKey: .version) ?? ""
    }
}

struct Dashboard: Decodable, Identifiable {
    let id: String
    let name: String
    let description: String
    let items: [DashboardItem]
    let sections: [DashboardSection]

    private enum CodingKeys: String, CodingKey { case id, name, description, items, sections }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? ""
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        description = try c.decodeIfPresent(String.self, forKey: .description) ?? ""
        items = try c.decodeIfPresent([DashboardItem].self, forKey: .items) ?? []
        sections = try c.decodeIfPresent([DashboardSection].self, forKey: .sections) ?? []
    }

    var isEmpty: Bool { items.isEmpty && sections.allSatisfy { $0.items.isEmpty } }
}

/// Tiles of a VPN resource or bundle the person reaches.
struct DashboardSection: Decodable, Identifiable {
    /// "bundle" or "resource".
    let type: String
    let sectionID: String
    let name: String
    let items: [DashboardItem]

    var id: String { type + ":" + sectionID }

    private enum CodingKeys: String, CodingKey { case type, id, name, items }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        type = try c.decodeIfPresent(String.self, forKey: .type) ?? ""
        sectionID = try c.decodeIfPresent(String.self, forKey: .id) ?? ""
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        items = try c.decodeIfPresent([DashboardItem].self, forKey: .items) ?? []
    }
}

struct DashboardItem: Decodable, Identifiable {
    enum Kind: String { case heading, text, link, launch }

    let id: String
    /// nil for kinds this version doesn't know (newer servers): not shown.
    let kind: Kind?
    let title: String
    let description: String
    let url: String
    let icon: String
    let imageID: String
    let color: String
    let needsVPN: Bool
    let serverIDs: [String]

    private enum CodingKeys: String, CodingKey {
        case id, kind, title, description, url, icon, color
        case imageID = "image_id"
        case needsVPN = "needs_vpn"
        case serverIDs = "server_ids"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
        kind = Kind(rawValue: try c.decodeIfPresent(String.self, forKey: .kind) ?? "")
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? ""
        description = try c.decodeIfPresent(String.self, forKey: .description) ?? ""
        url = try c.decodeIfPresent(String.self, forKey: .url) ?? ""
        icon = try c.decodeIfPresent(String.self, forKey: .icon) ?? ""
        imageID = try c.decodeIfPresent(String.self, forKey: .imageID) ?? ""
        color = try c.decodeIfPresent(String.self, forKey: .color) ?? ""
        needsVPN = try c.decodeIfPresent(Bool.self, forKey: .needsVPN) ?? false
        serverIDs = try c.decodeIfPresent([String].self, forKey: .serverIDs) ?? []
    }

    var isTile: Bool { kind == .link || kind == .launch }
}

/// What the item list shows, in order: headings and notes span the full
/// width, runs of tiles between them form one grid.
enum DashboardBlock: Identifiable {
    case heading(DashboardItem)
    case note(DashboardItem)
    case tiles([DashboardItem])

    var id: String {
        switch self {
        case .heading(let item): return "h:" + item.id
        case .note(let item): return "n:" + item.id
        case .tiles(let items): return "t:" + (items.first?.id ?? "")
        }
    }

    static func build(_ items: [DashboardItem]) -> [DashboardBlock] {
        var blocks: [DashboardBlock] = []
        var run: [DashboardItem] = []
        func flush() {
            if !run.isEmpty { blocks.append(.tiles(run)); run = [] }
        }
        for item in items {
            switch item.kind {
            case .heading?:
                flush()
                if !item.title.isEmpty { blocks.append(.heading(item)) }
            case .text?:
                flush()
                if !item.title.isEmpty || !item.description.isEmpty { blocks.append(.note(item)) }
            case .link?, .launch?:
                run.append(item)
            case nil:
                continue
            }
        }
        flush()
        return blocks
    }
}

// MARK: - Model

/// Dashboards the administrator assigned to this person. Empty (and not
/// shown anywhere) unless the server returns at least one.
@MainActor
@Observable
final class DashboardModel {
    private(set) var reply: DashboardReply?
    /// Decoded once per reply version, by image id.
    private(set) var images: [String: UIImage] = [:]
    /// When the shown reply came from the server (or the cached copy was saved).
    private(set) var lastUpdated: Date?
    /// The last refresh failed: what's shown is the saved copy.
    private(set) var isStale = false
    private(set) var selectedID: String = UserDefaults.standard.string(forKey: DashboardModel.selectedKey) ?? ""

    @ObservationIgnored var onAuthFailure: ((Bool) -> Void)?
    @ObservationIgnored var onSetupRequired: ((AccountSetup) -> Void)?

    @ObservationIgnored private var inFlight = false
    /// The account whose saved copy was loaded into memory.
    @ObservationIgnored private var cacheLoadedFor: String?

    private static let selectedKey = "dashboard_selected"
    private static let directoryName = "Dashboards"

    var dashboards: [Dashboard] { reply?.dashboards ?? [] }
    var isEmpty: Bool { dashboards.isEmpty }

    /// The one shown: the last chosen, else the first.
    var current: Dashboard? {
        dashboards.first { $0.id == selectedID } ?? dashboards.first
    }

    func select(_ id: String) {
        selectedID = id
        UserDefaults.standard.set(id, forKey: Self.selectedKey)
    }

    func serverName(_ id: String) -> String? {
        guard let name = reply?.servers[id], !name.isEmpty else { return nil }
        return name
    }

    func image(for item: DashboardItem) -> UIImage? {
        item.imageID.isEmpty ? nil : images[item.imageID]
    }

    // MARK: Refresh

    func refresh() async {
        let s = AppSettings.shared
        guard s.mode == "managed", !s.token.isEmpty else {
            reset()
            return
        }
        loadCacheIfNeeded()
        guard !inFlight else { return }
        inFlight = true
        defer { inFlight = false }
        do {
            let key = try ManagedClient.shared.aesKey()
            let data = try await ManagedClient.shared.listDashboards(aesKey: key)
            let fresh = try JSONDecoder().decode(DashboardReply.self, from: data)
            // Signed out or switched account while the request ran.
            guard Self.accountKey() == cacheLoadedFor, !AppSettings.shared.token.isEmpty else { return }
            lastUpdated = Date()
            isStale = false
            // Same version: nothing changed, keep what's on screen.
            if reply == nil || fresh.version.isEmpty || fresh.version != reply?.version {
                apply(fresh)
            }
            if fresh.dashboards.isEmpty {
                deleteCache()
            } else {
                saveCache(data)
            }
        } catch {
            if Self.isCancellation(error) { return }
            if handleAuthFailure(error) { return }
            if Self.isMissingEndpoint(error) {
                // A server without dashboards: nothing to show.
                apply(.empty)
                deleteCache()
                isStale = false
                return
            }
            isStale = reply != nil
        }
    }

    /// Session ended (not a sign-out): forget what's in memory, keep the saved copy.
    func reset() {
        reply = nil
        images = [:]
        lastUpdated = nil
        isStale = false
        cacheLoadedFor = nil
    }

    /// Sign-out or device reset: forget everything, saved copies included.
    func clear() {
        reset()
        selectedID = ""
        UserDefaults.standard.removeObject(forKey: Self.selectedKey)
        if let dir = Self.cacheDirectory {
            try? FileManager.default.removeItem(at: dir)
        }
    }

    private func apply(_ fresh: DashboardReply) {
        var decoded: [String: UIImage] = [:]
        for (id, dataURL) in fresh.images {
            if let image = Self.decodeImage(dataURL) { decoded[id] = image }
        }
        images = decoded
        reply = fresh
    }

    private func handleAuthFailure(_ error: Error) -> Bool {
        switch error {
        case APIError.deviceRevoked:
            onAuthFailure?(true)
            return true
        case APIError.authInvalid:
            onAuthFailure?(false)
            return true
        case APIError.setupRequired(let needs):
            onSetupRequired?(needs)
            return true
        default:
            return false
        }
    }

    private static func isCancellation(_ error: Error) -> Bool {
        if error is CancellationError { return true }
        if let urlError = error as? URLError, urlError.code == .cancelled { return true }
        return false
    }

    /// Servers from before dashboards answer 404 (or 405).
    private static func isMissingEndpoint(_ error: Error) -> Bool {
        switch error {
        case APIError.unavailable(let status), APIError.requestFailed(let status, _):
            return status == 404 || status == 405
        default:
            return false
        }
    }

    /// "data:image/png;base64,...." -> image.
    private static func decodeImage(_ dataURL: String) -> UIImage? {
        guard dataURL.hasPrefix("data:image/"),
              let comma = dataURL.firstIndex(of: ","),
              dataURL[..<comma].hasSuffix(";base64"),
              let data = Data(base64Encoded: String(dataURL[dataURL.index(after: comma)...]),
                              options: .ignoreUnknownCharacters) else { return nil }
        return UIImage(data: data)
    }

    // MARK: Saved copy (per account, for offline use)

    private static var cacheDirectory: URL? {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent(directoryName, isDirectory: true)
    }

    /// One file per server, account and device registration.
    private static func accountKey() -> String {
        let s = AppSettings.shared
        let raw = [s.serverURL, s.username, s.deviceID].joined(separator: "\n")
        return SHA256.hash(data: Data(raw.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private static func cacheFile(for account: String) -> URL? {
        cacheDirectory?.appendingPathComponent(account + ".json")
    }

    private func loadCacheIfNeeded() {
        let account = Self.accountKey()
        guard cacheLoadedFor != account else { return }
        reset()
        cacheLoadedFor = account
        guard let file = Self.cacheFile(for: account),
              let data = try? Data(contentsOf: file),
              let cached = try? JSONDecoder().decode(DashboardReply.self, from: data) else { return }
        apply(cached)
        let attributes = try? FileManager.default.attributesOfItem(atPath: file.path)
        lastUpdated = attributes?[.modificationDate] as? Date
    }

    private func saveCache(_ data: Data) {
        guard let account = cacheLoadedFor,
              let dir = Self.cacheDirectory,
              let file = Self.cacheFile(for: account) else { return }
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            var dirURL = dir
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? dirURL.setResourceValues(values)
            try data.write(to: file, options: [.atomic, .completeFileProtection])
        } catch {
            // Only the offline copy is lost.
        }
    }

    private func deleteCache() {
        guard let account = cacheLoadedFor, let file = Self.cacheFile(for: account) else { return }
        try? FileManager.default.removeItem(at: file)
    }
}

// MARK: - Links

enum DashboardLinks {
    private static let allowedSchemes: Set<String> = ["http", "https", "mailto", "tel"]

    /// The tile's URL, if it's one a phone may open: web, mail or phone.
    static func safeURL(_ raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let url = URL(string: trimmed), isAllowed(url) else { return nil }
        return url
    }

    static func isAllowed(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(), allowedSchemes.contains(scheme) else { return false }
        if scheme == "http" || scheme == "https" {
            guard let host = url.host(), !host.isEmpty else { return false }
        }
        return true
    }
}
