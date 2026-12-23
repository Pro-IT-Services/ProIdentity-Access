import Foundation
import Network

// "Disable VPN on local network": whether this device is already on a VPN
// server's own network (the office), where the VPN isn't needed. The rules come
// from GET /api/v1/local-network; see server/docs/local-network-api.md.
// Nothing about the device's networks is sent anywhere or logged.

// MARK: - Reply

/// One server's checks. Every check that is set must pass.
struct LocalNetworkRule: Decodable, Equatable {
    let serverID: String
    /// nil: no public address set (check skipped); else whether the request
    /// came from one of them, as the server saw it.
    let publicIP: Bool?
    /// CIDRs the device must have an address in (empty: check skipped).
    let subnets: [String]
    /// "ip", "ip:port" or "[v6]:port" (empty: check skipped).
    let probe: String

    init(serverID: String, publicIP: Bool?, subnets: [String], probe: String) {
        self.serverID = serverID
        self.publicIP = publicIP
        self.subnets = subnets
        self.probe = probe
    }

    private enum CodingKeys: String, CodingKey {
        case serverID = "server_id"
        case publicIP = "public_ip"
        case subnets, probe
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        serverID = try c.decodeIfPresent(String.self, forKey: .serverID) ?? ""
        publicIP = try c.decodeIfPresent(Bool.self, forKey: .publicIP)
        subnets = try c.decodeIfPresent([String].self, forKey: .subnets) ?? []
        probe = try c.decodeIfPresent(String.self, forKey: .probe) ?? ""
    }

    /// The rule as it applies when the server couldn't be asked: the device's
    /// own checks are kept, a public-address check that was set has failed.
    var withoutServer: LocalNetworkRule {
        LocalNetworkRule(serverID: serverID, publicIP: publicIP == nil ? nil : false,
                         subnets: subnets, probe: probe)
    }
}

struct LocalNetworkReply: Decodable {
    let servers: [LocalNetworkRule]

    init(servers: [LocalNetworkRule]) { self.servers = servers }

    private enum CodingKeys: String, CodingKey { case servers }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        servers = try c.decodeIfPresent([LocalNetworkRule].self, forKey: .servers) ?? []
    }
}

// MARK: - Addresses

/// IP literals only: nothing here resolves a name.
enum IPLiteral {
    private static let ipv4Chars = Set("0123456789.")
    private static let ipv6Chars = Set("0123456789abcdefABCDEF:.")

    /// Network-order bytes of an IPv4 address.
    static func ipv4(_ text: String) -> [UInt8]? {
        guard !text.isEmpty, text.allSatisfy({ ipv4Chars.contains($0) }),
              let address = IPv4Address(text) else { return nil }
        return [UInt8](address.rawValue)
    }

    /// Network-order bytes of an IPv6 address (no zone, no brackets).
    static func ipv6(_ text: String) -> [UInt8]? {
        guard text.contains(":"), text.allSatisfy({ ipv6Chars.contains($0) }),
              let address = IPv6Address(text) else { return nil }
        return [UInt8](address.rawValue)
    }

    /// 4 bytes for IPv4, 16 for IPv6.
    static func bytes(_ text: String) -> [UInt8]? {
        ipv4(text) ?? ipv6(text)
    }
}

/// An address range such as 192.168.100.0/24 or fd00::/64. A plain address
/// is a range of one.
struct IPNetwork: Equatable {
    let bytes: [UInt8]
    let prefix: Int

    init?(cidr: String) {
        let parts = cidr.trimmingCharacters(in: .whitespacesAndNewlines)
            .split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2,
              let bytes = IPLiteral.bytes(String(parts[0])) else { return nil }
        let maxBits = bytes.count * 8
        var prefix = maxBits
        if parts.count == 2 {
            guard let p = Int(parts[1]), p >= 0, p <= maxBits else { return nil }
            prefix = p
        }
        self.bytes = bytes
        self.prefix = prefix
    }

    func contains(_ address: [UInt8]) -> Bool {
        guard address.count == bytes.count else { return false }
        var remaining = prefix
        var i = 0
        while remaining > 0 && i < bytes.count {
            let mask: UInt8 = remaining >= 8 ? 0xFF : ~(UInt8.max >> remaining)
            if address[i] & mask != bytes[i] & mask { return false }
            remaining -= 8
            i += 1
        }
        return true
    }
}

/// The "address to reach": `ip` (ping) or `ip:port` / `[v6]:port` (TCP).
struct ProbeTarget: Hashable {
    /// The IP literal, without brackets.
    let host: String
    let isIPv6: Bool
    /// nil: a ping, which iOS can't send.
    let port: UInt16?

    /// nil when `raw` isn't an IP literal with an optional port.
    static func parse(_ raw: String) -> ProbeTarget? {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return nil }

        if text.hasPrefix("[") {
            guard let close = text.firstIndex(of: "]") else { return nil }
            let host = String(text[text.index(after: text.startIndex)..<close])
            guard IPLiteral.ipv6(host) != nil else { return nil }
            let rest = text[text.index(after: close)...]
            if rest.isEmpty { return ProbeTarget(host: host, isIPv6: true, port: nil) }
            guard rest.hasPrefix(":"), let port = parsePort(String(rest.dropFirst())) else { return nil }
            return ProbeTarget(host: host, isIPv6: true, port: port)
        }

        let colons = text.filter { $0 == ":" }.count
        if colons > 1 {
            // A bare IPv6 address: no port.
            guard IPLiteral.ipv6(text) != nil else { return nil }
            return ProbeTarget(host: text, isIPv6: true, port: nil)
        }
        if colons == 1 {
            let parts = text.split(separator: ":", omittingEmptySubsequences: false)
            let host = String(parts[0])
            guard IPLiteral.ipv4(host) != nil, let port = parsePort(String(parts[1])) else { return nil }
            return ProbeTarget(host: host, isIPv6: false, port: port)
        }
        guard IPLiteral.ipv4(text) != nil else { return nil }
        return ProbeTarget(host: text, isIPv6: false, port: nil)
    }

    private static func parsePort(_ text: String) -> UInt16? {
        guard !text.isEmpty, text.allSatisfy(\.isASCII), text.allSatisfy(\.isNumber),
              let value = Int(text), value >= 1, value <= 65535 else { return nil }
        return UInt16(value)
    }
}

// MARK: - Evaluation (pure)

enum LocalNetworkEvaluator {
    /// What the checks that need no network traffic say about one server.
    enum Verdict: Equatable {
        case notLocal
        case local
        /// Local if this address answers.
        case needsProbe(ProbeTarget)
    }

    /// Public address and subnets, and whether a probe is still needed.
    /// `interfaceAddresses`: the device's addresses (4 or 16 bytes) on
    /// interfaces that are up, not loopback and not a VPN tunnel.
    static func verdict(for rule: LocalNetworkRule, interfaceAddresses: [[UInt8]]) -> Verdict {
        guard !rule.serverID.isEmpty else { return .notLocal }
        var checked = false

        if let publicIP = rule.publicIP {
            guard publicIP else { return .notLocal }
            checked = true
        }

        let subnets = rule.subnets
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        if !subnets.isEmpty {
            // A range that doesn't parse can't match: when in doubt, offer the VPN.
            let networks = subnets.compactMap(IPNetwork.init(cidr:))
            let inside = networks.contains { network in
                interfaceAddresses.contains { network.contains($0) }
            }
            guard inside else { return .notLocal }
            checked = true
        }

        let probe = rule.probe.trimmingCharacters(in: .whitespacesAndNewlines)
        if !probe.isEmpty {
            guard let target = ProbeTarget.parse(probe) else { return .notLocal }
            if target.port != nil { return .needsProbe(target) }
            // Without a port it's a ping, which iOS can't send: skipped as if
            // not set. Alone it never makes a server local (`checked` stays).
        }

        return checked ? .local : .notLocal
    }

    /// The servers whose network this device is on. Probes run in parallel,
    /// each address once. While a tunnel of this app is up or connecting
    /// nothing is local: the results would describe the tunnel.
    static func localServers(
        rules: [LocalNetworkRule],
        interfaceAddresses: [[UInt8]],
        tunnelActive: Bool,
        probe: @escaping @Sendable (ProbeTarget) async -> Bool
    ) async -> Set<String> {
        guard !tunnelActive else { return [] }

        var local = Set<String>()
        var probes: [ProbeTarget: [String]] = [:]
        for rule in rules {
            switch verdict(for: rule, interfaceAddresses: interfaceAddresses) {
            case .notLocal:
                continue
            case .local:
                local.insert(rule.serverID)
            case .needsProbe(let target):
                probes[target, default: []].append(rule.serverID)
            }
        }
        guard !probes.isEmpty else { return local }

        let answered = await withTaskGroup(of: (ProbeTarget, Bool).self, returning: Set<ProbeTarget>.self) { group in
            for target in probes.keys {
                group.addTask { (target, await probe(target)) }
            }
            var reached = Set<ProbeTarget>()
            for await result in group where result.1 {
                reached.insert(result.0)
            }
            return reached
        }
        for target in answered {
            local.formUnion(probes[target] ?? [])
        }
        return local
    }
}

// MARK: - Device side

enum DeviceInterfaces {
    /// Interface name prefixes of tunnels (WireGuard and system VPNs show as
    /// utun on iOS), plus legacy tunnel types.
    private static let tunnelPrefixes = ["utun", "ipsec", "ppp", "tun", "tap", "gif", "stf", "wg"]

    static func isTunnel(_ name: String) -> Bool {
        tunnelPrefixes.contains { name.hasPrefix($0) }
    }

    /// The device's own addresses on interfaces that are up, not loopback and
    /// not a VPN tunnel. Kept in memory only.
    static func addresses() -> [[UInt8]] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }

        var result: [[UInt8]] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            let ifa = current.pointee
            cursor = ifa.ifa_next

            let flags = Int32(truncatingIfNeeded: ifa.ifa_flags)
            guard flags & IFF_UP != 0, flags & IFF_LOOPBACK == 0,
                  let namePointer = ifa.ifa_name,
                  !isTunnel(String(cString: namePointer)),
                  let sa = ifa.ifa_addr else { continue }

            switch Int32(sa.pointee.sa_family) {
            case AF_INET:
                let bytes = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { pointer -> [UInt8] in
                    var address = pointer.pointee.sin_addr
                    return withUnsafeBytes(of: &address) { Array($0) }
                }
                result.append(bytes)
            case AF_INET6:
                let bytes = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { pointer -> [UInt8] in
                    var address = pointer.pointee.sin6_addr
                    return withUnsafeBytes(of: &address) { Array($0) }
                }
                result.append(bytes)
            default:
                continue
            }
        }
        return result
    }
}

/// "Does this address answer?": a TCP connection within the time limit.
/// Refused, unreachable or too slow is a no.
enum TCPProbe {
    static func check(_ target: ProbeTarget, timeout: TimeInterval = 1.5) async -> Bool {
        guard let rawPort = target.port, let port = NWEndpoint.Port(rawValue: rawPort) else { return false }
        let host: NWEndpoint.Host
        if target.isIPv6 {
            guard let address = IPv6Address(target.host) else { return false }
            host = .ipv6(address)
        } else {
            guard let address = IPv4Address(target.host) else { return false }
            host = .ipv4(address)
        }

        let connection = NWConnection(host: host, port: port, using: .tcp)
        let queue = DispatchQueue(label: "com.proidentity.access.local-network-probe")
        return await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            let outcome = ProbeOutcome(connection: connection, continuation: continuation)
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    outcome.finish(true)
                case .waiting, .failed, .cancelled:
                    // Refused or no route shows as waiting: don't wait for a retry.
                    outcome.finish(false)
                default:
                    break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) {
                outcome.finish(false)
            }
        }
    }
}

/// Resumes the probe exactly once and closes its connection. Only touched on
/// the probe's serial queue.
private final class ProbeOutcome: @unchecked Sendable {
    private var connection: NWConnection?
    private var continuation: CheckedContinuation<Bool, Never>?

    init(connection: NWConnection, continuation: CheckedContinuation<Bool, Never>) {
        self.connection = connection
        self.continuation = continuation
    }

    func finish(_ reached: Bool) {
        guard let continuation else { return }
        self.continuation = nil
        let connection = self.connection
        self.connection = nil
        connection?.stateUpdateHandler = nil
        connection?.cancel()
        continuation.resume(returning: reached)
    }
}
