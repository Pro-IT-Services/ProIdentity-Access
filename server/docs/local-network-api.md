# Disable VPN on local network: app contract

A VPN server can be set to tell the apps when a person is already on that
server's own network (the office). There the VPN isn't needed: pressing Connect
warns first, and dashboard tiles that need that server open directly.

Admins set it per VPN server (web panel: VPN Servers -> a server -> Local
network). Up to three checks; **every check that is set must pass**:

1. **Public address**: the office's public IPs/ranges. Decided by the server from
   the address the app's request comes from.
2. **Local subnets**: the device has an address in one of these ranges on a
   network interface that isn't a VPN tunnel.
3. **Address to reach**: `ip` (ping) or `ip:port` (TCP connection).

## Endpoint

`GET /api/v1/local-network`, same encryption, token and error handling as the
other `/api/v1` calls (including `setup_required`). An older server answers 404:
treat that as "no server has it on".

```json
{
  "servers": [
    {
      "server_id": "uuid",
      "public_ip": true,
      "subnets": ["192.168.100.0/24"],
      "probe": "192.168.100.1:443"
    }
  ]
}
```

- Only the person's servers that have it on are listed. A server not listed is
  never local.
- `public_ip`: `null` when no public address is set (that check is skipped),
  else whether this request came from one of them. It is decided per request,
  so fetch the endpoint for every evaluation (it is small).
- `subnets`: CIDRs, may be empty (check skipped).
- `probe`: may be absent/empty (check skipped). `ip` or `ip:port`; IPv6 with a
  port is `[addr]:port`. Never a host name; don't resolve anything.

## Evaluating on the device

A server is **local** when all of these hold:

- `public_ip` is `null` or `true`;
- `subnets` is empty, or one of the device's own addresses on an interface that
  is up, not loopback and not a VPN tunnel (WireGuard, OpenVPN/tun/tap/utun,
  the system VPN) is inside one of them;
- `probe` is empty, or it answers:
  - with a port: a TCP connection succeeds within 1.5 s (refused or timed out
    is a failure);
  - without a port: an ICMP echo is answered within 1.5 s (try twice).
    **iOS cannot ping**: there a port-less probe is skipped as if not set.
- and at least one check was actually made (on iOS a server whose only check is
  a port-less probe is never local).

If the request fails (offline, server down), reuse the last reply's `subnets`
and `probe`, but a `public_ip` check that was set counts as failed: when in
doubt, the app offers the VPN.

Send nothing about the device's networks to the server and log nothing of it.

## When to check

- **Never while a tunnel of this app is up or connecting** (any server): the
  results would describe the tunnel, not the network. Treat every server as not
  local then. No automatic disconnect when someone arrives at the office.
- After sign-in and app start, every 3 minutes while the app is active
  (desktop: while running; phones: in the foreground), when the network changes
  (Android `ConnectivityManager` callback, iOS `NWPathMonitor`), and after a
  tunnel goes down.
- **Fresh** (when the last result is older than 30 s) before acting on Connect
  or on a needs-VPN tile tap; show a short busy state, at most ~3 s. A result
  that is older or not finished by then counts as **not local**.

## Behaviour

- **Connect** on a server that is local: a dialog
  "You're on the <server name> network" / "The VPN isn't needed here: <server
  name>'s resources are reachable directly." with **Cancel** (default) and
  **Connect anyway**, which connects as usual.
- **Needs-VPN tile**: when none of its `server_ids` is connected but one of
  them is local, open the tile directly, without the "Connect first?" question,
  but only if the server itself confirmed it (`public_ip` is true). When only
  subnets or the probe match, any network could look like that: ask first
  ("Open without VPN").
- A small "On local network" note on that server where the app lists servers
  is welcome.
- All new texts in the app's 8 languages (en, sk, cs, pl, hu, de, it, es).
