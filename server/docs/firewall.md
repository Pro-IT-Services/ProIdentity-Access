# Ports and firewall

| Port | For | Open to |
| --- | --- | --- |
| `443/tcp` | Web panel and apps | Everybody who uses the VPN, so mostly the internet |
| `51820-51840/udp` | The VPN. Only the ports that you have given to your VPN servers | The same |
| `80/tcp` | Only with a web proxy, for its certificate | The internet |
| `7443/tcp` | Remote management: computers and admins in the local network and in the VPN | The local network. **Never the internet.** In the VPN the server opens it by itself |
| `51850/udp` | Remote management for computers outside. It answers only when an admin chooses that in the panel | The internet, if you use it |
| `8080/tcp` | The server without encryption, for a web proxy | Only this machine (`127.0.0.1`), or the proxy |

Behind a router, forward the UDP ports and 443 to the server.

- **The rules of the server come first.** It puts its own ones for VPN traffic at the top of `iptables`, and puts them back if another
  program moves them. So rules of ufw, of Docker's `DOCKER-USER` or of your own scripts don't limit what people in the VPN reach.
  Use resources and bundles in the panel for that.
- **On the server itself** people in the VPN reach only ping, DNS and what you have given them. `PROIDENTITY_WG_INPUT_FILTER=off`
  switches this filter off.
- **Remote management over the VPN** needs no resource and no setting. While it is on, the server lets exactly its port (`7443/tcp`,
  or the one that you have chosen) through at its own addresses, and only for people who may use remote management and for computers
  that somebody has let in, whoever works there. For everybody else it stays closed. Taking a right away, removing a computer and
  switching off count at once. A resource that you have made for this port meanwhile does no harm, and you can delete it.
  With `PROIDENTITY_WG_INPUT_FILTER=off` everybody in the VPN reaches the port, and the panel says so. Without a certificate of
  this server nobody gets any further there.
- **Computers find the server in the local network by themselves,** also behind a web proxy whose machine alone reaches the web port of the server. New ones ask at `7443/tcp`, too, so no further port is needed. Between two networks of your company, let `7443/tcp` through to the server. If a computer doesn't get there, it takes the web address, as before.
- **Docker opens ports itself,** past ufw. With "everything with Docker" these are 443/tcp and 51820-51840/udp.
- **The parts of remote management with Docker** are there from the beginning on a new server, and on an updated one after
  `sudo proidentity remote on`. Then Docker also opens 7443/tcp at the address of the machine in the local network, or, if it has only a
  public address, 51850/udp to the internet. Nobody gets an answer there until an admin switches remote management on. The container
  `guard` sets rules in the firewall of the machine from the start: they hold back only relay and tunnel.
  `sudo proidentity remote off` closes these ports and takes the containers away. The rules stay until the machine starts anew.
- **From the server outwards:** `github.com` for updates, `database.clamav.net` for the signatures of the scanner,
  and our service `verify.proidentity.cloud` only if you switch on approvals on the phone. Nothing else.
