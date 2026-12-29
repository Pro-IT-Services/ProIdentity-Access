# When something doesn't work

First of all:

```sh
sudo proidentity status
```

| | Without Docker | With Docker |
| --- | --- | --- |
| What the server says | `sudo journalctl -u proidentity -n 200 --no-pager` | `sudo docker logs --tail 200 proidentity-server` |
| What the database says | `sudo journalctl -u mariadb -n 50 --no-pager` | `sudo docker logs --tail 50 proidentity-db` |
| What the set-up has done | Its own output | `sudo less /var/log/proidentity-setup.log` |

**The set-up was broken off.** Run the same line again. It goes on where it was.

**"This machine has … MB of memory, and this needs …".** Give the machine more, or some swap.

**The browser warns of the certificate.** At an IP address that is right: the server has made it itself. The app shows its code and asks once. With
a domain you need a [web proxy](reverse-proxy.md).

**The app says that it is another server.** Compare the code with `sudo proidentity status`. If it isn't the same, somebody may be in between: don't
go on. After a new installation the code is another one.

**The page can't be reached.** Is port 443 open in the firewall of the machine and at your provider, and forwarded in the router? Does another
program have it: `sudo ss -ltnp 'sport = :443'`. If one had it during the set-up, the server has left its own HTTPS off. Free the port, write
`PROIDENTITY_HTTPS_PORT=443` into the [settings](settings.md) and run `sudo proidentity restart`.

**People sign in, but the VPN doesn't connect, or nothing answers in it**

1. The UDP port of this VPN server must be open and forwarded. With Docker it has to be from 51820 to 51840.
2. `wg show` (package `wireguard-tools`) names each connection. If "latest handshake" is missing, no packet of the device arrives.
3. Has the person a bundle with the resource, for this server? System, Denials in the panel shows what was refused.

**The server doesn't start and names the storage key.** Put your copy of `storage.key` back. [Storage key](storage-key.md) has the details, also for a
lost one.

**No `/dev/net/tun`,** for example in an LXC container: with Docker the VPN needs it, `test -c /dev/net/tun && echo there`. On the Proxmox host, in the settings of
the container:

```text
lxc.cgroup2.devices.allow: c 10:200 rwm
lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file
```

A [virtual machine](../proxmox/README.md) is simpler.

**Remote management** says itself on its page in the panel what is missing, with the command for it. `sudo proidentity remote status` shows the same.

**The scanner doesn't come.** With Docker: `sudo proidentity scanner status`. On a machine of its own: `sudo proidentity-scanner status`.

**Nothing of this helps:** write an [issue](https://github.com/Pro-IT-Services/ProIdentity-Access/issues), without passwords, keys and names.
