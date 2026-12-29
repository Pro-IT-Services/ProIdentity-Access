# Proxmox VM Installer

`proidentity-vm.sh` creates a Debian 13 VM on a Proxmox VE host and installs
ProIdentity Access inside the guest on first boot.

Run it from the Proxmox VE host shell as `root`:

```sh
bash -c "$(curl -fsSL https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest/download/proidentity-vm.sh)"
```

Then it checks the signature of the ProIdentity Access package, already on the
Proxmox host. If the package is refused, no VM is made. This needs OpenSSL 3, so
Proxmox VE 8 or newer. The script itself comes from GitHub without a signature: see
[Check by hand](../docs/check-by-hand.md) for a way without it.

The script uses `dialog` and asks for all required values before it creates the
VM:

- VM ID, name, storage, bridge, VLAN, disk, CPU, and memory
- DHCP or static guest IP settings
- ProIdentity release repository and version
- public URL
- HTTPS with a domain through a web proxy, or at the IP address with the server's
  own certificate
- HTTP port
- MariaDB database name, user, and password
- JWT secret
- initial admin username, password, and email
- guest SSH username and password

If database user, database password, JWT secret, admin password, or SSH password
are left empty, the script generates safe random values and shows them in the
final summary.

The VM uses Debian 13 cloud-init and runs a first-boot setup script that:

- installs MariaDB, WireGuard tools, qemu guest agent, SSH, and sudo
- creates the database and database user
- downloads the ProIdentity Access package and checks its signature again
- writes `/etc/proidentity/config.yaml`
- writes `/etc/proidentity/proidentity.env`
- enables IP forwarding
- enables and starts `proidentity.service`

Setup logs inside the VM:

```text
/root/proidentity-firstboot.log
/root/proidentity-install-summary.txt
```

The first start of the server makes `/etc/proidentity/storage.key`, which encrypts
the secrets in the database. Copy it to a safe place outside the VM, apart from
the database backups: without it, everyone has to set up 2FA and devices again. A
backup or snapshot of the whole VM has the database and the key in it, so protect
it like the VM itself. See [Storage key](../docs/storage-key.md).

The script installs the release it belongs to, so load it anew each time. It checks
the Debian image with the list of checksums (`SHA512SUMS`) beside it.

## Reverse Proxy

For a server with a domain. It listens only inside the VM:

```yaml
server:
  host: "127.0.0.1"
  port: 8080
```

So the proxy must run in the VM too. After the first boot, install Nginx and a
certificate there:

```sh
sudo apt install -y nginx certbot python3-certbot-nginx
```

Then set up the site as in [A domain and a web proxy](../docs/reverse-proxy.md). It
forwards to `http://127.0.0.1:8080`.

## Without A Web Proxy

The server has HTTPS at port 443 itself, at `https://<vm-ip>`, with a certificate of
its own. The browser warns you, and the Access app asks whether the code is the one
of your server. It stands in `/root/proidentity-install-summary.txt` in the VM. For
a proxy later see [A domain and a web proxy](../docs/reverse-proxy.md).

## Update, Backup, Restore

In the VM, as on every other server: `sudo proidentity update`, `backup`, `restore FILE`
and `status`.

## Changing The VM Later

After the first boot, cloud-init is switched off in the VM. Otherwise, a new IP
address, DNS server or MAC address in Proxmox would run the setup again and reset
the SSH password and keys. So change the network, passwords and disk size inside
the VM, not on the Cloud-Init tab in Proxmox.

VMs made with an earlier version of this script don't have that protection. Run
this in them once:

```sh
sudo touch /etc/cloud/cloud-init.disabled
```

## Notes

- This is VM-first because WireGuard in LXC depends on host-specific TUN and
  capability settings.
- The Proxmox `local` storage must allow `snippets` content for the cloud-init
  user-data file.
- The VM must be able to reach GitHub and Debian package repositories on first
  boot.
