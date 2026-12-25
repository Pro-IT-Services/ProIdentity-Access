# Proxmox VM Installer

`proidentity-vm.sh` creates a Debian 13 VM on a Proxmox VE host and installs
ProIdentity Access inside the guest on first boot.

Run it from the Proxmox VE host shell as `root`:

```sh
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Pro-IT-Services/ProIdentity-Access/main/server/proxmox/proidentity-vm.sh)"
```

The script uses `dialog` and asks for all required values before it creates the
VM:

- VM ID, name, storage, bridge, VLAN, disk, CPU, and memory
- DHCP or static guest IP settings
- ProIdentity release repository and version
- public URL
- web proxy with HTTPS (`127.0.0.1` listening) or direct `0.0.0.0` listening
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
- downloads and verifies the ProIdentity Access release archive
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
it like the VM itself. See "Storage Key" in `server/README.md`.

The script always offers the newest release. It stops when it can't find out
which one that is.

## Reverse Proxy

This is the recommended choice. The server listens only inside the VM:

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

Then set up the site as in "Reverse Proxy" in `server/README.md`. It forwards to
`http://127.0.0.1:8080`.

## Direct Mode, Only For A Test

Without a proxy there is no encryption: anyone on the network can read the admin
password and take over the admin panel, and the desktop and Android apps refuse
to connect. The script writes:

```yaml
server:
  host: "0.0.0.0"
  port: 8080
```

The address is then `http://<vm-ip>:8080`.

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
