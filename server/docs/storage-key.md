# Storage key

The database holds secrets that the server needs in readable form, for example the secrets behind 2FA codes. The server encrypts them with the **storage key**, a random
key in a file outside the database. Whoever steals the database, or a backup of it, gets none of these secrets without that file.

The file lies next to the server's configuration, normally `/etc/proidentity/storage.key`. The first start of a version with the storage key makes it and encrypts what is
in the database. Nobody is signed out, and nobody has to set up anything again.

**What an admin has to do:** keep a copy of the file, in another place than the backups of the database. Without the file, everyone has to set up 2FA and devices again.

## Release notes

For the release that brings the storage key, for administrators:

> **The secrets in the database are encrypted now.** 2FA secrets, VPN and device keys, assigned VPN profiles and the ProIdentity API key can't be read from a stolen
> database or backup any more.
>
> - **The first start** makes a key in `/etc/proidentity/storage.key` (Docker: in the volume `app_data`) and encrypts what is in the database. Nobody is signed out, and nobody
>   has to set up anything again. Make a backup of the database before the update, as always.
> - **Copy the key file** to a safe place after the first start, apart from the database backups. Without it nobody can read these secrets: everyone would have to set up 2FA and
>   devices again. Docker: `docker compose cp proidentity:/var/lib/proidentity/storage.key <safe place>/`
> - **Before you go back** to 0.7.38 or older, stop the server and run `/opt/proidentity/bin/proidentity storage-key decrypt`. Docker:
>   `docker compose run --rm --no-deps proidentity storage-key decrypt`. Otherwise nobody can sign in with 2FA there, no device connects, the WireGuard servers don't start, and
>   stored profiles don't open. If you restore the database backup from before the update instead, the next update needs `storage-key encrypt` once.
> - Older backups of the database still have all secrets readable. Delete those that you don't need.
>
> More, also about restoring a backup and a lost key: `docs/storage-key.md`.

## What is encrypted

| Where | What | What it is good for |
|---|---|---|
| `users.totp_secret` | Secret of the authenticator app | Makes a person's 2FA codes |
| `users.totp_pending_secret` | The same while someone sets up 2FA | Becomes the active one |
| `user_config_keys.encrypted_key` | Key of the VPN profiles that a person stored themselves | Opens `user_configs.encrypted_content` |
| `wg_servers.private_key` | Private key of a WireGuard server | Poses as the VPN server |
| `installations.server_private_key` | The server's private key for one registered device | Reads and changes what the device sends, poses as the device |
| `openvpn_profiles.config_encrypted` | Assigned OpenVPN profiles | Connects with the keys and passwords in them |
| `wireguard_profiles.config_encrypted` | Assigned WireGuard profiles | Connects with their private keys |
| `settings`: `push_auth_api_key` | API key of ProIdentity | Asks for approvals and sends alerts in your name |
| `settings`: `push_auth_protection` | Key that signs the requests to ProIdentity, from 0.8.1 on, and how the API key is used | Together with the API key: the same |
| `settings`: `openvpn_profile_key` | Key with which assigned profiles were encrypted before the storage key | Opens those from old backups |

Assigned profiles keep that older encryption inside the new one, so that going back to an older version works. The key of the profiles that a person stored was in
`users.config_key` before. Older versions overwrite what they can't use there, so the encrypted key has a table of its own, and the old column is empty. `settings` also has `storage_key_check`, a known text by
which the server sees that key and database belong together.

## What isn't, and why

| Where | Why |
|---|---|
| `users.password_hash` | A bcrypt hash. The password can't be calculated from it, but a weak one can be guessed. So a stolen database is still a reason for new passwords |
| `revoked_tokens.token_hash` | A SHA-256 hash of a sign-in that has ended |
| `passkeys` | Public keys. The private half never leaves the person's device |
| Public keys of servers, devices and sessions | Public |
| `user_configs.encrypted_content` | Already encrypted with the person's key, which is encrypted itself |
| All other settings, names, email addresses, IP addresses, resources, logs, reports | No secrets that open anything, but personal data: a backup still has to be protected |
| Dashboard links and notes | Everyone they are assigned to sees them. Don't put passwords in there |

Outside the database: the key that signs sign-ins (`PROIDENTITY_JWT_SECRET`), the database password and the first admin's password are in the configuration. The extra key of each VPN
session is only in the server's memory.

A test compares the columns of the database with this list, so that a new secret isn't forgotten.

## What it protects from

- **A stolen database or database backup alone:** the secrets above can't be read.
- **Someone who can write to the database** can't put in secrets of their own, and can't move an encrypted value to another person, device or profile. The server refuses both.
- **It doesn't protect from someone with full rights on the server.** They can read the key file, as the server can.
- Whoever can write to the database can still do other harm: make themselves an admin, turn off someone's 2FA, delete data, or put back an older encrypted value of the same row.

After the update, old readable copies may still exist: in older backups, and for a while in the free space and the binary logs of MariaDB. Delete old backups that you don't
need any more. If one may have got into the wrong hands, make a new ProIdentity API key.

## The file

```text
# Storage key of a ProIdentity Access server.
# ...
proidentity-storage-key-1 database-encrypted <32 bytes, base64>
```

| | |
|---|---|
| Place | `storage.key` in the folder of `config.yaml`. In Docker `/var/lib/proidentity/storage.key`, in the volume `app_data` |
| Another place | `database.storage_key_file` in `config.yaml`, or `PROIDENTITY_STORAGE_KEY_FILE`. With the service stopped, move the file, then set the new path. The folder must exist. In Docker it must be a volume |
| Rights | Only the user the server runs as may read it (mode 0600). The server repairs wider rights. It needs to write to the folder for the first start and for `decrypt` |
| Second word | `database-encrypted`: readable values are refused. `database-readable`: the next start encrypts what is still readable. It stands in the file and not in the database, because whoever can write to the database could change it there |

The server never shows the key: not in the log, in errors, in the panel, in reports or in the audit log.

### Format of a value

`enc:v1:` and base64 of a random nonce (12 bytes), the encrypted value and the tag (16 bytes). AES-256-GCM, with a key of its own for each purpose, made from the storage key with HKDF-SHA256.
Purpose, table, column and row ID are bound to the value as additional data, each with its length.

The mark tells old and new values apart: 2FA secrets and keys are base32 or base64 and have no `:`, ProIdentity's API keys start with `pi_`, and a key of personal profiles has 32 bytes,
less than the shortest encrypted value.

## At every start

| Key file | Database | What happens |
|---|---|---|
| None | Nothing encrypted | First start: makes the key, stores and checks it, then encrypts everything |
| None | Encrypted | **Doesn't start** and says what to do. No second key is ever made |
| There | Encrypted with it | Starts |
| There | Encrypted with another key | **Doesn't start** |
| There, encrypting was interrupted | Partly encrypted | Goes on where it stopped |
| There, says "encrypted" | Never encrypted, for example an old backup | **Doesn't start**. After a restore, run `encrypt` once (below) |
| Damaged or not readable | Any | **Doesn't start** |

- The key file is written under another name, forced to the disk, read back and compared, and only then gets its real name. Only after that the first value is encrypted.
- Values are encrypted in small transactions. Power can fail at any point: every value is then either as it was or encrypted, and the next start does the rest.
  Only the command `encrypt` takes over everything at once or nothing: if it is interrupted, run it again.
- While one server updates the tables, makes the key or encrypts, a second one waits. Two servers with the same database never make two keys.
- A running server holds a lock in the database, by which `decrypt`, `encrypt` and `lost` see it, wherever its key file is. MariaDB frees it when the server ends or crashes, and after a minute
  when its machine is cut off. If the server loses its connection to the database, for example when MariaDB restarts, it takes the lock again within seconds, and the commands wait that long before they
  change anything. A server that was cut off for longer, and finds that a command was run meanwhile, ends with an error in its log: its key may be the wrong one now. systemd and Docker start it again.
- **A readable value where an encrypted one belongs** is never used or taken over after the changeover. The server starts, names the places in its log ("aren't encrypted") and refuses these values:
  the person can't sign in with 2FA, or the device can't connect, until an admin has looked at it.

## Commands

Normal installation, as root:

```sh
/opt/proidentity/bin/proidentity storage-key check
```

Docker, in the folder `server/docker`:

```sh
docker compose run --rm --no-deps proidentity storage-key check
```

| Command | What it does | Server |
|---|---|---|
| `check` | Says whether the key fits the database, and names values that can't be used. Changes nothing | May run |
| `decrypt` | Makes everything readable again, before going back to an older version | Stopped |
| `encrypt` | Takes over readable values: after restoring a backup from before the encryption, or when an older version ran meanwhile | Stopped |
| `lost` | Goes on without a lost key (below) | Stopped |

They find the database and the key file as the service does: in `/etc/proidentity/config.yaml`, `proidentity.env` next to it, and what the systemd unit sets (`Environment=`, `EnvironmentFile=`, also in a
drop-in). For another place, add the path of `config.yaml` at the end. If the service isn't called `proidentity`, set its name with `PROIDENTITY_SERVICE_NAME`. `check` ends with an error when something is wrong.

## Backup and restore

- Back up the database and the other files as the README says (chapter Backups). **Copy the key file once**, after the first start, to another place: a password manager, or an encrypted USB stick in a safe. It changes only when you make a new key.
- Whoever has both, the database backup and the key, has the secrets. That is why they belong apart. A snapshot of the whole server or virtual machine contains both, so protect it like the server itself.
- **Restore:** put the key file and the database backup in place, then start the server. The file belongs to the user the server runs as, with mode 0600.
- **Restore a backup from before the encryption:** the server doesn't start and says so. Run `encrypt` once, then start.
- Test it: `check` on the restored server says whether the key fits.

## Going back to an older version

A version without the storage key can't use encrypted values. So before you install it:

```sh
systemctl stop proidentity
/opt/proidentity/bin/proidentity storage-key decrypt
```

Then install the older version and start it. Keep the key file. The next update finds it and encrypts everything with it again, also what was added meanwhile.
If `decrypt` is interrupted, run it again. If you start the newer version instead, it encrypts everything again.

The other way is the backup of the database from before the update. Then no command is needed, but everything since then is lost. `storage.key` still says that the database is encrypted, so **after the
next update the server doesn't start** until you run `encrypt` once with the newer version. Or move `storage.key` to another folder before that update, but only if no encrypted database or backup needs it any more.

### Without `decrypt`

While the older version runs on an encrypted database:

- Nobody can sign in or confirm anything with a code from an authenticator app, and ProIdentity doesn't work.
- No registered device can connect, and the server's own WireGuard servers don't start.
- Assigned profiles can't be opened, nor can the profiles that people stored themselves.

If you stay on the older version, all of that is lost: everyone sets up 2FA and devices again, and keys, profiles and the API key have to be made or entered again.

If you go forward again, it comes back: stop the older version, install the newer one and run `encrypt`. Only what someone replaced meanwhile, for example with a new 2FA setup, stays replaced. `encrypt`
also takes over what the older version stored readable. Until you run it, the server refuses those values and names them in its log.

**Profiles that people stored themselves** are a special case, because the older version makes a second key for them. It can't overwrite the first one, and nothing is lost:

- Until `encrypt`, the server goes on with the first key. Profiles that were stored with the second key stay, but don't open yet.
- `encrypt` opens those with the second key and encrypts them with the first one. After that one key opens all of the person's profiles, and the second one is deleted.
- Who had no key before keeps the one that the older version made. The same goes for someone whose first key is damaged.
- A profile that neither key opens stays as it is, and the log says how many there are.
- After an interrupted `decrypt`, the next start or the next `decrypt` does the same.

## The key is lost

First look for a copy: old backups of `/etc/proidentity` or of the Docker volume, and snapshots of the server. If there is none, make a backup of the database, stop the server and run

```sh
/opt/proidentity/bin/proidentity storage-key lost
```

It says what is lost, where it looks for the key, and how to confirm it. It refuses when the key is there after all: at the path the server uses, or at another one that `config.yaml`, `proidentity.env`, the
systemd unit or the shell names. A damaged file at one of these places also stops it. After that:

- 2FA is off for everyone, and each person sets it up again. Until then their password alone signs them in, so if 2FA isn't required on your server, ask people to do it at once.
- Everyone is signed out, and each device registers again by itself at the next sign-in.
- Profiles that people stored themselves are deleted. They import them again. Only those that an older version stored with a key of its own, while it ran without `decrypt`, can still be opened and stay.
- Assigned OpenVPN and WireGuard profiles stay in the list. Upload their files again.
- Enter the ProIdentity API key again. If the requests to ProIdentity were signed, first remove the server's key there under "Your own keys", then set that up again.
- WireGuard servers have new keys. People just connect again.

Users, passwords, passkeys, roles, resources and logs stay. A key file that doesn't fit is renamed and not deleted.

## A new key

For example after a break-in: stop the server, run `decrypt`, move `storage.key` to another folder and start the server. It makes a new key and encrypts everything with it. Old backups still need the old key.
This changes only the storage key. What someone may have read with the old one has to be replaced too: 2FA, devices, VPN profiles and the API key.
