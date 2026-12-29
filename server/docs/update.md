# Updates

```sh
sudo proidentity backup
sudo proidentity update
```

It asks GitHub for the newest version. The installed program checks the signature of the package. If something isn't right, it stops,
nothing is changed, and the server keeps running. Then it puts the new version in place, starts it and waits until it answers. If that
doesn't work, it shows the last lines of the log and how to go on. Run it again when the cause is gone.

- Everybody who is connected has to connect again.
- If your connection ends in the middle, the update goes on by itself.
- If the disk is too full, it stops before anything has changed. Have 700 MB free, with Docker 3 GB.
- Read "Before you upgrade" in the release notes.
- The apps for Windows and Mac get their new version from your server, by themselves.

## Older servers

A server that is older than 0.8.0 doesn't have the command `proidentity` yet. This line updates it, also a Docker server from
`git clone`:

```sh
curl -fsSL https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest/download/install.sh | sudo sh -s update
```

`sudo /opt/proidentity/update-release.sh`, as older guides say it, does the same without Docker.

**The first update from 0.7.39 or older with that updater** is still done by the old one, which knows no signatures. With the line above the
new version is checked. With the old updater the server can also stay off if the SSH connection breaks in the middle, until you run it again.
If you reach the server only through its VPN, start that one inside `tmux`.

**From 0.7.38 or older:** the first start encrypts the secrets in the database, and nobody has to do anything. Afterwards copy the
[storage key](storage-key.md) to another place.

## Going back

A newer version has changed the database, and an older one can't read that. So an older version needs the backup from before the update.

Without Docker, for example to 0.8.0:

```sh
curl -fsSLO https://github.com/Pro-IT-Services/ProIdentity-Access/releases/download/v0.8.0/install.sh
sudo sh install.sh Pro-IT-Services/ProIdentity-Access 0.8.0
sudo proidentity restore FILE
```

With Docker, load the script of the old version in the same way, run `sudo sh install.sh docker --go-back`, and then restore.

**Back to 0.7.39 or 0.7.40,** without Docker. The updater keeps the last program in `/opt/proidentity/backups/`, and `proidentity restore`
brings the database from before the update:

```sh
sudo systemctl stop proidentity
cd "$(ls -d /opt/proidentity/backups/pre-update-* | tail -n 1)"
sudo cp proidentity /opt/proidentity/bin/
sudo rm -r /opt/proidentity/migrations
sudo cp -r migrations VERSION /opt/proidentity/
sudo proidentity restore FILE
```

FILE is the backup from before the update, in `/var/backups/proidentity/`. Everybody signs in once more. The next update works as usual.

**Back to 0.7.38 or older** with your present database: these versions can't read encrypted secrets, so nobody could sign in with 2FA and
no device could connect. Make the secrets readable first, then put program and `migrations` back as above and start the service, without
`restore`:

```sh
sudo systemctl stop proidentity
sudo /opt/proidentity/bin/proidentity storage-key decrypt
```

Keep `storage.key` for the next update. If you restore an old backup of the database instead, the next update needs `storage-key encrypt`
once. More: [storage-key.md](storage-key.md).

## "This package is signed with a key that this server doesn't know"

Either ProIdentity has replaced its keys, or the package is false. If the keys were replaced, you have received a mail with a code, and the
same code stands on <https://access.proidentity.cloud/docs.html#release-key>. With it:

```sh
sudo proidentity update --recover
```

Without this code don't go on, and tell us. Never use a script that a mail or a website offers for this: the installed command is enough.

If the backup of this update has a `release-keys.txt`, it names the keys that were withdrawn. The older program doesn't know them by itself.
If you go back to it, put this file into `/opt/proidentity`, too.
