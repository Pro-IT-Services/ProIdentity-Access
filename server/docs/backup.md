# Backups

```sh
sudo proidentity backup
```

It makes one file in `/var/backups/proidentity`, with and without Docker the same: the database, the settings, the server's own certificate,
and everything that it keeps beside the database, for example recordings. The server goes on meanwhile. Another folder: write it
behind the word. Nobody but root may be able to change that folder, or one above it.

**Three things to remember**

1. **The [storage key](storage-key.md) isn't in it.** Without this key a backup can't be used: everybody would have to set up 2FA and devices again. Copy it
   once, to another place than the backups:

   | | |
   | --- | --- |
   | Without Docker | `/etc/proidentity/storage.key` |
   | With Docker | `sudo docker cp proidentity-server:/var/lib/proidentity/storage.key .` |

2. **Encrypt the backup before it leaves the machine.** Without the storage key nobody can read 2FA secrets and VPN keys in it, but names, addresses
   and password hashes of all users, and the keys of the server's certificate and of remote management. The passwords of this machine aren't in it: that of
   the database, that of the first admin, and what signs who is signed in.
   With a file that has your GPG public key, the command does it itself:

   ```sh
   sudo PROIDENTITY_BACKUP_GPG_KEY=/root/backup-public.asc proidentity backup
   ```

3. **Keep backups where only you can write.** Whoever can change one can take over the server with it when you restore it. Encrypting doesn't
   prevent that, because everybody can have your public key.

Backups from versions before 0.7.39 have all secrets readable. Delete those that you don't need any more.

## Every night

```sh
echo '0 3 * * * root /usr/local/bin/proidentity backup >/dev/null' | sudo tee /etc/cron.d/proidentity-backup
```

Nothing deletes old backups. Move them to another machine, or delete them with a line of your own.

## Restore

1. **On a new machine:** give it the domain or IP address of the old one, otherwise apps and devices don't find it. Set it up with the same
   line as the old one. Its version must be the same or newer.
2. Put the backup and `storage.key` into one folder. On the same machine the key is there already.
3. ```sh
   sudo proidentity restore FILE
   ```

What is on the machine at this moment goes into a backup first. If that doesn't work, for example because the database is broken, it stops
and says so. With `--anyway` behind the file it goes on.

Then it checks everything that can fail: whether the backup is complete, the storage key fits and the disk has room. Until here nothing has
changed. The old data is only put aside, beside the server's files in `.restore.before` and in `/etc/proidentity.before-restore`, until the
new server answers. If it doesn't, all of it comes back by itself. If the machine goes off in the middle, the same command first puts
everything back.

The new machine keeps its own `proidentity.env` or `docker.env`, because its own passwords stand there. If the old one had other
settings, for example for a web proxy, the command says how to compare. It gets a new `PROIDENTITY_JWT_SECRET`, also if it is the same machine:
then everybody signs in once more, and nobody who was signed out since the backup comes in again.

A file in `/etc/proidentity` that is only a link to another place isn't in the backup. The command names it.

**A database on another machine** has to prove who it is if the server wants that, too: `tls=true` at the end of its address (`PROIDENTITY_DATABASE_DSN`).
Otherwise the command says that nobody checks it.

## By hand

For a database of its own form, or a backup from before 0.8.0.

| | Backup | Restore |
| --- | --- | --- |
| Without Docker | `sudo mariadb-dump proidentity \| gzip > db.sql.gz` | `gunzip -c db.sql.gz \| sudo mariadb proidentity` |
| With Docker | `sudo docker exec proidentity-db sh -c 'mariadb-dump -uroot -p"$MARIADB_ROOT_PASSWORD" "$MARIADB_DATABASE"' \| gzip > db.sql.gz` | `gunzip -c db.sql.gz \| sudo docker exec -i proidentity-db sh -c 'mariadb -uroot -p"$MARIADB_ROOT_PASSWORD" "$MARIADB_DATABASE"'` |

Stop the server before a restore, put the storage key that belongs to it in its place, and start it again. The files are `/etc/proidentity` and
`/var/lib/proidentity`, with Docker the volume `docker_app_data`. Whether key and database belong together:

```sh
sudo proidentity storage-key check
```
