# Docker from the source

**For a server you don't need this folder.** One line installs everything with Docker, from a signed release:
[docs/docker.md](../docs/docker.md). Here is how to build the same from the source, for whoever changes something in it.

It needs Docker with Compose 2, `git`, and `/dev/net/tun`.

```sh
git clone https://github.com/Pro-IT-Services/ProIdentity-Access.git
cd ProIdentity-Access/server/docker
sudo ./host-prep.sh
./up.sh
```

`up.sh` makes `.env` with passwords by chance, builds the image, starts server and database, and names address, code and password. The build
loads the app installers of the release that belongs to this source, and checks their signatures. If one is missing or wrong, it stops and says
why, and the running containers stay as they are.

**What isn't checked:** `git clone` and `git pull` bring source and build instructions from GitHub, and whoever controls our account there
controls what you build. The signatures of our releases don't protect that. Only the app installers in it are checked.

| Script | |
| --- | --- |
| `up.sh` | Builds and starts. `--no-build` starts the image that is already there, `--go-back` builds an older source |
| `down.sh`, `logs.sh`, `build.sh` | Stops all of it, shows what it says, only builds. **`down.sh -v` also deletes the database and the storage key** |
| `remote.sh on` | Starts relay, tunnel and guard for remote management. `outside`, `off`, `status`: see `./remote.sh` |
| `scanner.sh on` | The scanner for copied files, beside this server or alone on another machine |
| `sudo ./backup.sh` | A backup into `/var/backups/proidentity`, as [docs/backup.md](../docs/backup.md) describes it |
| `setup.sh` | For the releases: puts one in its place |

Where the panel says `sudo proidentity remote …` or `sudo proidentity scanner …`, use `remote.sh` and `scanner.sh` in this folder.

## Update

```sh
git pull
./up.sh
```

**If the build fails,** the old server keeps running. When it isn't running, start the image that is already there: `./up.sh --no-build`

**Going back:** a newer server has already changed the database, and an older one would start on it without noticing. So `up.sh` stops if the source
is older than the image. Wait for the next version, or run `./up.sh --go-back` and restore the backup from before the update.

**To move to the signed releases,** with everything that the server has:

```sh
curl -fsSL https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest/download/install.sh | sudo sh -s update
```

## Files

| File | |
| --- | --- |
| `docker-compose.yml` | Server and database |
| `docker-compose.https.yml` | HTTPS with the server's own certificate, if `PROIDENTITY_HTTPS_PORT` in `.env` isn't `0` |
| `docker-compose.remote.yml`, `docker-compose.outside.yml` | Relay, tunnel and guard, and the port for computers outside |
| `docker-compose.scanner.yml`, `docker-compose.beside.yml` | The scanner, and what it shares with a server on the same machine |
| `docker-compose.own.yml` | What you add yourself. It isn't in git |
| `.env.example` | The settings, see [docs/docker.md](../docs/docker.md) |

Without access to GitHub while building, put the files of the release into `internal/api/client_updates/windows-amd64` and `darwin-arm64` by hand first.
