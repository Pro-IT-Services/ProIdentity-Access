# Check by hand

Our scripts check the signature of every release. But the first script comes from GitHub, and somebody who could change it there could also take
this check out. This way needs no script before it is checked: package, text and signatures come from the release, the key from our website.

```sh
sudo -s
umask 022; cd "$(mktemp -d)"      # a new folder that belongs to root
v=0.8.0                           # the newest version, see https://access.proidentity.cloud
p=ProIdentity-Access-Server-$v-linux-amd64
for f in $p.tar.gz $p.release.txt $p.release.sig; do
  curl -fsSLO "https://github.com/Pro-IT-Services/ProIdentity-Access/releases/download/v$v/$f"
done
cat > key.pem                     # paste the key from https://access.proidentity.cloud/docs.html#release-key, then Ctrl+D
awk '$1 == "ed25519" { print $2; exit }' $p.release.sig | base64 -d > sig.bin
openssl pkeyutl -verify -pubin -inkey key.pem -rawin -in $p.release.txt -sigfile sig.bin
cat $p.release.txt; wc -c $p.tar.gz; sha256sum $p.tar.gz
```

OpenSSL must say `Signature Verified Successfully`. The text must begin with `proidentity-server-release-v1` and name the version, and the same size
and checksum as the last two lines. Only then:

```sh
mkdir package && tar --no-same-owner --no-same-permissions -xzf $p.tar.gz -C package
sh package/install-release.sh Pro-IT-Services/ProIdentity-Access     # first installation
sh package/update-release.sh                                         # a server that exists already
```

Use only one of the last two lines. For everything with Docker, `docker` stands in place of `Pro-IT-Services/ProIdentity-Access`. The options of `tar` matter: without them the files belong to the person who packed them, and the updater
refuses to use them.

## What is checked, and what isn't

- **The package** has a text with version, day, size and checksum, and two signatures of ProIdentity: Ed25519 and ML-DSA-65, which also holds
  against quantum computers. A first installation checks the first one with OpenSSL. From then on the installed program checks both, and knows
  keys that were withdrawn. There is no switch to skip it.
- **With Docker** the program comes from this same package. The systems around it, Debian and MariaDB, come from Docker Hub, each with a checksum
  that stands in the package, and Debian's packages with the signature of Debian.
- **The apps** for Windows and Mac are in the package, each with signatures of its own, which the app checks once more.
- **A server that you build from the source** isn't protected by any of this: source and build instructions come from GitHub without a check.

At the end the script names version and day. Compare them with <https://access.proidentity.cloud/docs.html#version>.
