# A domain and a web proxy

A server at an IP address needs nothing of this: it has HTTPS by itself, and the app knows it by its code.
**At a domain** the app takes only a certificate that everybody trusts, and a web proxy brings one: Nginx, Caddy, Traefik or
whatever your company has.

## 1. Free port 443 for the proxy

Switch off the server's own HTTPS. In `/etc/proidentity/proidentity.env`, with Docker `/etc/proidentity/docker.env`:

```text
PROIDENTITY_HTTPS_PORT=0
```

```sh
sudo proidentity restart
```

If the installation finds a program at port 443, or if you name a proxy in its command, it leaves its own HTTPS off by itself.

## 2. Nginx on the same machine

```sh
sudo apt install -y nginx certbot python3-certbot-nginx
sudo nano /etc/nginx/sites-available/proidentity
```

```nginx
server {
    listen 80;
    server_name vpn.example.com;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Forwarded "";
    }
}
```

```sh
sudo ln -s /etc/nginx/sites-available/proidentity /etc/nginx/sites-enabled/proidentity
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d vpn.example.com
curl -I https://vpn.example.com
```

**At an IP address with a certificate that the proxy has made itself,** the app asks once for the code of that certificate.
`proidentity https-code` prints another one, that of the server's own certificate, which nobody sees behind a proxy. This shows the right one,
on the machine of the proxy:

```sh
openssl s_client -connect 127.0.0.1:443 </dev/null 2>/dev/null | openssl x509 -outform der | openssl dgst -sha256 -binary | head -c 10 | base32 | sed 's/..../&-/g; s/-$//'
```

## 3. Tell the server which proxy it may believe

Otherwise everybody looks like the proxy: in the audit log, in the connection history, in the limits for wrong passwords and in
the question on the phone. The line goes into the same file as above. Change the one that is there already, and run
`sudo proidentity restart`.

| The proxy | The line |
| --- | --- |
| On the same machine, without Docker | `PROIDENTITY_TRUST_LOOPBACK_PROXY=1`. The installation has set it |
| On the same machine, the server in Docker | `PROIDENTITY_TRUSTED_PROXIES=` with the address of the Docker network. This shows it: `docker network inspect proidentity -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}'` |
| On another machine | `PROIDENTITY_TRUSTED_PROXIES=192.0.2.10`, its exact address. Several with commas |

- **Never a whole network** such as `10.0.0.0/8`: everybody in it could then fake an address in the logs and get around the limits.
- The proxy must set `X-Forwarded-For` to `$remote_addr`, as above, and not append to what came from outside.
- If your proxy needs it: `PROIDENTITY_DISABLE_X_FORWARDED_FOR=1` ignores `X-Forwarded-For`. `PROIDENTITY_TRUST_FORWARDED_HEADER=1`
  reads the header `Forwarded`. Only do that if the proxy overwrites it: Nginx passes one from outside through, unless there is
  the last line of the example.
- An `Environment=` line in the systemd unit doesn't work for these, because the file counts before it, also if its value is empty.

**Remote management behind the proxy:** computers in the network of the server and in its VPN don't need the proxy. They ask at the server
itself, at `7443/tcp` ([firewall](firewall.md)), and go through the proxy only if they don't reach it there. So they also work while the proxy or
the domain doesn't. Signing in to app and panel always goes through the proxy.

A proxy on another machine reaches the server only if it listens there: `server.host: "0.0.0.0"` in `config.yaml`, with Docker
`PROIDENTITY_HTTP_BIND` with the address of this machine. Then let only the proxy reach port 8080 in your firewall, because this port
has no encryption.
