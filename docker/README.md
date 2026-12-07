# ObbyIRCd Docker

Self-contained image of this fork built straight from the local
source tree.  Every native module ObbyIRCd ships with -- account
registration, persistence, metadata, filehost, authtoken, smtp,
obbyscript, ... -- is compiled into the image and ready to load.

## Quick start

```bash
cp .env.example .env
# edit .env (SERVER_NAME, NETWORK_NAME, ADMIN_EMAIL, ports, ...)
docker compose up -d
docker compose logs -f obbyircd
```

The first time the conf volume is empty, the entrypoint:

1. Copies `modules.default.conf` and the rest of the bundled conf
   files into `/home/obbyircd/obby/conf/`.
2. Renders `obbyircd.conf` from `docker/obbyircd.conf.template` by
   substituting environment variables.
3. Issues a self-signed TLS cert valid for 1 day (testing only --
   replace with a real cert before any real traffic).
4. Generates random cloak keys if `CLOAK_KEY1/2/3` weren't supplied.

Subsequent runs reuse whatever is on disk.  Delete
`conf/.docker_initialized` (or remove the conf volume entirely) to
trigger a fresh init.

An existing conf volume keeps its old `obbyircd.conf`,
`examples/member-roles.conf` and `scripts/example.js` after an image
upgrade.  To bring one up to the current defaults by hand:

1. If a reverse proxy sits in front of the WebSocket port, add a proxy
   block with its address to `conf/obbyircd.conf` (see
   [Reverse proxy](#reverse-proxy)):

   ```
   proxy websocket-proxy {
       type x-forwarded;
       match { ip { 172.30.0.10; } }
   };
   ```

2. In `conf/examples/member-roles.conf`, add `vho` to the end of both
   `can_set` and `can_unset` in the `op` role, so ops can grant and
   remove voice, halfop and op.
3. Copy `/etc/obbyircd/conf-defaults/scripts/example.js` from the
   image over `conf/scripts/example.js`, so delayed command results
   reach only the client that asked.
4. If you use JSON-RPC, replace `match { ip *; }` in the `rpc-user`
   block of `conf/obbyircd.conf` with the addresses of your RPC clients,
   for example
   `match { ip { 127.0.0.1; ::1; 10.0.0.0/8; 172.16.0.0/12; 192.168.0.0/16; } }`.

Then restart the container.

## Connecting

* **SSL/TLS IRC:** `ircs://<host>:6697`
* **WebSocket:** `ws://<host>:8080` -- plaintext.  Front this with a
  TLS-terminating reverse proxy (nginx / Traefik / Caddy) for
  production.

The default oper credentials in the rendered conf are
`admin / admin123`.  Change them before exposing the server.

## Reverse proxy

When web clients reach the WebSocket port through a reverse proxy, every
one of them shows up with the proxy's IP, so bans, flood limits and
`maxperip` hit all web users at once.  Set `WS_TRUSTED_PROXIES` to your
proxy's address and we take each client's IP from the last
`X-Forwarded-For` entry the proxy sends.

Set it to exactly your proxy's IP, or the narrowest range that holds it,
never a broad private range.  Anyone connecting from a trusted address
can put any IP in that header, to dodge a ban or get someone else
banned, and the trusted addresses are exempt from connect-flood,
handshake-data-flood and DNSBL checks on every listener.  Separate
several addresses with spaces.

## Volumes

| Volume                    | Container path                            | Purpose |
|---------------------------|-------------------------------------------|---------|
| `obbyircd_conf`           | `/home/obbyircd/obby/conf`                | Configuration. |
| `obbyircd_data`           | `/home/obbyircd/obby/data`                | Persistent state: account DB (`obsidian.db`), TKL bans, channeldb, persistence ghosts, RPC socket. |
| `obbyircd_logs`           | `/home/obbyircd/obby/logs`                | Server logs. |
| `obbyircd_tls`            | `/home/obbyircd/obby/tls`                 | `server.cert.pem` + `server.key.pem`. |
| `obbyircd_custom_modules` | `/home/obbyircd/obby/custom-modules`      | Drop `.c` files here to compile and load extra third-party modules without rebuilding the image. |

Set the corresponding `*_BIND` env var in `.env` to an absolute host
path to use a bind mount instead of a named volume.

## Environment variables

| Variable          | Default                | Notes |
|-------------------|------------------------|-------|
| `SERVER_NAME`     | `irc.example.com`      | The hostname clients connect to. |
| `NETWORK_NAME`    | `ObbyNetwork`          | Shown in MOTD / `005`. |
| `ADMIN_EMAIL`     | `admin@example.com`    | Used in the `admin {}` block and `kline-address`. |
| `MOTD_TEXT`       | `Welcome to ObbyIRCd!` | Currently informational; the real MOTD lives in `conf/motd.txt`. |
| `OPER_NAME`       | `admin`                | Network admin oper login. |
| `OPER_PASSWORD`   | *(generated)*          | If unset, a random secret is generated on first run and persisted to `data/.oper_password` (printed once to the container log). |
| `OPER_MASK`       | `*`                    | Hostmask the oper can /OPER from. Tighten this in production. |
| `SSL_PORT`        | `6697`                 | Internal TLS port. |
| `SSL_HOST_PORT`   | `6697`                 | Host-side port mapping. |
| `WS_PORT`         | `8080`                 | Internal plain WebSocket port. |
| `WS_HOST_PORT`    | `8080`                 | Host-side port mapping. |
| `WS_TRUSTED_PROXIES` | *(unset)*              | Address of the reverse proxy in front of the WebSocket port. See [Reverse proxy](#reverse-proxy). |
| `FILEHOST_URL`    | *(unset)*              | Set to enable the `filehost {}` block. |
| `RPC_PASSWORD`    | *(unset)*              | Set to enable JSON-RPC over `RPC_PORT`. |
| `RPC_PORT`        | `8600`                 | Internal only. |
| `RPC_ALLOWED_IPS` | loopback and private ranges | Addresses that may use JSON-RPC, as IPs and CIDR ranges separated by spaces, or `*` for any address. |
| `CLOAK_KEY1/2/3`  | *(generated)*          | Set explicitly for stable cloaks across restarts / linked nodes. |
| `INVITE_BASE_URL` | *(unset)*              | Prefix of invite links, e.g. `https://invite.example.com/i/`. |
| `INVITE_PAGE_PORT` | *(unset)*             | Port of the invite page listener. Put a TLS reverse proxy in front, and add the port under `ports:` in `compose.yaml` or put the proxy on the Compose network. |
| `INVITE_IRC_HOST` | `SERVER_NAME`          | Host the invite page links to. |
| `INVITE_IRC_PORT` | `SSL_PORT`             | Port the invite page links to. |
| `INVITE_WEB_URL`  | *(unset)*              | Web client the invite page offers as "Join via web". |

## obbyscript scripts

The `obbyscript` module (built in, loaded by `modules.default.conf`)
auto-loads every `.js` file in `conf/scripts/`.  The image ships
`scripts/example.js` -- a reference script that registers a `/JSINFO`
command and demonstrates command/event hooks -- as a starting point.

To add or replace scripts at runtime:

```bash
docker compose cp my-script.js obbyircd:/home/obbyircd/obby/conf/scripts/
docker compose exec obbyircd ./bin/obbyircd rehash
# or restart the container if rehash isn't enough for your script's hooks
```

If you don't want any scripts loading, delete the contents of
`conf/scripts/` (or remove `loadmodule "obbyscript";` from
`obbyircd.conf`).

## Custom modules at runtime

`/home/obbyircd/obby/custom-modules/*.c` is scanned at every container
start; each `.c` file is compiled with the source tree headers from
`/tmp/obbyircd-source/` and installed as `modules/third/<name>.so`.
Failing modules emit a warning and don't block the server starting.

Copy a module into the running container's volume in a portable way:

```bash
docker compose cp my-extra-module.c obbyircd:/home/obbyircd/obby/custom-modules/
docker compose restart obbyircd
# then add `loadmodule "third/my-extra-module";` to obbyircd.conf and:
docker compose exec obbyircd ./bin/obbyircd rehash
```

If you'd rather edit modules directly from the host, set
`CUSTOM_MODULES_BIND` in `.env` to a host directory and bind-mount the
volume there:

```bash
CUSTOM_MODULES_BIND=/srv/obbyircd/custom-modules
# then on the host:
cp my-extra-module.c /srv/obbyircd/custom-modules/
docker compose restart obbyircd
```

## Replacing the TLS cert

```bash
docker compose cp /path/to/fullchain.pem  obbyircd:/home/obbyircd/obby/tls/server.cert.pem
docker compose cp /path/to/privkey.pem    obbyircd:/home/obbyircd/obby/tls/server.key.pem
docker compose restart obbyircd
```

(Or, if you used `TLS_BIND` to mount the directory from the host, just
overwrite the files there.)

## Building manually

```bash
docker build -f docker/Dockerfile -t obbyircd:local .
```
