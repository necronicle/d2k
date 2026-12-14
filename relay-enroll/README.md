# D2K enrollment on the relay VPS

Both the router runtime and this separate VPS enrollment service are C. The
service enables public self-service installation without
shipping the fleet bootstrap credential in source, artifacts or router config.

`POST https://109.120.146.246.nip.io/register` accepts exactly 120 bytes:
installation ID (16), Ed25519 public key (32), big-endian work nonce (8), and
Ed25519 signature (64). The signed message is `d2k-enroll-v1\0` followed by the
first 56 bytes. Its SHA-256 must start with 18 zero bits. Proofs bind work and
key possession to one identity; replay only repeats the same registration.

The endpoint is intentionally public enrollment, not proof of a purchased or
trusted device. It allows 6 requests per source IP/minute and 120 total/minute,
with bounded request sizes, deadlines and concurrent upstream operations. It
forwards only the fixed ID/public-key JSON to localhost `/register`, signed with
the VPS-owned bootstrap credential. Upstream credentials and responses are
never returned. Existing relay destination allowlists, session limits and
revocation still apply. The Telegram router redirect remains Telegram-only.

## `POST /resolve` (Meta host addresses for the router)

The same service, port 9443 and TLS also answer d2k's own resolver, used by
`files/d2k-instagram-dns.sh` instead of the z2k relay's `/resolve`. Body (at most
2048 bytes, one `Content-Length`, no `Transfer-Encoding`): `{"hosts":["…",…]}`,
at most 32 names. Current D2K routers send Instagram, cdninstagram and fbcdn
names only. The service still accepts WhatsApp names for compatibility with
older routers that send mixed requests. Server-side built-in names:

`instagram.com www.instagram.com graph.instagram.com api.instagram.com i.instagram.com
instagram.c10r.instagram.com static.cdninstagram.com scontent.cdninstagram.com
static.xx.fbcdn.net scontent.xx.fbcdn.net web.whatsapp.com www.whatsapp.com
scontent.whatsapp.net graph.whatsapp.com v.whatsapp.com static.whatsapp.net
mmg.whatsapp.net pps.whatsapp.net`

The server accepts valid observed names under `instagram.com`, `cdninstagram.com`,
`fbcdn.net`, `whatsapp.com` and `whatsapp.net`. DNS labels must be valid and the
zone must match at a label boundary. Other names, escapes, extra keys or
trailing data → 400. Rejected requests are not resolved.
Reply 200 `{"results":{"host":["a.b.c.d",…],…}}`: the union of IPv4 A records from
the VPS's own `getaddrinfo` and from direct UDP queries to 1.1.1.1, 8.8.8.8 and
9.9.9.9 (Meta's GeoDNS answers for each resolver's location, so one source alone
may give only an edge that is dead from the router). The public queries go out
for all names at once and are awaited for at most 1.5 s, only while that still
fits before the deadline; replies must match the query ID and question, and
truncated or malformed ones are ignored; CNAMEs are followed only inside the
answer section. Per name: the VPS answer first, then each resolver in order, at
most 8 distinct, in request order; a name with nothing (or reached after the
~10 s request deadline) gets `[]`. The 12 s alarm after the headers remains the
hard limit. The VPS needs outbound UDP 53 to those three resolvers.
A non-empty answer is cached per name for 10 minutes in memory shared with the
children (one entry per built-in name, so the cache is bounded); a request whose
names are all cached costs no DNS and returns at once. Empty answers and observed
names are not cached. Update the VPS before installing clients that send newly
allowed observed names.

There is no authentication: the answer is public DNS data for restricted Meta names, and a
secret embedded in public router code would protect nothing. Protection is the
name restrictions, body limit, the connection limits below and a separate rate
limit — 6 requests per source IP/minute and 600 total/minute — that never shares a
counter with `/register` (6/IP, 120 total). Connections are admitted in separate
pools: at most 16 in the TLS handshake/header phase, then 8 for `/register` and 8
for `/resolve` (a full pool answers 503 with `Retry-After: 30` before any rate
counter is spent), and at most 2 open connections per client address. The
handshake and headers must arrive within 4 s. Counters are per route and live in
memory shared with the forked children; `/health` is not counted. A child that
dies holding the counter lock cannot wedge the service: the lock is taken over
from a dead holder, or after one second. Lookups are bounded (`RES_OPTIONS`
`timeout:2 attempts:1` unless the unit sets its own) and a name is started only
while it can finish before the deadline, so a reply is always sent.
The router checks returned IPv4 addresses against the Meta ranges before
installing them.

Build with `make` (C11 compiler and OpenSSL development libraries required).
Copy the binary, `d2k-enroll.service` and `install-server.sh` to a private temporary
directory on the existing VPS, then run `sh install-server.sh DIRECTORY` there.
This adds port 9443 and a separate service; it does not restart the shared relay.
Updating an installed service to get `/resolve` is the same command: it replaces
the binary and restarts only `d2k-enroll`.
The installer copies the bootstrap credential locally from the existing root-only
server configuration into `/etc/d2k-enroll/bootstrap.key` (0600). Systemd passes
it with `LoadCredential`. Re-run this script after a fleet secret rotation.
TLS uses the existing ACME PEM and reloads it on handshakes after renewal.

Tests: `make test` (the resolver is replaced by a test double; no network).
An invalid proof must never reach the upstream;
spoofed forwarding headers must not override the real peer address. Router proof
generation is tested by `make -C ../telegram test-enroll`; the clean router install
is the end-to-end acceptance of C proof → HTTPS enrollment → relay authentication.

После смены IP 24.10.2026 сертификат по умолчанию —
`/var/lib/z2k-relay/acme/109.120.146.246.nip.io` (цепочка и ключ в PEM).
Для SNI `213.176.74.63.nip.io` сервер читает сохранённый PEM с прежним
именем в том же каталоге. Оба файла должны читаться пользователем службы.
Другие имена и отсутствие SNI отклоняются; явный `--certificate` сохраняет
прежний режим собственного сервера. PEM перечитываются для новых соединений.
После появления нового PEM пересоберите `make -C relay-enroll`, замените
`/usr/local/bin/d2k-enroll` и перезапустите `d2k-enroll.service`.
Bootstrap-ключ и база регистраций при смене адреса не меняются.


### Existing VPS upgrade to TCP 443

Build the Linux enrollment binary and copy it with `upgrade-443.sh` to the
VPS. With the existing service healthy, run the following as root, using a new
absolute backup directory.

```sh
sh upgrade-443.sh /root/staging/d2k-enroll /root/d2k-enroll-before-443
```

The existing IPv4 frontends accept the enrollment SNI
`109.120.146.246.nip.io`. Two entries in the existing nginx stream maps send
only that SNI to `unix:/run/d2k-enroll/nginx.sock`. The enrollment service
checks the connecting worker's kernel UID against `www-data` before reading
the PROXY v1 TCP4 line. TLS then uses the same proof, upstream and rate and
connection limits as direct registration on 9443. The 443 path also supports
`GET /health`; the resolver continues to use 9443.

The script takes a private snapshot, checks for idle enrollment workers,
restarts the enrollment service, validates nginx configuration, gracefully
reloads nginx, and checks HTTPS health on both ports. A failed upgrade triggers
rollback. To restore the saved service binary, systemd override and nginx maps:

```sh
sh upgrade-443.sh --rollback /root/d2k-enroll-before-443
```

## Telegram map

Build with `make -C relay-enroll all map test` (OpenSSL and zlib development
headers required). Install d2k-map to /usr/local/bin, create the system user
d2k-map without login, install d2k-map.service and d2k-map.timer and enable
the timer. Start d2k-map.service once before rolling out the client. It reads
Telegram directly and writes /run/d2k-map/v1 by atomic rename. Only the
collector writes here. The enrollment service reads via group nogroup.

Every two minutes the timer checks the expiry; a fresh map with more than
ten minutes left skips discovery. One service instance covers every router.
A failed refresh retains the last file. GET /telegram-map/v1 on the direct
HTTPS listener (9443) only reads that snapshot and returns 503 if missing or
expired. No client requests initiate discovery. Deploy and check HTTPS on
both IPs before publishing the client. Older clients still discover locally.
