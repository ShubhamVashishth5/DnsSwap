# PocketDNS

A tiny DNS server for Windows, shipped as one portable `pocketdns.exe`.
It answers queries for hostnames you map to IP addresses in a web UI, and
forwards every other query to the upstream DNS servers you pick. Think of
dnsmasq's `address=` feature and nothing else.

- Local records: hostname → IP. IPv4 gives A records, IPv6 gives AAAA. Several
  IPs per name, wildcards like `*.dev.test`, an on/off switch and a comment
  per record.
- Everything else goes to 1–3 upstream servers in order, with timeout and
  failover. Forwarded queries and replies are relayed byte for byte, so EDNS,
  DNSSEC records and cookies pass through untouched.
- DNS over UDP and TCP, IPv4 and IPv6.
- A one-page web UI on `http://127.0.0.1:8053`: records, upstreams, TTL,
  counters, a test-lookup box and a live query log. Changes apply at once,
  with no restart.
- No installer, no runtime, no Visual C++ redistributable. The only other file
  is `pocketdns.toml`, which the exe creates next to itself.

## Quick start

1. Download `pocketdns-vX.Y.Z-windows-x64.zip` from the
   [Releases](../../releases) page (use the `arm64` zip on Windows on ARM) and
   unzip it anywhere you can write to, for example `C:\Tools\PocketDNS`.
2. Double-click `pocketdns.exe`. The console shows something like:

   ```text
   PocketDNS 0.1.0
   Config:  C:\Tools\PocketDNS\pocketdns.toml
   DNS:     0.0.0.0:53, [::]:53 (UDP and TCP)
   Web UI:  http://127.0.0.1:8053
   Press Ctrl+C to stop.
   ```

3. Open <http://127.0.0.1:8053>, add `myapp.test` → `192.168.1.50`.
4. Check it: `nslookup myapp.test 127.0.0.1` returns `192.168.1.50`.
5. Point Windows at it (below) to use it for everything.

Press Ctrl+C in the console window to stop it.

## Using it on Windows

- **Point this PC at it.** Settings → Network & internet → your adapter → DNS
  server assignment → Edit → Manual. Set IPv4 preferred DNS to `127.0.0.1`.
  For IPv6, set `::1` or turn IPv6 DNS off; otherwise Windows may ask the
  router's IPv6 DNS and skip your overrides. Admin PowerShell equivalent:
  `Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ServerAddresses 127.0.0.1,::1`.
  Undo with `Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ResetServerAddresses`.
- **Other devices on the LAN.** Point their DNS, or the router's DHCP DNS
  setting, at this PC's LAN IP. Allow the Windows Firewall prompt on first run
  for private networks.
- **Port 53 in use.** PocketDNS then stops with "Port 53 is already in use by
  another program". Find the owner with `netstat -ano -p udp | findstr :53`,
  then `tasklist /fi "pid eq <PID>"`. Common culprits: Internet Connection
  Sharing (the SharedAccess service), Hyper-V's Default Switch, Docker
  Desktop, or another DNS tool. Windows has no privileged ports, so admin
  rights are not needed to bind 53.
- **Changes look slow.** The server applies changes at once, but Windows
  caches answers for up to the TTL (default 60 s). Run `ipconfig /flushdns`.
  Browsers keep their own cache too.
- **Browser ignores overrides.** Chrome, Edge and Firefox can use "Secure DNS"
  (DNS over HTTPS), which bypasses system DNS. Set it to "use your current
  service provider" or turn it off.
- **Which names to use.** For made-up names use `.test`, `.internal`, `.lan` or
  `.home.arpa`. Avoid `.local`, which Windows also resolves by multicast and
  can behave inconsistently. Overriding real domains (for example
  `api.example.com` → a staging IP) also works.
- **`nslookup` shows "Server: UnKnown".** Harmless: there is no reverse record
  for `127.0.0.1`.
- **SmartScreen warning.** The exe is unsigned. Choose More info → Run anyway.
- **Start at log-on.** Task Scheduler → Create Task → trigger "At log on" →
  action "Start a program" → `pocketdns.exe`. Or put a shortcut in
  `shell:startup`.
- **Config file.** `pocketdns.toml` next to the exe. The UI rewrites it, so
  hand edits made while the exe runs are lost; stop the exe before editing by
  hand.

## How answers work

Every query gets exactly one of two treatments: a local answer, or a relay to
an upstream.

- A name that matches an enabled record is always answered locally, whatever
  the query type. Exact names win over wildcards; among wildcards the longest
  suffix wins. `*.dev.test` matches `a.dev.test` and `x.y.dev.test` but not
  `dev.test`.
- For a matched name, A queries get its IPv4 addresses, AAAA queries its IPv6
  addresses, ANY gets both. Any other type (HTTPS, MX, TXT, …), or A/AAAA when
  the name has no address of that family, gets an empty NOERROR answer.
  This is deliberate: browsers send A, AAAA and HTTPS queries in parallel, and
  if the AAAA query went upstream, Windows could prefer the real site's IPv6
  address and the override would silently fail.
- Everything else is relayed unchanged to the upstreams in order. PocketDNS
  moves to the next upstream after a timeout, a network error, or a SERVFAIL or
  REFUSED reply. If every upstream fails it answers SERVFAIL itself.
- There is no cache: the upstreams and the Windows DNS client already cache.

## Configuration

All settings live in `pocketdns.toml` next to the exe (or the file given with
`--config`). The web UI is the normal way to change it; records, upstreams,
timeout and TTL apply live. Listen addresses, the web password and log
settings are read at startup only. See [`config.example.toml`](config.example.toml)
for every option with comments.

```toml
[dns]
listen = ["0.0.0.0:53", "[::]:53"]   # restart needed to change
upstreams = ["1.1.1.1", "8.8.8.8"]    # 1-3 IP literals, optional :port
timeout_ms = 2000                     # per upstream attempt
ttl = 60                              # seconds, for local answers

[web]
listen = "127.0.0.1:8053"            # restart needed to change
password = ""                         # required when listen is not loopback

[log]
level = "info"                        # error | warn | info | debug
query_log_size = 200                  # entries kept in memory for the UI

[[records]]
id = 1
name = "myapp.test"
ip = "192.168.1.50"
enabled = true
comment = "dev box"
```

Hostnames are lowercased and may be pasted as URLs
(`https://MyApp.test:8443/login` becomes `myapp.test`). Non-ASCII names must be
entered in punycode (`xn--…`). Upstreams must be IP addresses, so there is no
bootstrap problem; an upstream that points back at PocketDNS itself is
rejected.

Command line: `pocketdns.exe [--config <PATH>]`, plus `--help` and
`--version`. The `RUST_LOG` environment variable, if set, overrides
`log.level` (for example `RUST_LOG=pocketdns=debug`).

## Web UI security

The admin page listens on `127.0.0.1` only by default and is hardened against
other websites open in the same browser:

- Requests whose `Host` header is not an IP address or `localhost` get `403`,
  which blocks DNS-rebinding attacks.
- Every change (`POST`, `PUT`, `DELETE`) must carry the header
  `X-PocketDNS: 1`, which other sites cannot add without a CORS preflight that
  PocketDNS never approves. Requests with a foreign `Origin` header are
  refused.
- If `web.password` is set, every page and API call needs HTTP Basic auth (any
  username). PocketDNS refuses to start if `web.listen` is not a loopback
  address and no password is set.
- The page loads nothing from the internet, renders all data as plain text, and
  sends a strict Content-Security-Policy.

There is no HTTPS: on a LAN, the password travels in clear text. Keep the UI on
loopback unless you need it elsewhere.

### API

| Method | Path | Body | Returns |
| --- | --- | --- | --- |
| GET | `/api/records` | — | records sorted by name |
| POST | `/api/records` | `{name, ip, enabled?, comment?}` | `201` + the new record |
| PUT | `/api/records/{id}` | `{name, ip, enabled, comment}` | the updated record |
| DELETE | `/api/records/{id}` | — | `204` |
| GET | `/api/settings` | — | `{upstreams, timeout_ms, ttl, dns_listen, web_listen}` |
| PUT | `/api/settings` | `{upstreams, timeout_ms, ttl}` | the saved settings |
| GET | `/api/status` | — | `{version, uptime_s, config_path, dns_listen, counters}` |
| GET | `/api/resolve?name=&type=A` | — | `{source, upstream?, rcode, answers, ms}` |
| GET | `/api/log` | — | recent queries, newest first |

Validation errors return `400` with `{"error": "...", "field": "name"}`; an
unknown id returns `404`.

## Building from source

Needs the stable Rust toolchain.

```sh
cargo build --release        # target/release/pocketdns(.exe)
cargo test                   # unit + integration tests, offline, on 127.0.0.1
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

On Windows the exe links the C runtime statically (see `.cargo/config.toml`),
so it runs on a clean install. It also builds and runs on Linux and macOS for
development; use a high port there, for example
`listen = ["127.0.0.1:5353"]`, and query it with
`dig @127.0.0.1 -p 5353 myapp.test`.

Every push to `master`, and every pull request into it, runs CI on Windows and
Linux; the Windows run uploads a ready-to-run `pocketdns.exe` under the run's
**Artifacts** (kept 14 days).

## Releasing

A pushed tag like `v0.1.0` makes GitHub Actions build x64 and ARM64 exes, zip
each with `README.md`, `LICENSE` and `config.example.toml`, and publish a
GitHub Release with the zips and a `SHA256SUMS.txt` file
(`.github/workflows/release.yml`).

1. Push the code to `master`. CI runs; the exe appears under the run's
   **Artifacts**.
2. Make sure `version` in `Cargo.toml` matches the tag you are about to push,
   say `0.1.0` (the workflow fails if they differ). Commit to `master`, then
   tag that commit (the workflow refuses tags on commits not on `master`):

   ```sh
   git tag v0.1.0
   git push origin v0.1.0
   ```

   The zips appear under **Releases** a few minutes later. A tag with a hyphen,
   like `v0.2.0-rc1`, becomes a pre-release.
3. If the release step fails with a 403, open the repo's **Settings → Actions →
   General → Workflow permissions** and choose **Read and write permissions**.

## Design notes

Decisions made while building v1, where the plan left a choice open:

- **Layout.** The crate lives at the repository root. Besides `main.rs` there
  is a small `lib.rs` exposing `Server::start(config, config_path)`, so the
  integration tests start the same server `main` does, on port 0.
  `Server::start` takes the config path because every UI change saves the
  file.
- **One request path.** UDP, TCP and the UI's test lookup all go through
  `dns::server::process`, which calls the pure `handler::decide()` and then
  forwards if needed. Test lookups therefore show up in the counters and the
  query log, with client `web UI`. A truncated (TC) lookup reply is retried
  over TCP.
- **Failover rule.** A SERVFAIL or REFUSED reply moves on to the next upstream;
  the last upstream's reply is relayed whatever its code. SERVFAIL is built
  locally only when no upstream replied at all.
- **Error replies.** FORMERR and NOTIMP replies are header-only. A local
  SERVFAIL echoes the question byte for byte. Local answers echo the
  question with the client's letter case.
- **Big local answers.** A local UDP answer over 512 bytes (a name with dozens
  of addresses) is replaced by an empty reply with the TC bit, so the client
  retries over TCP.
- **Limits.** The 512 in-flight permits are shared by UDP packets and TCP
  connections (one permit per connection). The `dropped` counter counts both
  unusable packets and packets dropped because the limit was hit.
- **Loop guard.** An upstream on loopback or `0.0.0.0`/`::` is rejected when
  its port matches a DNS listen port, configured or actually bound.
- **Validation limits.** Timeout 100–10,000 ms, TTL 0–86,400 s, comments up to
  200 characters on one line, query log up to 10,000 entries. The same
  hostname may map to several IPs, but the same name and IP pair only once.
- **Binding.** IPv6 sockets set `IPV6_V6ONLY` so IPv4 and IPv6 listeners
  coexist. A failed IPv4 DNS bind stops startup; a failed IPv6 bind only
  warns. On Windows, `SO_REUSEADDR` is never set, since it would let another
  program share the port; `WSAEACCES` on bind is reported as "port in use".
  When the listen port is 0 (tests only), UDP and TCP may get different ports.
- **Startup errors on Windows.** A double-clicked exe gets its own console
  window, which would vanish before the error could be read. After a startup
  error the window waits for Enter, or 60 seconds.
- **Config file.** Read once at startup. Hostnames are normalised on load; if
  that changes anything, or records lacked an `id`, the file is saved back.
  The folder is checked for write access at startup.
- **Name.** The repository is called DnsSwap; the program keeps the working
  name PocketDNS.

## License

MIT; see [LICENSE](LICENSE).
