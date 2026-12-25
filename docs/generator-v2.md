# Generator v2: ACL4SSR profile, atomic apply, more inputs, servers

Generator v1 turned share links / subscriptions into sing-box,
mihomo, or Xray client configs (`split` / `global` / `minimal`
profiles), emitted only when the doctor audit reported 0 errors.
V2 keeps that contract and adds four things. The unified `Node`
model from v1 already covered every protocol field the new inputs
and profiles need, so it was kept as-is (one change: secret fields
are excluded from `repr`, so a stray log line cannot leak a
password).

## 1. `acl4ssr` profile (mihomo + sing-box)

```bash
ai-proxy-doctor generate --from nodes.txt --core mihomo \
    --profile acl4ssr --platform desktop -o config.yaml
ai-proxy-doctor generate --from nodes.txt --core sing-box \
    --profile acl4ssr --platform ios -o config.json
```

Group structure follows the naming Chinese users already know from
ACL4SSR / subconverter templates: 节点选择 (select: 自动选择 /
故障转移 / every node / DIRECT), 自动选择 (url-test), 故障转移
(fallback), 广告拦截 and 应用净化 (select REJECT/DIRECT), 苹果服务,
微软服务, 电报信息, 国外媒体, 全球直连, and 漏网之鱼 as the final
MATCH. Split DNS + FakeIP are inherited from the `split` profile.

Rule data is **linked, never bundled** (ACL4SSR is CC-BY-SA-4.0,
this project is MIT):

- mihomo `rule-providers` point at the ACL4SSR classical lists
  (LocalAreaNetwork, BanAD, BanProgramAD, ProxyMedia, GoogleCN,
  ProxyGFWlist, ChinaDomain) via the jsDelivr mirror
  (`cdn.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/<name>.list`),
  `behavior: classical`, `format: text`, refreshed daily. Apple /
  Microsoft / Telegram use mihomo's built-in `GEOSITE` categories.
- sing-box `rule_set`s point at SagerNet sing-geosite / sing-geoip
  `.srs` files (geosite-cn, geoip-cn, geosite-category-ads-all,
  geosite-apple, geosite-microsoft, geosite-telegram).

sing-box deviations, by necessity — current sing-box has no
fallback outbound and no block outbound:

- 故障转移 is a `urltest` with a large tolerance (sticky, switches
  only when clearly worse), not first-alive fallback.
- 广告拦截 / 应用净化 are route + DNS `reject` rules against
  `geosite-category-ads-all`, not selectors. Delete those two rules
  to stop blocking ads.
- 国外媒体 has no sing-box group (no single geosite category maps
  to it); media traffic falls through to 漏网之鱼.

`--profile acl4ssr --core xray` is refused: Xray has no proxy
groups. Use `split` there.

## 2. Render → check → atomic apply

Every file the generator or `--fix=apply` writes now goes through
one path (`ai_proxy_doctor/atomic_write.py`):

1. Render and doctor-verify in memory (0 errors or nothing is
   written at all).
2. If the target exists, copy it to `<name>.bak` (or `.bak.1`,
   `.bak.2`, … — an existing backup is never clobbered), fsync.
3. Write the new content to a temp file **in the same directory**
   (mode applied before any data: 0600 for generated configs, the
   original mode for `--fix`), flush + `fsync`.
4. `os.replace` onto the target (atomic rename), best-effort fsync
   of the directory.

A failure before the rename leaves the original byte-for-byte
intact, removes the temp file and the backup created by that call,
and never leaves a partial file at the target path. Symlinked
configs are written through to their target. Tests simulate
replace/fsync/write failures for both `generate` and `--fix`.

## 3. More inputs: Surge / Quantumult X / Loon, full Clash YAML

`--from` now also accepts, best effort:

- **Surge / Loon node lines**, bare or as a full client config
  (only the `[Proxy]` section is read; `[Proxy Group]` / `[Rule]`
  are ignored, `direct` / group lines are skipped):

  ```text
  HK = trojan, tr.example.com, 443, password=..., sni=tr.example.com
  JP = ss, ss.example.com, 8388, encrypt-method=aes-256-gcm, password=..., obfs=http, obfs-host=cdn.example.com
  US = vmess, vm.example.com, 443, username=<uuid>, tls=true, ws=true, ws-path=/vm, ws-headers=Host:cdn.example.com
  Loon SS = Shadowsocks, ss.example.com, 443, aes-256-gcm, "password"
  Loon VLESS = VLESS, vl.example.com, 443, "<uuid>", transport=tcp, tls-name=www.microsoft.com, flow=xtls-rprx-vision, public-key=..., short-id=...
  ```

- **Quantumult X node lines**, bare or under `[server_local]`:

  ```text
  shadowsocks=qx.example.com:8388, method=chacha20-ietf-poly1305, password=..., obfs=http, obfs-host=cdn.example.com, tag=QX SS
  vmess=qx.example.com:443, method=auto, password=<uuid>, obfs=wss, obfs-host=cdn.example.com, obfs-uri=/qx, tag=QX VM
  trojan=qx.example.com:443, password=..., over-tls=true, tls-host=qx.example.com, tag=QX Trojan
  ```

- **Full Clash/mihomo YAML configs**: only `proxies:` is extracted
  (block or flow style); groups, rules, and DNS in the source are
  ignored — templates own routing. A config with only
  `proxy-providers:` errors clearly instead of fetching them.

- Share links and node lines may be mixed in one file.

Best-effort means exactly this: these ecosystems have no single
canonical grammar, so the parser accepts the union of the common
key spellings (`sni` / `tls-host` / `tls-name`, `encrypt-method` /
`method`, `skip-cert-verify` / `tls-verification`, positional or
`key=value` credentials, …), maps what it understands onto the
unified node model, ignores cosmetic keys (`udp`, `tfo`,
`test-url`, …), and **refuses** unknown keys that could change wire
semantics, unsupported types (socks5, snell, …), and nodes asking
to skip certificate verification — by field name, never echoing
secret values. If your client's spelling is refused, convert that
one node to a share link; do not expect silent guessing.

## 4. Server-side generation

```bash
# sing-box or Xray VLESS+Reality server
ai-proxy-doctor generate-server --core sing-box --dest www.microsoft.com \
    --server-address server.example.com --client-link -o server.json
ai-proxy-doctor generate-server --core xray --users 3 -o server.json

# Hysteria2 server (ACME or cert files)
ai-proxy-doctor generate-server --core hysteria2 \
    --domain server.example.com --email admin@example.com \
    --masquerade-url https://example.com \
    --server-address server.example.com --client-output client.txt \
    -o hy2.yaml
```

- Combos: `sing-box`/`xray` + Reality (VLESS, Vision flow by
  default, `--no-flow` to omit, `--users N`, private IPs rejected /
  blackholed, sniffing on Xray), `hysteria2` + Hysteria2 (ACME via
  `--domain` + `--email`, or `--cert` + `--key`; optional
  `--obfs salamander|gecko`, `--masquerade-url`, bandwidth caps,
  multi-user `userpass`).
- All key material — Reality X25519 private key, UUIDs, shortId,
  passwords — is drawn from the Python `secrets` module (OS
  CSPRNG). The Reality public key is derived with a small pure
  Python X25519 (RFC 7748, test-vector checked) so the project
  stays zero-dependency. No `random`, no timestamps, no weak
  randomness anywhere in generation.
- The generated config is doctor-audited in-process and only
  emitted at 0 errors, then written atomically (0600, `.bak` kept).
- **Store the server config safely.** It contains the Reality
  private key / Hysteria2 passwords; anyone holding it can
  impersonate or use the server, and it cannot be recovered from a
  client link. Private keys and passwords never appear in the
  summary, warnings, errors, or `repr`s — only in the config file
  (or stdout, if you ask for that) and in a client link you
  explicitly request with `--client-link` (stdout, requires `-o`)
  or `--client-output FILE` (0600). A client link needs
  `--server-address`, the public hostname/IP clients dial, which
  the generator cannot guess.
- Reality `--dest` defaults to `www.microsoft.com`; pick a real,
  reachable site appropriate for your network. Hysteria2 without
  `--masquerade-url` warns that probes get no cover site.

## 5. Subscription fetch SSRF policy (v0.90.0)

`generate --from https://…` is the generator's only network action.
The hostname is resolved **once**; every returned address must pass
an explicit public-address policy (named CIDRs, identical on
Python 3.10–3.13 — `ipaddress` classifications drift between
versions, e.g. documentation `3fff::/20` is "global" on 3.12); the
connection is pinned to a validated IP, so there is no second
resolution for a DNS-rebinding answer to exploit. The Host header
and TLS SNI/certificate name keep the original (IDNA-normalised)
hostname, certificates are verified with the default context, and
every redirect hop is resolved/validated/pinned again
(https→http downgrades are refused). One disallowed address in a
DNS answer refuses the whole hop.

Private/loopback/ULA subscription hosts (a LAN subscription
server, `nas.local`, `localhost:8080`) are refused by default.
For a LAN endpoint you control, opt in explicitly:

```bash
ai-proxy-doctor generate --from http://nas.local/sub \
    --allow-private-fetch --core mihomo -o config.yaml
```

The opt-in never enables link-local, cloud-metadata
(169.254.169.254, fd00:ec2::254, 100.100.100.200), CGNAT,
site-local, multicast, reserved/documentation/benchmarking, or
address-embedding translation prefixes (v4-mapped, NAT64, 6to4,
Teredo) — on the first hop or any redirect. Without the flag, a
local subscription can still be fed as a file or stdin
(`--from nodes.txt` / `--from -`), which never touches the
network. The same policy pins live mode's direct egress/DoH
fetches (`live --allow-private-endpoints`; see
docs/live-verification.md). Regression tests:
`tests/test_ssrf_rebinding.py`.
