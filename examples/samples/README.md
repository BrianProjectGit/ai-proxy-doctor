# Sample configs (sanitized)

Legitimate-shaped configs used as a 0-error gate in
`tests/test_others_expansion.py`: every file here must audit with
**zero errors** (info notes such as "hooks run as root" are allowed).

Attribution / provenance — structure follows the official documentation
examples; every hostname, user, password, secret and key is a dummy
value invented for this repo (WireGuard keys are sequential-byte
base64, not real keypairs). No third-party config was copied verbatim.

| File | Core/side | Structure source |
|---|---|---|
| `hysteria2-server-acme.yaml` | Hysteria2 server | Official Full Server Config, hy2.io (v2.hysteria.network) |
| `hysteria2-client-socks5.yaml` | Hysteria2 client | Official Full Client Config, hy2.io |
| `tuic-server.json` | TUIC server | TUIC reference server config (EAimTY/tuic README) |
| `tuic-client.json` | TUIC client | TUIC reference client config (EAimTY/tuic README) |
| `wireguard-server.conf` | WireGuard server | wireguard.com quickstart + wg-quick(8) |
| `wireguard-client-split.conf` | WireGuard client | wireguard.com quickstart + wg-quick(8) |

Field-by-field inventory and verification notes:
`docs/field-inventory-others.md`.
