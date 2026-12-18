# Permission boundary

ai-proxy-doctor is designed for a three-stage workflow. Each stage
needs strictly more trust than the previous one; do not collapse
them.

## Stage 1 — Read-only audit (MCP / CLI check)

- `check` / MCP `check_config` read a config and report findings.
- Static audit never touches the network and never writes.
- Safe to grant to an AI agent unattended.

## Stage 2 — Workspace-only edits

- `generate`, `--fix` (dry-run by default), guides: write only
  inside the workspace/output path the human named.
- Generated configs contain node secrets: mode 0600, atomic
  rename, backup of the previous file.
- Generator self-check (doctor audit, 0 errors) does **not**
  replace official core validation. Use
  `generate --official-check` to also run the official binary's
  validate-only command (`sing-box check`, `mihomo -t`,
  `xray run -test`) when present; when the binary is absent it is
  reported as **skipped**, never as passed.

## Stage 3 — Human-authorized deploy / live

- Installing a config into a client, restarting a core, changing
  OS network settings, and `live` probing all require explicit
  human authorization for that action.
- `live` sends only its disclosed probes after consent; it is
  limited probing, not end-to-end proof of no leak.
- **No root.** Nothing in this tool needs root; TUN/system-proxy
  setup belongs to the client app and the human.

## What static audit cannot prove

A clean static audit cannot prove there is no real-network leak.
OS DNS behaviour, NetworkManager/systemd-resolved, tunnel
kill-switch gaps, apps bypassing the tunnel, captive portals and
IPv6 runtime behaviour live outside the config file. Live probes
narrow the uncertainty; only on-device testing on the real
network settles it.
