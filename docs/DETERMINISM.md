# Determinism across Python versions (v0.91.0 scan)

The tool promises the same verdict for the same config. That
promise is only as strong as the standard library behaviours the
verdict depends on, and several of those drift between Python
3.10–3.13 — patch releases included. v0.88.0/v0.90.0 fixed two
instances (base64 padding tolerance, `ipaddress` classification);
v0.91.0 scanned the whole package (`src/ai_proxy_doctor/*.py`,
57k lines) for the same class and normalised or locked every
site. This document is the scan record: what was found, how each
site is handled, and what residual non-determinism is deliberate.

Measurements below were taken on CPython 3.10.22, 3.11.18,
3.12.3 and 3.13.18. CI runs the full suite on 3.10–3.13
(`.github/workflows/ci.yml`), and `tests/test_determinism.py`
locks the normalised answers so the suite itself is the
cross-version proof.

## Normalised (explicit table/grammar, stdlib not consulted)

### IP classification — `ipaddress.is_private` and friends

Measured drift: `3fff::/20` (documentation, RFC 9637) is private
on 3.10.22/3.11.18/3.13.18 but global on 3.12.3; broad networks
`0.0.0.0/0` and `0.0.0.0/1` flip `is_private` between 3.10 and
3.11+; `::ffff:a.b.c.d` flips `is_reserved` on 3.12.3. The IANA
special-purpose registries also gain entries over time, so any
future interpreter could silently reclassify an address.

Every `.is_private/.is_global/.is_reserved/.is_loopback/
.is_link_local/.is_multicast/.is_unspecified` call site (checks,
cores, community_checks, fix, hardening, others_fields,
shadowsocks, live, generate) now goes through the frozen tables
in `determinism.py`. The tables preserve the previous verdicts,
quirks included, so no finding changes meaning: documentation
TEST-NET ranges count as private, CGNAT `100.64.0.0/10` counts as
neither private nor global, IPv4-mapped IPv6 classifies by the
embedded IPv4. Surfaces that mean something else use their own
named table instead of inheriting this one:

- exposure/local-host checks (Xray listen, endpoints) use
  `LOCAL_HOST_NETS` (RFC 1918 + loopback + link-local + CGNAT +
  ULA; documentation ranges are not local) — the table Xray
  already had, now shared;
- the fetch SSRF policy (`generate.fetch_ip_allowed`) no longer
  uses `is_global` as a backstop for unnamed ranges: IPv4 is
  allowed unless named in the deny/opt-in lists, IPv6 only
  inside global unicast `2000::/3` and outside the named ranges
  (the whole IETF special block `2001::/23` is denied except its
  five globally-reachable exceptions, which stay fetchable as
  before; ORCHIDv2 `2001:20::/28` stays denied);
- hardening's broad-public-exclusion table and WireGuard
  endpoint-private (RFC 1918/ULA only) were already explicit and
  are unchanged.

Updating a table is now a deliberate, changelogged change.

### Base64 — padding tolerance and silent discarding

Measured drift: excess padding (`QUE==`, `QUJD=`, bare `=`/`==`)
is accepted by some interpreters and rejected by others; the
non-validating decoder silently discards non-alphabet characters
and stops at interior padding on some versions but not others
(`QQ==QQ==` decodes to 1 byte on ≤3.12, 3 bytes on 3.13).

Two normalised decoders in `determinism.py` cover every site:
`decode_b64_tolerant` (either alphabet, padding optional or
excess, interior padding/junk rejected) for share links,
subscriptions, MLKEM key segments, Xray key material and
Shadowsocks userinfo; `decode_b64_strict` (canonical padded
standard alphabet, Go StdEncoding shape) for PEM bodies,
WireGuard keys, mihomo tlsmirror keys and Xray freedom noise
packets. The MLKEM segment check previously used the
non-validating decoder, so a segment with junk characters could
still "decode" to 32 bytes — now rejected.

Already-normalised decoders were verified and left alone:
`ech_literal` (regex-gated, re-padded), `ss2022_literal`
(Go/Rust grammars), `key32_literal` (regex-gated, re-padded).
`b64encode` output is canonical on every version.

### JSON — Python-only constants and error wording

`json.loads` accepts `NaN`/`Infinity`/`-Infinity`, which every
core rejects at load; a config carrying one was audited as if
valid, with `float('nan')` comparisons silently disabling
checks. All config/intent/subscription/MCP entry points now use
`loads_strict_json` (parse_constant rejected). Remaining plain
`json.loads` sites are safe by construction: re-parsing our own
generated output, a quoted-string scalar in fix, a SARIF path
scanner scalar, and the live egress body (untrusted server data,
where a NaN simply yields no IP candidate).

Error text is normalised where it is output: invalid-JSON
reports carry line/column only (3.13 reworded trailing-comma
errors), the int-conversion-limit message is replaced with a
stable phrase, and `regex_literal` no longer embeds the
interpreter's `re` error text (positions/wording drift; the
exception type itself was renamed in 3.13).

Duplicate keys were already rejected (config) or collapsed with
a note (fix); the >4300-digit int limit is caught at every entry
point; float overflow (`1e999` → inf) and lone surrogates behave
the same on 3.10–3.13 and are handled downstream (sanitised
output, ASCII re-emit in MCP).

### Digits and regex classes — Unicode version

`str.isdigit()`, `int()` and the regex classes `\d`/`\s`/`\w`
accept non-ASCII digits/space/word characters, whose sets grow
with each interpreter's bundled Unicode (13.0 → 15.1 across
3.10–3.13) — and no core accepts an Arabic-Indic port number.
All `isdigit()` sites now use `is_ascii_digits` (also
length-capped, so a 5000-digit port cannot trip the
int-conversion limit at the call site), `_check_port` rejects
Unicode digits and `4_43`-style underscores, and grammar regexes
use explicit ASCII classes (`[0-9]`, `[ \t\n\r\f\v]`,
`[A-Za-z0-9_]`). Three text-collapse substitutions keep `\s+`
(Unicode space → space is the intent there), and the intent
JSON-Schema pattern strings keep ECMA `\d` (ASCII in that
dialect). A static test bans the Unicode classes elsewhere.

### URL parsing — `urlsplit`/`urlparse` failure modes

`parts.port` raises `ValueError` for out-of-range/non-numeric
ports and `urlsplit` itself raises on invalid IPv6 brackets;
several config-derived URL sites did not guard either (Hysteria2
masquerade loop check, live DoH display/extraction, subscription
redirect `urljoin`, pinned transport). All are guarded now — a
malformed URL in a config is a finding or a clean error, never a
traceback. `parse_qsl` (semicolon is not a separator since 3.10),
`unquote` (invalid `%` kept, invalid UTF-8 replaced) and `quote`
were probed on all four interpreters and are stable; behaviour
is locked by the existing generate tests.

### Ordering — hash seed, set iteration, sort ties

No `hash()` call exists in the package (AST-enforced), and no
code iterates a set literal/`set()`/set comprehension directly.
Findings are sorted by (severity, code, path, message) at every
engine boundary and in `audit_config` itself, so generation
order — including any set-order upstream — cannot swap equal
findings; `next_actions` uses the same total order. Agent output
for the bad example is byte-identical under
`PYTHONHASHSEED=0/1/42` (test-enforced). Dict iteration is
insertion order (config order) everywhere it reaches output;
joins over sets are sorted first.

## Locked by test (stable across 3.10–3.13, verified by probe)

- `urllib.parse` quoting/unquoting/query parsing (above).
- UUID parsing: own grammar in `mac_uuid_literal`; the generator
  normalises via `str(uuid.UUID(...))` to canonical form.
- Float formatting: score/sub-scores are integers; the one
  ratio format (`:.2f`) and duration parsing (exact `Fraction`
  arithmetic, float only at the end) are IEEE-stable; JSON float
  repr is shortest-round-trip on every supported version.
- `hashlib.sha256` fingerprints (SARIF, trust hashes) are
  algorithm-stable; `difflib` unified diff and
  `get_close_matches` suggestions are deterministic for the same
  input on all four versions.
- IDNA encoding (`encode("idna")`, IDNA 2003/nameprep) is frozen
  by specification, unlike UTS-46 implementations.
- YAML/INI parsers are our own; their int/float token grammars
  already gate on ASCII shape before calling `int()`/`float()`
  (overflow and digit-limit cases return the token as text).

## Not used (AST-enforced where practical)

No `datetime` or `calendar` import anywhere, and `locale` only
in `cli.resolve_lang`: verdicts do not depend on locale,
timezone or the current date. Language selection reads
`LANG`/`LC_ALL` only under `--lang auto`, by explicit prefix
match, falling back to the OS locale name where LANG is unset
(Windows) -- presentation language only, never a verdict. `os.path`/`pathlib` are file-IO only;
the one directory glob (trust hashes) is sorted. Recursion
limits differ by version, but deep nesting is caught
(`RecursionError` → clean error) at the JSON entry points and
check groups are isolated, so depth changes the error, never a
verdict.

## Deliberate non-determinism (not verdicts)

- `generate-server` keys/passwords and Reality short-ids come
  from `secrets` — fresh credentials are the point. Atomic-write
  temp names and live probe tokens/DNS query ids likewise.
- `explain`/`diff` credential fingerprints are HMACs under a
  per-process `secrets` key: equal within a run (so diff can
  compare), useless for offline dictionary attacks afterwards.
  They are not stable across runs by design.
- Live mode measures the network; timings, resolver answers and
  OS error text vary by nature. Its findings are evidence, not
  static verdicts, and it is opt-in only.
- `str.lower()`/`strip()`/`splitlines()` Unicode behaviour can
  differ for characters encoded after Unicode 13 (new scripts'
  case mappings, line separators). Hostname/type comparisons are
  ASCII-keyword matches that such characters cannot satisfy, so
  no verdict depends on them; this residual is accepted and
  noted here rather than normalised.

## Rule for future code

If a verdict depends on a stdlib classification, grammar or
ordering, it goes through `determinism.py` (or an equally
explicit table) with a locking test in
`tests/test_determinism.py`. The static scans there fail the
suite if a drifting call (`.is_private`, `hash()`, unguarded
`b64decode`, Unicode regex classes, set iteration,
locale/datetime imports) is reintroduced.
