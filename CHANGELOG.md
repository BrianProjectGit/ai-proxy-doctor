# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.99.0] - 2027-01-02

### Added: HTTP method grammar across sing-box, mihomo, Xray

- Kernel-measured 2027-01-02 with placeholder configs and a
  local TCP capture: sing-box 1.14.10 (http transport) and
  mihomo 1.19.35 (http-opts) load a non-token method
  (`GE T`, a control character inside `GET`) and send it
  verbatim in the request line, so the request is
  malformed.  Xray 26.11.9 (xhttp `uplinkHTTPMethod`) and
  mihomo (xhttp-opts `uplink-http-method`) load it but
  never send the uplink request at all.  The doctor
  passed all of these silently.
- New warnings: `transport/method-invalid` (sing-box),
  `mihomo/proxy-http-method-invalid` (http-opts and
  xhttp-opts), `xray/xhttp-uplink-method-invalid`
  (flat, `extra` and downloadSettings placements).
- Legal shapes stay silent: standard and custom token
  methods (`PURGE`, `X-CUSTOM`), lowercase tokens, and
  the empty string (each core substitutes its default).
  Registry 3,496 -> 3,499.

## [0.98.0] - 2027-01-01

### Added: HTTP header name/value grammar across sing-box, mihomo, Xray

- Kernel-measured 2027-01-01 with placeholder configs and a
  local TCP capture of the ws handshake on all three cores
  (sing-box 1.14.10, mihomo 1.19.35, Xray 26.11.9): every
  core loads a header whose name is not an RFC 9110 token
  (`Bad Header`, `Bad:Header`) and then silently drops it
  from the handshake request; a value containing CR/LF is
  sent with the line breaks rewritten to spaces; other
  control characters (0x01) are sent verbatim, so the
  request on the wire is malformed.  The doctor passed all
  of these silently.
- New warnings: `transport/header-name-invalid` and
  `transport/header-value-invalid` (sing-box, including
  `early_data_header_name`), `mihomo/proxy-header-name-invalid`
  and `mihomo/proxy-header-value-invalid` (ws/http/xhttp
  opts), `xray/header-name-invalid` and
  `xray/header-value-invalid` (ws/http/httpupgrade/xhttp
  settings).  Header values themselves are never echoed in
  the finding text.
- Legal shapes stay silent: token names with `_`/`.`/digits,
  values with tab, spaces, punctuation and non-ASCII text.
  Registry 3,490 -> 3,496.

## [0.97.0] - 2026-12-31

### Added: percent-escape grammar for transport and DoH paths

- Kernel-measured 2026-12-31: sing-box 1.14.10 refuses to
  load a ws/http/httpupgrade transport path or an https
  DNS path containing an invalid percent escape
  (`/ws%zz`, `/ws%2` -- "invalid URL escape"), but the
  doctor passed both silently.  New errors
  `transport/path-escape-invalid` and
  `dns/https-path-escape-invalid`.
- mihomo 1.19.35 (ws/xhttp/http/h2 path) and Xray 26.11.9
  (ws/xhttp/httpupgrade path) load the same value, so new
  warnings `mihomo/proxy-path-escape-invalid` and
  `xray/path-escape-invalid`: the literal reaches the
  server and cannot match a normally configured path.
- Valid escapes (`%20`, `%2F`), query strings
  (`?ed=2048`) and percent-free paths stay silent.
  Registry 3,486 -> 3,490.

## [0.96.3] - 2026-12-30

### Fixed: last Windows CI failure was in the regression test itself

- CI run 52671100235 (v0.96.2) failed all four Windows jobs
  with exactly one failing test each (1 failed, 1468 passed):
  `test_apply_mode_never_uses_fchmod_on_windows` opened its
  file without `O_BINARY`, so Windows text mode translated
  the written `b"old\n"` to CRLF and the byte assertion
  failed. The production code was not at fault; the test now
  opens with `O_BINARY` like the code it guards.

## [0.96.2] - 2026-12-30

### Fixed: Windows Python 3.12/3.13 CI failures (run 52442134312)

- CI run 52442134312 (v0.96.1) passed 11 of 13 jobs -- all
  Ubuntu, all macOS, Windows 3.10/3.11 and the action
  self-test -- and failed only Windows 3.12 and 3.13.
  Root causes, fixed at the source:
  - `atomic_write` identity re-check: on Windows
    `st_ctime_ns` is deprecated (3.12+) and its value depends
    on the query path (creation time via a path stat,
    metadata-change time via a handle), and uid/gid are
    always 0.  A file the module had just replaced therefore
    failed its own "changed while it was being checked"
    re-check on the next write, even though nothing had
    changed.  Windows identity now rests on device/inode,
    link count, mode, size and mtime, which still catch a
    concurrent edit or a swapped file; POSIX keeps ctime and
    ownership.
  - `atomic_write` mode application: Python 3.13 added
    `os.fchmod` on Windows, and the code used it whenever it
    existed.  Applying a read-only backup mode (0o400)
    through the fd before the bytes are written can make
    the write itself fail, so the Windows path now always
    stays `chmod(path, mode | owner-write)`.
  - SARIF/GitHub annotation URI: Python 3.13
    `ntpath.isabs("/elsewhere/config.json")` is False
    (rooted but drive-relative), so the cross-drive fallback
    never ran and the machine-specific path leaked into the
    artifact URI.  Rooted forms now count as absolute-like
    on every host and fall back to the final component.
- Each fix has a regression test that simulates the Windows
  behaviour on POSIX and failed before the fix.  No check
  codes, severities or registry entries changed (registry
  stays 3,486).  The CI matrix still has to be re-run after
  this release; this entry does not claim it is green.

## [0.96.1] - 2026-12-29

### Fixed: three-OS CI matrix failures (run #13)

- CI run #13 (the first full Ubuntu/Windows/macOS matrix) passed
  Ubuntu and the action self-test, failed each macOS job on one
  test, and failed 19-23 tests per Windows job.  Product bugs,
  fixed at the source:
  - `atomic_write`: files were opened without `O_BINARY`.  On
    Windows that is text mode: writes translate LF to CRLF (the
    bytes on disk differed from the verified bytes) and reads
    translate CRLF back, so `--fix=apply` on a CRLF config
    aborted as a phantom concurrent edit (exit 2).  All opens
    now request binary mode.
  - `--fix` dry-run diff: the header carried the absolute source
    path.  A long macOS temp path (`/var/folders/...`) matches
    the secret redactor's long-token pattern, so the header was
    emitted as `--- <long value redacted>.json` instead of
    `--- a/...`.  Absolute sources now collapse to the basename
    (stable relative `a/<name>` / `b/<name>` form, no machine
    directory layout in logs), relative sources are kept, and
    header lines no longer pass through secret redaction.
  - `live`: the core-binary current-directory trust check used
    `os.path` for its POSIX branch, which is `ntpath` on a
    Windows host.  It now uses `posixpath` explicitly, so the
    semantics mean the same on every host.
- Test-harness POSIX assumptions, guarded without weakening
  assertions: the GitHub Action behaviour tests locate a real
  bash (Git Bash preferred; the WSL launcher stub in System32
  is rejected and the tests skip with a stated reason when no
  real bash exists); test file reads/writes pin UTF-8 and LF
  instead of the locale encoding (cp1252 `UnicodeDecodeError`)
  and CRLF translation; subprocess output is decoded as UTF-8
  explicitly; the no-network-modules probe keeps a host-shaped
  environment (SystemRoot etc.) instead of a POSIX-only PATH;
  the missing-`os.fchmod` regression test no longer assumes
  `os.fchmod` exists to delete it.
- No check codes, severities or registry entries changed
  (registry stays 3,486).  The CI matrix still has to be
  re-run after this release; this entry does not claim it is
  green.

## [0.96.0] - 2026-12-28

### Fixed: Windows compatibility (first three-OS CI matrix run)

- The first Ubuntu/Windows/macOS CI matrix run failed all four
  Windows jobs (47 failed / 1400 passed / 8 skipped).  Root
  causes, fixed at the source:
  - `atomic_write`: `os.utime(fd, ...)` raises `TypeError` on
    Windows (only `OSError` was caught) and `os.fchmod` does not
    exist there, so every backup-keeping write crashed.  Backup
    timestamps now fall back to the path form, and mode
    application degrades to the read-only bit Windows honours.
  - `live`: the core-binary trust check compared the current
    directory case-sensitively; on Windows a binary resolved
    from the same directory with different casing would have
    been executed.  The comparison is now case-insensitive
    there, and the binary subprocess environment passes
    SystemRoot/TEMP/USERPROFILE so Windows binaries can start.
  - GitHub Action script: backslash `ACTION_PATH`/`GITHUB_OUTPUT`
    values are normalized to forward slashes for bash, and the
    interpreter falls back to `python` when `python3` is absent.
  - `.gitattributes` pins LF checkout (`eol=lf`): a CRLF checkout
    breaks the bash action script and the sha256 trust-hash
    binding.
  - Output encoding: stdout/stderr (and the MCP stdio stream)
    are pinned to UTF-8 with LF newlines.  Redirected output on
    Windows previously used the locale encoding (cp1252/cp936)
    and CRLF translation, corrupting SARIF/JSON into invalid
    UTF-8 and non-ASCII text into literal escapes.  Core-binary
    subprocess output is decoded as UTF-8 explicitly, and the
    official-check temp config is written as exact bytes (a
    write failure no longer leaks the secret-bearing temp file).
  - Config-content path grammar is host-independent: `C:/...`,
    UNC and root-relative forms count as absolute (process_path,
    hysteria2 auth command, TUIC certificate/key), TUIC
    cert==key comparison ignores slash/case for Windows forms,
    and Windows temp paths (AppData\\Local\\Temp) are flagged
    like `/tmp/`.  Intent files with a UTF-8 BOM (Notepad
    default) are accepted; `--lang auto` falls back to the OS
    locale where LANG is unset; same-file guards compare
    case-insensitively on Windows; GitHub annotation `file=`
    values are no longer double percent-encoded, and SARIF
    automation ids are separator-stable across OSes.
- The test suite's POSIX assumptions are guarded per platform
  (mode-bit assertions, FIFO, directory fsync, symlink
  privilege, shebang fake kernels, drive-relative fixture
  paths, locale encoding), with Windows behaviour simulated in
  `tests/test_windows_compat.py` (18 tests, failed before).
  Registry unchanged at 3,486 codes.

## [0.95.0] - 2026-12-28

### Fixed: malformed mihomo REALITY public-key / short-id is an
### error (mihomo rejects the config at load, kernel-measured)

- Kernel-measured with mihomo 1.19.35: a vless proxy whose
  `reality-opts.public-key` is not the raw 43-character base64 /
  base64url encoding of a 32-byte key (padded 44-char, 42-char
  and 44-char shapes measured) fails to load with "invalid
  REALITY public key"; a malformed `reality-opts.short-id`
  (non-hex, odd length, more than 16 hex characters, or an
  unquoted YAML float such as `12e34`) fails to load with
  "invalid REALITY short id". Legal and silent: empty short-id,
  uppercase hex, unquoted integer short-id, and a raw
  43-character public key in either alphabet.
- The doctor previously emitted only the warn codes
  `mihomo/proxy-reality-public-key-malformed` and
  `mihomo/proxy-reality-short-id-malformed`, so convert/generate
  to mihomo could emit a config the kernel rejects while
  reporting errors=0. The live checks now emit the new error
  codes `mihomo/proxy-reality-public-key-invalid` and
  `mihomo/proxy-reality-short-id-invalid` (same detection
  predicates, which already matched kernel behaviour; values
  are never echoed), so convert/generate to mihomo refuse such
  nodes. This matches the existing sing-box / Xray severity.
- The old warn codes are deprecated and no longer emitted.
  Per docs/STABILITY.md, changing a published code's severity
  is a major-version breaking change, so they are retained in
  the registry at their published severity, marked deprecated
  pointing at the new codes, and removed at the next major
  version. Registry 3,484 -> 3,486 codes (additions only).
  Regression tests: `tests/test_reality_mihomo_error.py`
  (8 tests, failed before).

## [0.94.0] - 2026-12-27

### Fixed: credential values no longer echo into finding text
### (found by a 140-config canary sweep, F-24)

- A canary sweep (140 configs x 2 canaries x 14 surfaces, plus
  MCP) found invalid-shaped credential values echoed verbatim
  into finding text -- exactly where a swapped-field paste puts
  a real secret, and findings land in CI logs and agent
  transcripts: mihomo vless/vmess/tuic `uuid`, WireGuard
  `private-key`/`public-key` and reality `short-id`, sing-box
  reality `short_id` (outbound and inbound, including the zh
  rendering via params), Xray reality `publicKey`/`shortId`,
  TUIC server user UUID keys, and TUIC `certificate`/
  `private_key` given a PEM block or bare secret (echoed whole
  as a "relative path"). All now render as
  `<redacted, N chars>`; the length still exposes truncation.
- `--fix` dry-run diff context lines leaked a quoted JSON
  `"secret": "..."` (the key=value redactor required an
  unquoted key) and Quantumult X `reality-base64-pubkey=` /
  `reality-hex-shortid=` values. The central sanitizer now
  handles quoted keys/values, public-key/short-id/pubkey/
  shortid/psk keywords, and PEM blocks.
- Redaction stays credential-scoped: non-credential typos
  (cipher/method names, SNI, tags) are still quoted so the
  user sees the mistake. Registry unchanged (3,484 codes);
  no check code or severity changed. Regression tests:
  `tests/test_canary_redaction.py` (8 tests, failed before).

## [0.93.0] - 2026-12-26

### Fixed: audit findings (helium xhigh 2026-12-26 + 2026-12-25 three-way audit)

Same-day audit-fix release authorised by the maintainer.
Every item below was re-verified against v0.92.0 before
fixing, with a failing-then-passing regression test
(`tests/test_audit_fixes_v093.py`, 14 tests). Registry
unchanged (3,484 codes); no check code or severity changed.

- **Trust manifest honesty pack.** `guide` declared
  `writes: false` while `guide -o` writes through the atomic
  writer (the manifest's own write_call_sites said so); it now
  declares "only to the -o path the caller supplied", and a
  test asserts no entrypoint claims `writes: false` while
  named as an atomic-writer caller. `--lang auto` reads
  `LC_ALL`/`LANG`; the `os_module` environment list now says
  so. `explain.py` no longer uses `__import__('secrets')`
  (normal import; dynamic-import allowlist is now exactly two
  sites). `agent-trust-hashes.json` now also binds
  `AGENTS.md` and `SKILL.md`.
- **ci_formats bug cluster.** `_artifact_uri` stripped a
  character set (`lstrip("./")`), mangling dotfile names;
  Windows cross-drive `os.path.relpath` could raise
  `ValueError`; SARIF rule descriptors copied the first
  instance's problem/fix (instance text, possibly quoting
  config values, in a global rule) -- descriptors are now
  generic and instance detail stays in result messages; the
  `ai-proxy-doctor/unreadable` associated rule is now defined
  in `rules`; `automationDetails.id` carries a short source
  hash so same-basename configs in different directories no
  longer collide. GitHub annotations now carry the evidence
  grade, matching SARIF.
- **Generator honesty marker.** The generate summary line now
  ends with `self_validated_only=true`, or `false` when
  `--official-check` was requested, so consumers can tell a
  self-check from official-binary validation mechanically.
- **`--allow-breaking` major gate.** The registry-snapshot
  script now refuses a breaking re-freeze unless the current
  version's major exceeds the frozen-at major; the flag alone
  no longer authorises it.
- **Pin guidance.** AGENTS.md/llms.txt/SKILL.md Action
  examples now show `@<full-commit-sha>` with the pin-SHA
  note, matching the READMEs.

## [0.92.0] - 2026-12-26

### Fixed: legacy sing-box DNS formats are errors, not info
### (found by benchmark kernel secondary scoring, kernel-measured)

- The benchmark's new kernel secondary scorer (below) re-scored
  the pilot configs with each core's own validator and caught a
  real gap: both sing-box loop configs passed the doctor with
  zero errors under v0.91.0, yet sing-box 1.14.10 `check`
  refuses them. The legacy DNS server format (`address`
  without `type`) and the legacy `dns.fakeip` options block
  were deprecated in sing-box 1.12 and removed in 1.14; the
  doctor rated the first info-only and did not report the
  second at all.
- Every variant was probed on the official 1.14.10 binary
  before encoding: a DNS server with no type (missing/null/"")
  refuses for every address shape, including empty/missing/
  null address; `dns.fakeip` present in any shape (object,
  `{}`, disabled, null, string, list) refuses; a typed server
  carrying `address` is an unknown field (`""`/null/false
  refuse, `[]`/`{}` are elided by the decoder and load);
  modern typed servers and the `type: fakeip` server load.
- New error codes `dns/legacy-server-format-removed` and
  `dns/legacy-fakeip-options-removed` (registry 3,482 ->
  3,484); `address` joins the DNS server wrong-type field set
  (`dns/server-field-wrong-type`). The published
  `dns/legacy-address-format` info and
  `dns/type-and-address` warn codes keep their frozen
  severities and still fire alongside, per the stability
  policy (severity changes wait for a major version).
  Re-scoring the pilot under v0.92.0, the doctor now agrees
  with the kernel on both sing-box tasks (doctor-pass/
  kernel-fail 2 -> 0 in the loop arm).

### Added: benchmark kernel secondary scoring

- `benchmark/run_benchmark.py --kernel CORE=PATH` (repeatable,
  sing-box/mihomo/xray) re-scores recorded configs with each
  core's own validator (`sing-box check`, `mihomo -t`,
  `xray run -test`), breaking the scorer-is-the-treatment
  circle. Results are pass/fail/unavailable/timeout;
  unavailable (no kernel for that core, e.g. Quantumult X, or
  a missing binary) is never a pass and never enters the
  kernel pass-rate denominator. `--kernel-asset-dir` seeds
  geo assets into a temporary mihomo home / xray asset dir so
  scoring needs no downloads. Doctor/kernel disagreement
  counts are reported per arm.
- Pilot secondary results (sing-box 1.14.10, mihomo 1.19.35,
  Xray 26.11.9; Quantumult X unavailable): kernel pass
  bare 4/6 scored, loop 4/6 scored -- the loop's doctor gain
  did not yet translate into kernel gain on sing-box, which
  is exactly the gap the fix above closes. Details in
  `benchmark/pilot-results.md`. 1,420 tests (15 new).

### Added: agent pass-rate benchmark (design, corpus, scorer, pilot)

- `benchmark/` measures the tool's central claim instead of
  asserting it: the same model generating configs bare (one shot)
  vs in a doctor verify-and-fix loop (paired on the same first
  generation, up to 3 repair rounds), scored by 0-error pass rate
  with rounds/seconds/warnings reported alongside.
- `benchmark/tasks.json`: 12 tasks (3 each for sing-box, mihomo,
  Xray, Quantumult X; split/global/DNS/FakeIP/multi-node intents),
  all nodes `example.com` placeholders. `benchmark/README.md`:
  design, metrics, threats to validity (scorer=treatment named
  first), reproduction and scale-up path including the
  self-review and best-of-k control arms. `run_benchmark.py`:
  zero-dependency scorer that re-derives any arm's numbers from
  the recorded configs.
- Pilot (`benchmark/pilot-results.md`): 8 stratified tasks, two
  models, raw configs and per-task metadata recorded under
  `benchmark/pilot/`. Pilot scale only — directional signal, not
  a headline effect size.

## [0.91.0] - 2026-12-25

### Fixed: verdicts no longer depend on the Python version
### (stdlib determinism scan, measured on 3.10.22/3.11.18/3.12.3/3.13.18)

- The same config could get different verdicts on different
  interpreters. A full scan of the package for version-sensitive
  stdlib behaviour found, and normalised, every site
  (docs/DETERMINISM.md is the scan record):
  - `ipaddress` classification: `3fff::/20` is private on
    3.10.22/3.11.18/3.13.18 but global on 3.12.3, broad networks
    (`0.0.0.0/0`, `/1`) flip `is_private` between 3.10 and
    3.11+, `::ffff:a.b.c.d` flips `is_reserved` on 3.12.3. All
    classification now uses frozen explicit tables in the new
    `determinism.py`, preserving previous verdicts (TEST-NET
    private, CGNAT neither private nor global). The fetch SSRF
    policy drops its `is_global` backstop: IPv6 is fetchable
    only inside `2000::/3` outside the named ranges, with the
    `2001::/23` global exceptions named explicitly.
  - Base64: excess/interior padding tolerance differs across
    versions, and the non-validating decoder silently discards
    junk (an MLKEM key segment with junk could "decode" to 32
    bytes). Tolerant and strict decoders are now normalised in
    one place; already-normalised kernel grammars (ECH, SS2022,
    key32) were verified and left alone.
  - JSON: `NaN`/`Infinity`/`-Infinity` constants, accepted by
    `json.loads` but rejected by every core at load, are now
    refused at every config/intent/subscription/MCP entry point.
    Invalid-JSON errors report line/column only (message wording
    drifts), and regex errors no longer embed interpreter text.
  - Unicode digits/classes: `isdigit()`/`int()`/`\d`/`\s`/`\w`
    accept non-ASCII digits and space whose sets grow with each
    interpreter's Unicode version; ports and grammars are now
    ASCII-explicit (`4_43` and Arabic-Indic ports are rejected).
  - `urlsplit` failure modes: config-derived URLs with invalid
    ports or IPv6 brackets crashed the Hysteria2 masquerade
    check and live DoH display; all sites are guarded.
  - Ordering: findings sort by (severity, code, path, message)
    at every engine boundary; no `hash()`, no set iteration, no
    locale/datetime imports -- all AST-enforced by
    `tests/test_determinism.py`, which also proves agent output
    is byte-identical across `PYTHONHASHSEED` values.
- Deliberate non-determinism is documented, not removed:
  `secrets`-drawn server keys, per-process explain/diff
  credential fingerprints, and live-mode network evidence.
  1,405 tests (17 new).

## [0.90.0] - 2026-12-25

### Fixed: SSRF / DNS-rebinding hardening for every direct fetch
### (external audit 2026-12-25, F-05 — measured first)

- Measured before changing anything: the audit's inference that
  subscription fetch re-resolved the hostname at connect time
  does **not** hold — it already resolved once and pinned the
  validated IP (resolver-call-count + connect-target test). The
  measurement did find real residuals, now fixed:
  - live egress and config-DoH direct fetches connected **by
    hostname** with no resolution validation, so a name
    resolving (or rebinding) to a private/metadata address was
    contacted directly. They now resolve once, validate every
    address and pin a validated IP, with Host/TLS SNI keeping
    the original hostname; redirects are returned, never
    followed.
  - The subscription address policy accepted special-purpose
    ranges whose `ipaddress` classification is "global" on some
    Python versions (site-local fec0::/10, ORCHIDv2
    2001:20::/28, documentation 3fff::/20). Policy is now
    explicit named CIDRs, identical on Python 3.10–3.13,
    covering link-local/cloud-metadata (169.254.169.254,
    fd00:ec2::254, 100.100.100.200), CGNAT, multicast,
    reserved/documentation/benchmarking and address-embedding
    translation prefixes (v4-mapped, NAT64, 6to4, Teredo);
    scoped (zone-id) addresses are refused. One disallowed
    address in a DNS answer refuses the whole hop, and the
    pinned transport re-checks addresses itself.
- LAN endpoints are an explicit opt-in, never a default:
  `generate --allow-private-fetch` (LAN subscription) and
  `live --allow-private-endpoints` (LAN egress/DoH, named in
  the live disclosure) permit private/loopback/ULA targets the
  user controls; metadata/link-local/CGNAT/special ranges stay
  refused even then, on every redirect hop. Behaviour change:
  a config DoH endpoint or `--egress-url` hostname that resolves
  to a private address is now refused without the opt-in (it
  was previously contacted unchecked); public endpoints and
  egress-via-local-proxy are unchanged.
- IDNA hostnames now send the ASCII form in Host header and TLS
  SNI. 1,388 tests (`tests/test_ssrf_rebinding.py`, 21 new).

## [0.89.0] - 2026-12-25

### Fixed: SARIF locations and fingerprint stability
### (external audit 2026-12-25, priority 3)

- `--format sarif` no longer pins every result to line 1:
  the finding path is located in the config text (JSON/JSONC
  scanner, YAML/INI indentation scan) and `region.startLine`
  points at the real line, falling back to 1 only when the
  path cannot be located (stdin, missing key). GitHub
  annotations (`--format github`) use the same line.
- `partialFingerprints` no longer embed array indices: the
  hash is over code + index-free path + semantic anchor
  (the `tag`/`name` of the indexed element), so inserting a
  node before the flagged one keeps the same alert instead
  of closing and reopening it in code scanning.
- SARIF artifact URIs are percent-encoded, so config paths
  with spaces or non-ASCII characters associate correctly
  in SARIF consumers.

## [0.88.0] - 2026-12-25

### Added: distribution credibility — Action self-test, trust-hash
### coverage, doc-number guard (external audit 2026-12-25)

- CI now dogfoods the composite GitHub Action on a real runner
  (`action-self-test` job in ci.yml): `uses: ./` against
  examples/good-config.json must pass, bad-config.json with
  `fail-on: never` must report exit-code 1, SARIF format must
  write a parseable file, and an unreadable path must still
  fail the step. The action had only been simulated locally
  since v0.83.0.
- `agent-trust-hashes.json` now binds the whole executable
  surface, not just `src/*.py` + pyproject.toml: `action.yml`,
  `scripts/*.sh`, `scripts/*.py` and `agent-trust.json` itself
  are hashed and test-enforced, so tampering with the action
  entrypoint can no longer hide behind a matching hash file.
- Doc numbers are test-guarded (`tests/test_doc_numbers.py`):
  registry count, bad/good example counts and the 14-engine
  list in README (en/zh), llms.txt, pyproject description and
  the package docstring are re-derived from code and fail the
  suite on drift. Fixed the drift this caught: bad-config
  warnings 20 -> 21 in both READMEs, engine lists that named
  only 8-9 of the 14 engines.
- Install docs lead with the published PyPI package
  (`pip install ai-proxy-doctor`, published v0.87.0 via
  trusted publishing); GitHub install remains as the
  latest-main alternative, and the bare `proxy-doctor` PyPI
  name warning stays. 1,358 tests.

## [0.87.0] - 2026-12-25

### Added: HTTP Host header grammar audit (sing-box/mihomo/Xray)

- The transport Host value is now grammar-checked on all
  three cores: sing-box `transport.headers.Host` and the
  http transport `host` list, mihomo ws/http/xhttp
  `headers.Host`, `h2-opts.host` and `xhttp-opts.host`,
  Xray ws/http/httpupgrade/xhttp `host` and
  `headers.Host`.  New warnings
  `transport/host-not-hostname`,
  `mihomo/proxy-host-not-hostname` and
  `xray/host-not-hostname` (registry 3,479 -> 3,482).
- Kernel-measured with placeholder configs (sing-box
  1.14.10, mihomo 1.19.35, Xray 26.11.9): all three load
  a WebSocket Host of `https://example.com/path`, and
  sing-box sends it verbatim on the wire (local TCP
  capture), so a pasted URL, path, wildcard or whitespace
  can never match the server vhost routing.  Load-lazy
  everywhere, hence warnings, never errors.
- Legal counterexamples stay silent: host with port, IPv4
  and bracketed IPv6 literals (with or without port),
  uppercase, one trailing dot, single label, punycode,
  and underscore labels (vhost routing is exact-string
  matching and they route in practice).  1,351 tests.

## [0.86.0] - 2026-12-24

### Added: finding-code registry freeze, machine-enforced

- The stability policy (docs/STABILITY.md) is now enforced, not
  just stated. `registry-snapshot.json` in the repository root
  freezes every published finding code and its severity
  (3,479 codes, sorted, deterministic formatting;
  `frozen_at_version` 0.86.0).
- `tests/test_stability_freeze.py` asserts the snapshot exactly
  matches the live registry (`present.py` TITLES/SEVERITIES,
  whose key sets must also match each other), so a code cannot
  be removed, renamed or re-severitised without the suite
  failing.
- `scripts/update_registry_snapshot.py` regenerates the
  snapshot: additions are allowed, but a regeneration that
  would remove a code (a rename counts as removal plus
  addition) or change a severity is refused with a non-zero
  exit and nothing written. `--check` verifies the snapshot
  exactly equals the registry without writing;
  `--allow-breaking` explicitly permits a breaking regeneration,
  prints every change, and re-freezes at the new version.
- Semver promise written into docs/STABILITY.md (with an
  English summary): code removal/rename/severity change is
  breaking and requires a major bump; additions are minor;
  wording fixes that change neither the code set nor any
  severity are patch.
- No check, generator or output behaviour changed; registry
  unchanged. 1,337 tests.

## [0.85.0] - 2026-12-23

### Added: agent-trust evidence layer (manifest schema 2)

- An external agent reviewed the v0.84.0 manifest and concluded it
  was declaration, not evidence: nothing bound it to exact code,
  its claims pointed at no re-checkable verification, the import
  audit (socket/ssl/subprocess grep) did not cover
  importlib/__import__/os/urllib/write paths, and no sandbox
  first-run conditions were stated.  All four gaps are closed:
- **Binding**: `agent-trust-hashes.json` carries sha256 of every
  `src/ai_proxy_doctor/*.py` plus `pyproject.toml`; a test fails
  if it is stale, so a release cannot ship code its hash file
  does not describe.  The manifest states the self-reference
  limit plainly (a file cannot contain the hash of the commit
  containing it): fetch manifest, hash file and source at the
  same pinned full commit SHA and verify with `sha256sum` before
  running anything.  `ai-proxy-doctor trust --hashes` prints
  hashes computed from the installed package for comparison.
- **Verification index**: the manifest's `verification` section
  maps each claim to the exact test function that enforces it
  (a test asserts every cited reference exists) and to the CI
  workflow whose run for the pinned commit can be checked
  instead of trusting the manifest.
- **Full static audit, re-derived by tests**: dynamic-import
  call sites are exactly three allowlisted ones (package lazy
  API, literal `__import__('secrets')`, MCP fixed submodule
  tuple); urllib is parse-only; filesystem-mutation call sites
  are confined to `atomic_write.py` apart from `os.devnull` in
  cli.py and generate.py's explicit `--official-check` temp
  file.  Any new site fails the suite.
- **Sandbox first run**: `sandbox_first_run` recipe -- pinned
  checkout, hash verification first, no network, read-only
  checkout/config, empty environment,
  `PYTHONDONTWRITEBYTECODE=1`, timeout/memory caps, config on
  stdin, or CI instead of local execution.
- No check, generator or output behaviour changed; registry
  unchanged.  1,325 tests.

## [0.84.0] - 2026-12-23

### Added: agent-trust manifest + check path loads no network modules

- A cautious agent should not have to run unfamiliar code to learn
  what it does.  `agent-trust.json` in the repository root states,
  per entrypoint, network/subprocess/write behaviour, zero runtime
  dependencies, and audit-first instructions (verify the import
  surface, run from a pinned checkout without installing, or use
  the GitHub Action in CI instead of local execution);
  `ai-proxy-doctor trust` prints the same manifest.  Every claim is
  enforced by tests, not just asserted: network-capable imports
  (socket/ssl/http.client/urllib.request) exist only in
  `generate.py` (explicit subscription URL) and `live.py` (explicit
  opt-in probes), subprocess only in `live.py`, no
  eval/exec/compile/os.system anywhere, manifest version in sync.
- That enforcement exposed a real gap: `import ai_proxy_doctor.cli`
  loaded socket/ssl/http.client through the package `__init__` ->
  convert -> generate chain, even though checking never touches the
  network.  Public names are now lazy (PEP 562, same API), and a
  test proves the check path loads no network/subprocess modules
  and neither `generate` nor `live`.  Folds the agent-trust item
  into the v1.0 distribution criterion.
- Registry unchanged at 3,479. 1,317 tests.

## [0.83.0] - 2026-12-22

### Added: GitHub Action wrapper (`action.yml`)

- Completes the shippable part of the v1.0 distribution
  criterion (AI-first P4): v0.82.0 shipped the CI formats, but
  gating a repository still meant hand-written pip-install glue
  in every workflow.  The root `action.yml` is a composite
  action (syntax verified against the official GitHub docs):
  inputs `paths` (one config per line), `format`
  (github/sarif/text/agent), `fail-on` (error/warn/never),
  `sarif-file`, `core`, `platform`, `lang`, `ignore`,
  `min-severity`; outputs `exit-code` (worst across paths) and
  `sarif-files`.  It runs the doctor from the action's own
  checkout (`PYTHONPATH=<action>/src`), so the audited version
  is exactly the ref the caller pinned -- no install step, no
  network, nothing to cache.  Injection safety is structural:
  inputs reach the shell only through `env:` (no `${{ }}`
  interpolation inside `run:`), enum inputs are
  allowlist-validated, and paths are single argv entries, so a
  path like `$(touch pwned)` is a literal filename.
  `fail-on: never` suppresses the findings failure only; an
  unreadable config (exit 2) always fails the step, so a
  typo'd path cannot silently pass CI.  SARIF with several
  paths writes one file per config (`-1`, `-2`, ... before the
  extension).  Verified by simulating the action's step
  locally against placeholder configs (good passes, bad
  annotates and fails, SARIF written and parseable,
  metacharacter paths literal); a live GitHub runner run is
  the one part not exercised here.  PyPI publication still
  awaits the maintainer's PyPI account and is not blocking.
- Registry unchanged at 3,479. 1,309 tests.

## [0.82.0] - 2026-12-22

### Added: CI output formats (`--format sarif`, `--format github`)

- AI-first P4, re-promoted by the v1.0 distribution criteria
  (it had been demoted behind the correctness tracks at the
  v0.80.0 meta-review for lack of usage evidence; the GitHub
  Action wrapper remains unshipped).  Previously both formats
  were rejected by argparse, so findings could not reach
  GitHub code scanning or pull-request annotations without
  hand-written glue.  `--format sarif` emits SARIF 2.1.0:
  check codes are stable `ruleId` values with deduplicated
  rule descriptors (title, problem, fix/example help,
  docs link, default level), results carry the JSON path,
  a repository-relative artifact URI, and
  `partialFingerprints` derived from code+path+occurrence
  only -- never message text, which may quote config values
  -- so one problem keeps one alert across runs.  No
  `security-severity` is claimed; these are correctness
  findings, not vulnerability scores.  `--format github`
  emits workflow-command annotations with the runner's
  escaping (message: `%`/CR/LF; properties also `:`/`,`), so
  a config value containing a newline plus a workflow
  command cannot inject a second command.  Unreadable
  configs stay exit 2 with parseable SARIF (failed
  invocation) / an error annotation; `--fix` and `--json`
  reject the CI formats instead of silently changing shape.
  Format rules verified against the official GitHub docs
  (SARIF support for code scanning; workflow commands).
- Registry unchanged at 3,479. 1,291 tests.

## [0.81.0] - 2026-12-22

### Added: TLS server-name (SNI) hostname grammar audit

- Truth audit measured against the official kernels with
  placeholder configs (sing-box 1.14.10, mihomo 1.19.35,
  Xray 26.11.9; load check plus live ClientHello capture
  against a local TLS server): every core loads any string
  as the TLS server name and sends it verbatim as the SNI,
  except that one trailing dot is stripped and an IP
  literal omits SNI entirely.  A pasted URL
  (`https://example.com`), host:port, path, wildcard,
  whitespace, empty label, underscore, oversize label or
  non-ASCII name therefore reaches the server as-is and
  cannot match its certificate or vhost.  Previously the
  audit passed all of these on all three cores.  New
  warnings `tls/server-name-not-hostname` (sing-box),
  `mihomo/proxy-sni-not-hostname` (sni/servername) and
  `xray/tls-server-name-not-hostname` (tlsSettings and
  REALITY serverName/serverNames); load-lazy everywhere,
  so warnings, not errors.  Legal counterexamples stay
  silent: plain FQDN, uppercase, one trailing dot, single
  label (localhost/intranet), punycode; a sing-box IP
  literal keeps its existing `tls/server-name-is-ip`
  warning only.
- Archived external candidates re-checked this version:
  mihomo#3284's root cause was an nftables interval ending
  at 255.255.255.255 dropping a whole batch, fixed
  upstream (sing-tun#37 merged), so no check is encoded
  for it; sing-box#4781 (fragmented QUIC reject fail-open)
  remains a heuristic with false-positive risk and stays
  archived pending stronger evidence.
- Registry 3,476 -> 3,479. 1,274 tests.

## [0.80.0] - 2026-12-22

### Fixed: sing-box endpoint/service fields on the wrong type

- Truth audit measured against the official kernel with
  placeholder configs (sing-box 1.14.10 `check`): every
  candidate field probed on every stable endpoint type
  (wireguard/tailscale/openvpn-client/openvpn-server/
  openconnect) and service type (api/derp/resolved/ssm-api/
  hysteria-realm/oom-killer/usbip-client/usbip-server).  A
  field belonging to another type in the same section
  (`private_key`/`peers`/`mtu` on tailscale, `auth_key`/
  `server` on wireguard, dial fields on openvpn-server which
  only listens, `listen`/`secret`/`detour` on oom-killer
  which neither listens nor dials, `listen`/`provider` on
  usbip-client, `memory_limit` on api, ...) is a
  strict-decode unknown field refusing the start (new errors
  `endpoint/field-wrong-type`, `service/field-wrong-type`).
  Previously the audit passed all of these.  Measured shared
  sets stay silent (endpoint `detour`/`udp_timeout` and the
  listen/dial option subsets; listen options on every service
  except oom-killer), and openvpn-server dial fields no
  longer draw `dial/*` misdiagnoses.  An empty list/object
  value is elided by the decoder and loads; `false`/`null`/
  `""`/`0` refuse.  Beta types (ikev2/masque endpoints,
  removed ccm/ocm services) and fields unknown on every
  stable type are excluded rather than guessed.
- Registry 3,474 -> 3,476. 1,261 tests.

### Plan meta-review (ships with this version, not a version itself)

- The v0.4-v1.0 daily-roadmap table in docs/EVOLUTION.md is
  now marked historical; topic selection follows the status
  block's tracks/backlog.  AI-first P4 (SARIF/GitHub
  annotations/Action) and P5 (community rule packs) are
  unshipped with no usage evidence and are demoted behind
  the correctness tracks.  The sing-box wrong-side/
  wrong-type family is complete (inbound/outbound, TLS, DNS
  server, endpoint, service); rule-set/http_clients/
  certificate_providers remain as a smaller candidate, not
  to be done consecutively.

## [0.79.0] - 2026-12-22

### Fixed: sing-box DNS server fields on the wrong server type

- Truth audit measured against the official kernel with
  placeholder configs (sing-box 1.14.10 `check`): every
  candidate field probed on every stable DNS server type.
  A field belonging to another type (`server`/`server_port`
  on local/hosts/fakeip/dhcp/mdns/tailscale/resolved/
  openvpn/openconnect, `path`/`headers` off https/h3,
  `tls` off tls/https/quic/h3, `inet4_range`/`inet6_range`
  off fakeip, `predefined` off hosts, `endpoint` off
  tailscale/openvpn/openconnect, `service` off resolved,
  `interface` off dhcp/mdns, `prefer_go` off local/dhcp/
  mdns, and the dial fields `detour`/`domain_resolver`/
  `bind_interface`/`connect_timeout`/`network_strategy`
  and friends on hosts/fakeip/tailscale/resolved/openvpn/
  openconnect, which have no dialer) is a strict-decode
  unknown field refusing the start (new error
  `dns/server-field-wrong-type`). `strategy`/`timeout`/
  `client_subnet` are DNS rule route-options (or dns
  top-level), not server fields on any type, and refuse
  likewise. Previously the audit passed all of these.
  An empty list/object value is elided by the decoder and
  loads; `false`/`null`/`""`/`0` refuse. ikev2 (1.15 beta)
  is excluded rather than guessed.
- The same audit found `dhcp` takes no `server` field at
  all: a correct dhcp server was reported as missing its
  address (`dns/server-address-required` false positive,
  fixed), and the bundled dns-deep example carried
  `client_subnet` on a server, which the kernel refuses;
  it now sits at dns top level, where it loads.
- Registry 3,473 -> 3,474. 1,250 tests.

## [0.78.0] - 2026-12-22

### Fixed: sing-box inbound/outbound wrong-side fields

- Truth audit measured against the official kernel with
  placeholder configs (sing-box 1.14.10 `check`): every
  candidate field probed on every inbound and outbound type.
  Outbound-only fields on an inbound (`server`/`server_port`/
  `server_ports`, the dial fields `connect_timeout`,
  `network_strategy`, `inet4/inet6_bind_address`,
  `bind_address_no_port`, `network_type` and friends, and the
  outbound credential fields `uuid`, `username`, `flow`,
  `packet_encoding`, `security`, `alter_id`, `plugin`,
  `global_padding`, `udp_relay_mode`, `idle_session_*`, `ssh`)
  are strict-decode unknown fields refusing the start (new
  error `inbound/field-wrong-side`). Inbound-only fields on an
  outbound (`listen`/`listen_port`, `udp_timeout`, `users`,
  `handshake`, `fallback`, `masquerade`,
  `ignore_client_bandwidth`, `auth_timeout`, `strict_mode`,
  `handshake_for_server_name`) likewise (new error
  `outbound/field-wrong-side`). Previously the audit passed
  all of these, so a client config pasted into `inbounds`
  (or a server config into `outbounds`) looked clean and then
  refused to start.
- Measured exceptions stay silent: `domain_resolver` on
  socks/http/mixed inbounds, a top-level `password` on
  shadowsocks/shadowtls inbounds, `up/down_mbps` and `obfs`
  on hysteria/hysteria2 inbounds, `congestion_control`/
  `zero_rtt_handshake`/`heartbeat` on tuic inbounds,
  `padding_scheme` on anytls inbounds, and `brutal_debug`/
  `bbr_profile` on hysteria2 outbounds. An empty list/object
  value is elided by the decoder and loads; `false`/`null`/
  `""`/`0` refuse. Unmeasured types (snell inbound, tailcat
  beta, removed dns/wireguard outbounds) are excluded rather
  than guessed.
- Registry 3,471 -> 3,473. 1,241 tests.

## [0.77.0] - 2026-12-22

### Fixed: sing-box TLS wrong-side fields, full set

- Truth audit measured against the official kernel with
  placeholder configs (sing-box 1.14.10 `check`): every
  documented TLS field probed on both sides. Client-only
  fields on a server (`disable_sni`,
  `certificate_public_key_sha256`, `certificate_sha256`,
  `utls`, `fragment`, `record_fragment`, `engine`) and
  server-only fields on a client
  (`client_certificate_public_key_sha256`,
  `client_certificate_sha256`, `client_authentication`,
  `certificate_provider`, `acme`, `certificate_authority`)
  are strict-decode unknown fields refusing the start, even
  with TLS disabled (new error `tls/field-wrong-side`).
  Reality subfields likewise: `public_key` is client-only,
  `private_key`/`handshake`/`max_time_difference` server-only
  (new error `tls/reality-field-wrong-side`; `short_id`
  exists on both). Previously the audit passed all of these,
  or misdiagnosed them (a client `certificate_provider` was
  reported as undefined, a server pin as a bad pin length);
  those subchecks now stay silent on the wrong side.
- An empty list/object value is elided by the decoder and
  loads (measured: `utls: {}`, pin `[]`); `false`/`null`/`""`
  refuse. The v0.75/v0.76 ECH/key wrong-side codes now apply
  the same empty-value exemption instead of flagging `[]`.
- Registry 3,469 -> 3,471. 1,228 tests.

## [0.76.0] - 2026-12-22

### Fixed: TLS certificate/key PEM literal grammar aligned with each kernel

- Truth audit measured against the official kernels with
  placeholder configs (sing-box 1.14.10 `check`, Xray 26.11.9
  `run -test` plus a live handshake, mihomo 1.19.35 `-t` plus
  live listener/controller handshakes). The audit previously
  accepted any string in these fields on every core. One
  shared validator (`pem_literal.py`) now carries the measured
  dialects; only structure is checked (PEM type plus a
  well-formed DER SEQUENCE), never dates or trust chains.
- sing-box parses eagerly: inline `certificate` / `key` /
  `client_certificate` / `client_key` with no usable PEM
  block (bare base64, a file path pasted as the value, the
  certificate and key pasted into each other's fields, an
  `ENCRYPTED PRIVATE KEY` block, a truncated DER body, an
  empty server string) refuse the start (new errors
  `tls/certificate-not-pem`, `tls/key-not-pem`). Chains and
  CA pools load as the kernel loads them (a pool needs one
  usable certificate; a server chain parses every block).
  A pair whose key type cannot match the certificate public
  key (RSA certificate, EC key) refuses it too (new error
  `tls/cert-key-type-mismatch`); `key`/`key_path` on a client
  and `client_key`/`client_key_path` on a server are
  strict-decode unknown fields (new error
  `tls/key-field-wrong-side`, even when TLS is disabled).
- Xray inline `certificates[].certificate`/`key` and mihomo
  `certificate`/`private-key` (listeners, top-level `tls`,
  plus `ca-str`, `tls.custom-certifactes` entries and
  listener `client-auth-cert`) hold PEM content, not paths,
  and are load-lazy: garbage, a swapped pair or a path pasted
  as the value starts fine, then fails every TLS handshake
  (new warnings `xray/certificate-not-pem`,
  `xray/key-not-pem`, `xray/cert-key-type-mismatch`,
  `mihomo/certificate-not-pem`, `mihomo/private-key-not-pem`,
  `mihomo/cert-key-type-mismatch`).
- Registry 3,459 -> 3,469. 1,220 tests.

## [0.75.0] - 2026-12-22

### Fixed: ECH config/key literal grammar aligned with each kernel

- Truth audit measured against the official kernels with
  placeholder configs (sing-box 1.14.10 `check`, Xray 26.11.9
  `run -test`, mihomo 1.19.35 `-t`, plus start-or-refuse for
  load-lazy surfaces). The same ECH material travels between
  cores in three envelopes, and each kernel refuses the other
  cores' envelope at load while the audit accepted all of them.
  One shared validator (`ech_literal.py`) now carries the
  measured dialects.
- sing-box: client `tls.ech.config` must be one `ECH CONFIGS`
  PEM block and server `tls.ech.key` one `ECH KEYS` PEM block
  (new errors `tls/ech-config-not-pem`, `tls/ech-key-not-pem`);
  bare base64, wrong PEM type, extra padding or trailing junk
  refuse the start. Server ECH with no key/key_path refuses it
  too (new error `tls/ech-key-required`); client fields on a
  server and server fields on a client are strict-decode
  unknown fields (new error `tls/ech-field-wrong-side`, even
  when ECH is disabled). Decoded bytes are not structure-checked
  at load, so garbage inside a well-formed PEM still loads.
  `tls/ech-no-config` now describes the real client behaviour
  (DNS query mode) instead of claiming ECH cannot work.
- mihomo `ech-opts.config` (proxy and xhttp download-settings)
  is bare standard padded base64 only; PEM, unpadded,
  URL-alphabet or spaced values refuse the config test (new
  error `mihomo/proxy-ech-config-not-base64`). Listener and
  top-level `ech-key` are load-lazy, so a non-PEM value is the
  new warning `mihomo/ech-key-malformed`.
- Xray `echServerKeys` is bare standard padded base64; PEM,
  URL-alphabet, spaced or mis-padded values refuse the start
  (new error `xray/ech-server-keys-not-base64`).
  `echConfigList` is load-lazy; a value that is neither base64
  nor a DNS query form is the new warning
  `xray/ech-config-list-malformed`.
- Registry 3,451 -> 3,459. 1,202 tests.

## [0.74.0] - 2026-12-22

### Fixed: Shadowsocks 2022 PSK literal grammar aligned with each kernel

- Truth audit measured against the official kernels with
  placeholder configs (sing-box 1.14.10 `check`, Xray 26.11.9
  `run -test`, mihomo 1.19.35 `-t`, shadowsocks-rust 1.25.0
  start-or-refuse, V2Ray 5.53.0 `test`, plus a live sing-box
  handshake). Each engine decoded the 2022-blake3 pre-shared
  key with its own leniency, diverging in both directions.
  One shared validator (`ss2022_literal.py`) now carries the
  measured dialects.
- Go kernels (sing-box/Xray/mihomo): standard-alphabet padded
  base64 only; CR/LF are ignored, spaces, the URL alphabet and
  missing/extra padding refuse the start. Client keys accept a
  colon chain of any length for the aes methods (every part
  exact length); a chacha20 colon chain refuses the start
  everywhere and previously passed. mihomo checked only the
  last chain part as a warning; a bad proxy key refuses the
  config test, so `mihomo/proxy-ss-2022-key-length` is now an
  error over all parts.
- Server side: sing-box inbound `password`/`users[].password`
  and Xray `settings.password`/`clients[].password` are single
  keys (no chain). Users/clients without the server PSK refuse
  the start (new errors `inbound/shadowsocks-2022-psk-required`,
  `xray/ss-2022-psk-required`); sing-box chacha20 with users
  and managed servers with a users list refuse it too (new
  errors `inbound/shadowsocks-2022-chacha-multi-user`,
  `inbound/managed-users-unsupported`). An oversize sing-box
  inbound key loads but cannot handshake with the exact-length
  key, so it is the new warning
  `inbound/shadowsocks-2022-key-oversize` instead of an error.
- mihomo shadowsocks listener: no credential refuses the start
  (new error `mihomo/listener-ss-no-credential`); a bad 2022
  user/password key is load-lazy and can never authenticate
  (new warning `mihomo/listener-ss-2022-key-length`).
- Native Shadowsocks follows the shadowsocks-rust grammar:
  standard alphabet, padding optional, no whitespace or URL
  alphabet, colon chain for the aes methods only. V2Ray does
  not know the 2022-blake3 methods at all (new error
  `v2ray/ss2022-method-unsupported`, replacing the Xray
  key-grammar findings for the same node).
- Registry 3,443 -> 3,451. 1,175 tests.

## [0.73.0] - 2026-12-22

### Fixed: 32-byte key / certificate-pin literal grammar aligned with each kernel

- Truth audit measured against the official kernels with
  placeholder configs (sing-box 1.14.10 `check`, Xray 26.11.9
  `run -test`, mihomo 1.19.35 `-t`). One lenient decoder
  (strip whitespace, either alphabet, padding optional)
  previously validated every 32-byte key, diverging in both
  directions. Four dialects now live in one shared validator
  (`key32_literal.py`); no kernel strips surrounding
  whitespace, and Go decoders ignore CR/LF anywhere.
- Reality keys: sing-box `private_key`/`public_key` and Xray
  `privateKey` are raw base64url only (43 chars, no padding,
  no `+/`); Xray client `publicKey`/`password` and mihomo
  `reality-opts.public-key` accept raw in either single
  alphabet. Padded, mixed-alphabet and space-padded spellings
  that refuse the start previously passed; the standard-
  alphabet mihomo key that loads was an error.
- WireGuard keys: sing-box endpoint/peer keys (incl.
  `pre_shared_key`) and mihomo `private-key`/`public-key`/
  `pre-shared-key` are standard padded base64 only; the
  raw-url form refuses the start and previously passed. Xray
  outbound `secretKey`/peer `publicKey`/`preSharedKey` decode
  leniently at load (any single-alphabet base64, even 2
  characters), so loadable non-32-byte keys are now the shape
  warning `xray/wg-key-shape` instead of a load error; Xray
  inbound `secretKey` is strict raw-or-padded either alphabet.
  An empty sing-box peer `public_key` loads, so
  `endpoint/wireguard-peer-public-key-required` is now a
  warning, not an error.
- sing-box `certificate_public_key_sha256` pins decode as Go
  `[]byte` JSON: padded base64 of any length loads (including
  empty and 64 hex characters); the unpadded 43-char form
  refuses the start and previously passed. Non-32-byte pins
  report as the new warning `tls/certificate-pin-length`.
  Registry 3,441 -> 3,443.
- The generator normalizes padded/standard-alphabet `pbk`
  values from share links to raw base64url; example configs
  carried padded zero Reality keys the kernels refuse and now
  carry the raw form. 1,165 tests.

## [0.72.0] - 2026-12-21

### Fixed: MAC / UUID literal grammar aligned with each kernel

- Truth audit measured against the official kernels with
  placeholder configs (sing-box 1.14.10 `check`, Xray 26.11.9
  `run -test`, mihomo 1.19.35 `-t`). sing-box TUN
  `include_mac_address`/`exclude_mac_address` parse at load
  (Go `net.ParseMAC` plus bare hex: colon/hyphen 6 or 8 groups,
  dot 3 or 4 groups, bare 12/16 hex; surrounding whitespace
  refuses the start). The doctor validated colon-only after
  stripping, reporting loadable hyphen/dot/bare/EUI-64 forms as
  errors and missing the padded form. Route
  `source_mac_address`/`wifi_bssid` and mihomo TUN
  `include-mac-address`/`exclude-mac-address` are load-lazy
  (garbage loads, silently never matches); mihomo's two fields
  were unchecked and now report as warn
  (`mihomo/tun-include-mac-address-invalid`,
  `mihomo/tun-exclude-mac-address-invalid`); registry
  3,439 -> 3,441.
- UUIDs split into three measured dialects in one shared
  validator (`mac_uuid_literal.py`). sing-box TUIC (outbound
  and inbound users) parses at load with google/uuid grammar:
  canonical, bare 32 hex, `{canonical}` and
  `urn:uuid:canonical` load, padding refuses the start. Xray
  VLESS/VMess ids parse at load with their own grammar: any
  1-30 byte string loads (hashed), 31-36 bytes must carry 32
  hex digits with dashes only at canonical segment boundaries;
  the doctor previously accepted up to 64 stripped characters,
  missing configs that refuse to start, and rejected bare-32
  and short hashed ids that load. Load-lazy surfaces
  (sing-box VLESS/VMess uuid, mihomo proxy uuid, Xray TUN
  guid) accept the unambiguous encodings and no longer strip
  padding. The generator accepts and normalizes
  bare/braces/urn UUIDs from share links. 1,148 tests.

## [0.71.0] - 2026-12-21

### Fixed: regex literal grammar aligned with each kernel engine

- Truth audit measured against the official kernels with
  placeholder configs (sing-box 1.14.10 `check`, Xray 26.11.9
  `run -test`, mihomo 1.19.35 `-t`; ~150 patterns per engine).
  sing-box and Xray compile rule patterns with Go RE2 (identical
  verdicts on every probed pattern); mihomo compiles
  DOMAIN-REGEX / PROCESS-*-REGEX with a .NET-style engine. The
  doctor validated all of these with Python `re`, diverging in
  both directions: RE2-rejected lookahead/lookbehind,
  backreferences, atomic groups, possessive quantifiers,
  `(?x)`, `\Z`, `\u`, unknown POSIX classes and repeat bounds
  over 1000 passed the audit on configs that refuse to start,
  while RE2-valid `\Q...\E`, `\p{...}`, `(?<name>)`, `(?U)`,
  `\z` and `\x{...}` were reported as errors.
- One shared two-dialect validator (`regex_literal.py`) now
  backs sing-box route/DNS regex fields, Xray `regexp:` routing
  domains and mihomo regex rules. mihomo's engine accepts
  lookahead/backreferences but rejects `\Q` and `(?P<name>)`;
  its finding text no longer claims Go syntax, and
  `mihomo/rule-regex-invalid` rises from warn to error (a bad
  pattern refuses the whole start, measured).
- Previously unchecked surfaces now covered with three new
  error codes (`dns/domain-regex-invalid`,
  `route/process-path-regex-invalid`,
  `route/package-name-regex-invalid`), including inline
  rule-set headless rules; registry 3,436 -> 3,439. Unknown
  long `\p{Name}` script names are accepted on shape only
  (missed report, never a false positive). 1,136 tests.

## [0.70.0] - 2026-12-21

### Added: mihomo domain-pattern grammar audit

- External mining surfaced partial-wildcard `fake-ip-filter`
  entries refusing the whole mihomo start; truth audit measured
  against the official kernel with placeholder configs (mihomo
  1.19.35 `-t`). One validator backs six surfaces:
  `dns.fake-ip-filter` (blacklist/whitelist mode), both
  nameserver-policy key sets, `dns.fallback-filter.domain` and
  sniffer `skip-domain`/`force-domain`. `*`/`+` must occupy an
  entire label (`+` only first, followed by another label);
  empty labels (except a single leading dot), a trailing dot
  and leading/trailing whitespace reject at load;
  `geosite:`/`rule-set:` selectors bypass (empty selector names
  reject). The doctor previously reported none of these.
- Six new error codes (`mihomo/fake-ip-filter-domain-invalid`,
  `mihomo/nameserver-policy-domain-invalid`,
  `mihomo/proxy-server-nameserver-policy-domain-invalid`,
  `mihomo/fallback-filter-domain-invalid`,
  `mihomo/sniffer-skip-domain-invalid`,
  `mihomo/sniffer-force-domain-invalid`); registry
  3,430 -> 3,436. Rule-mode filter entries and load-lazy
  `hosts` keys stay unchecked, matching the kernel. 1,127 tests.

## [0.69.0] - 2026-12-21

### Fixed: byte-size literal grammar aligned with the kernel

- Truth audit measured against the official kernel with
  placeholder configs (sing-box 1.14.10 `check`): QUIC
  `stream_receive_window`/`connection_receive_window` and the
  oom-killer `memory_limit`/`safety_margin` share one byte-size
  decoder -- a bare JSON integer is a byte count (0 = default,
  negatives load and wrap), a string is an integer plus a decimal
  unit, case-insensitive (`8MB`, `8 MB`, `8M`, `1PB` load).
- The doctor's QUIC window check diverged both ways: kernel-rejected
  bare numeric strings, decimals (`8.5MB`), binary units (`8MiB`)
  and leading spaces were silently accepted, while kernel-valid
  `8M`, `1PB`/`1EB` and 0 (default) were reported as errors. The
  oom-killer check accepted a leading space and a numeric part past
  uint64, both rejected at decode. One shared parser now serves
  both surfaces; negative windows stay semantic errors. Registry
  unchanged at 3,430 codes; 1,119 tests.

## [0.68.0] - 2026-12-21

### Fixed: bandwidth literal grammar aligned with the kernels

- Truth audit measured against the official kernels with
  placeholder configs (sing-box 1.14.10 `check`, mihomo
  1.19.35 `-t`). sing-box hysteria `up`/`down` is an integer
  plus a unit, decimal with a case-sensitive suffix: `100M`,
  `100 Mb`, `100 Pbps` and a bare JSON integer (bytes/sec)
  load, while `100.5 Mbps`, `100 bps`, `100 mbps`, a leading
  space and uint64 overflow reject at decode; the doctor had
  both directions wrong. The outbound also refuses an
  effective speed below 16384 B/s (boundary measured) and
  zero/absent, with either `up` or `up_mbps` able to supply
  the speed.
- Inbound bandwidth fields were not checked at all; new
  `inbound/hysteria-bandwidth-required`,
  `inbound/hysteria-bandwidth-invalid` and
  `inbound/hysteria2-bandwidth-invalid` codes apply the
  measured grammar there (registry 3,427 -> 3,430).
- mihomo loads every hysteria2 `up` form (load-lazy), so its
  bandwidth format stays a warning; the unit table now also
  accepts p/e and KiB-style units. Negative speeds load in
  sing-box (wrap) but stay semantic errors. 1,114 tests.

## [0.67.0] - 2026-12-21

### Fixed: port / port-range literal grammar aligned with the kernels

- Truth audit measured against the official kernels with
  placeholder configs (sing-box 1.14.10 `check`, Xray 26.11.9
  `run -test`, mihomo 1.19.35 `-t`). sing-box route
  `port_range`/`source_port_range` accept open-ended bounds
  (`:3000`, `4000:`, bare `:`) and explicit 0 bounds, which
  the doctor reported as errors, while spaced ranges
  (` 100:200 `) and `:100:200` reject at load and were
  silently accepted. Hysteria `server_ports` entries must be
  range form: a single `"1000"` rejects at load but was
  accepted. Rule `port` is a uint16 list (0 loads).
- DNS rules carry the same port fields but were not checked
  at all; new `dns/port-invalid` and `dns/port-range-invalid`
  codes apply the measured grammar there (registry 3,425 ->
  3,427).
- Xray port specs reject leading-zero single ports (`"0443"`,
  also inside comma lists) at load but accept leading zeros
  in range bounds (`"00080-00100"`), empty comma segments
  (`"443,,80"`) and 0; the doctor had both directions wrong.
- mihomo DST-PORT payloads and hysteria2 `ports` accept
  spaces around the hyphen (`1000 - 2000`) and empty slash
  segments (`443/`, `/443`); both were false positives.
  Reversed ranges and mihomo 0/>65535 ports load in their
  kernels but can never match, so they stay semantic errors.
  1,106 tests.

## [0.66.0] - 2026-12-21

### Fixed: duration literal grammar aligned with the Go core parsers

- Truth audit measured against the official kernels with
  placeholder configs (sing-box 1.14.10 `check` on urltest
  interval / rule-set update_interval / ntp interval / dial
  connect_timeout; Xray 26.11.9 `run -test` on observatory
  probeInterval / burstObservatory interval). Both decode Go
  `time.ParseDuration` shape; sing-box additionally accepts a
  `d` unit, compound included (`1d12h` loads), Xray rejects
  `d`. The doctor's regexes diverged both ways: kernel-valid
  `.5s`, `5.s`, `+5s` (and on Xray `1m30s`, `1us`, `1ns`, `0`)
  were reported as errors, while kernel-rejected `30S`,
  ` 30s ` and bare JSON numbers were silently accepted on
  sing-box duration fields.
- New shared strict parser (`duration_literal.py`, int64-
  nanosecond overflow rejected like Go) wired into the
  sing-box duration checks (days allowed), the Xray duration
  validator (no days), and the Hysteria2/TUIC duration reader
  (grammar widened only; bare numbers stay accepted there as
  those cores were not kernel-measured). Non-positive
  intervals keep their existing semantic errors; OOM-killer
  `0s` stays valid, negative stays invalid. Registry
  unchanged at 3,425 codes; 1,090 tests.

## [0.65.0] - 2026-12-21

### Fixed: remaining CIDR/IP literal surfaces + double-report dedupe

- Completes the v0.64.0 literal audit on the surfaces it had not
  measured, against the official kernels with placeholder configs
  (sing-box 1.14.10 `check`, mihomo 1.19.35 `-t`). The generic
  mihomo field-format check still used Python `ipaddress`, silently
  accepting netmask form, leading-zero prefix bits, bare IPs and
  IPv6 zones on surfaces that reject them at load:
  `dns.fallback-filter.ipcidr`, tun `route-address`,
  `inet4/inet6-route-address`, `inet4/inet6-route-exclude-address`
  (previously unverified), `inet6-address`, sniffer
  `skip-src-address`/`skip-dst-address`. The generic `cidr` format
  now uses the strict measured grammar.
- sing-box WireGuard endpoint `address`/`allowed_ips` and
  Tailscale `advertise_routes` are strict prefixes in the kernel;
  the doctor accepted netmask/`/08`/bare/zone forms. mihomo
  wireguard proxy `ip`/`ipv6` accept bare-or-prefix but reject
  netmask/`/08`/zone; sing-box `client_subnet` accepts bare,
  prefix and zone but rejects netmask/`/08` -- both now match.
- Load-lazy surfaces measured (`-t` accepts even garbage; runtime
  unverified, lenient intent check kept, no tightening):
  mihomo tun `inet4-address` (asymmetric with strict
  `inet6-address`), wireguard `allowed-ips`, `iptables.bypass`,
  listener `loopback-address`; masque/easytier address fields
  stay lenient as unmeasured.
- Double report fixed: a garbage entry on a field with a dedicated
  v0.64.0 code (lan-allowed/disallowed-ips, skip-auth-prefixes,
  fake-ip-range/6, tun route-exclude-address) produced both the
  generic field-format error and the dedicated error; now only
  the dedicated code is emitted (generic codes stay registered).
  An invalid `fake-ip-range` also fails load under
  `redir-host` (measured), so its dedicated error is no longer
  gated on fake-ip mode. Registry unchanged at 3,425 codes;
  1,085 tests.

## [0.64.0] - 2026-12-21

### Fixed: CIDR/IP literal grammar aligned with the Go core parsers

- Truth audit measured against the official kernels with
  placeholder configs (sing-box 1.14.10 `check`, mihomo 1.19.35
  `-t`, Xray 26.11.9 `run -test`): Python's `ipaddress` accepts
  literal forms all three Go parsers reject at load, so the
  doctor was silent on configs that do not start -- netmask form
  (`1.2.3.0/255.255.255.0`, rejected everywhere), leading-zero
  prefix bits (`1.2.3.0/024`, rejected by sing-box/mihomo,
  accepted by Xray), bare IPs where a prefix is required
  (mihomo rules/fake-ip-range/tun route-exclude/lan-allowed-ips/
  skip-auth-prefixes, sing-box fakeip ranges and tun address),
  IPv6 zones outside sing-box `ip_cidr`, and IPv4-mapped prefix
  bits above 32 in Xray routing `ip` (`/24` loads, `/96` and
  `/120` do not).
- New shared strict literal parser (`cidr_literal.py`) wired per
  measured surface: sing-box route/DNS `ip_cidr` (bare IP and
  zone stay legal; DNS rules were previously unvalidated, new
  `dns/invalid-cidr`), fakeip `inet4_range`/`inet6_range`, tun
  `address`/`route_address`/`route_exclude_address`; mihomo
  IP-CIDR/IP-CIDR6/IP-SUFFIX/SRC-IP-* payloads (mapped IP-CIDR
  no longer warns), `fake-ip-range` (strict IPv4),
  `fake-ip-range6` (new `mihomo/fake-ip-range6-invalid`),
  tun `route-exclude-address`, `lan-allowed-ips`,
  `lan-disallowed-ips`, `skip-auth-prefixes` (four new codes);
  Xray routing `ip`/`sourceIP`/`localIP` and CIDR fields.
- False positive fixed: sing-box `inet4_range`
  `::ffff:198.18.0.0/111` loads (mapped counts as IPv4) but was
  reported as a family-mismatch error.
- Xray fakedns `ipPool` is parsed lazily (`run -test` accepts
  even non-IP values); only the literal grammar is aligned and
  the intent error stays, runtime behaviour unverified.
  Registry 3,419 -> 3,425 codes; 1,075 tests.

## [0.63.0] - 2026-12-21

### Added: mihomo UDP ip-version defeated by IP-rule pre-resolve

- Settles the archived external-mining candidate on mihomo
  `ip-version` being silently defeated for UDP targets, measured
  against the official mihomo 1.19.35 kernel with placeholder
  configs (local DNS answering A+AAAA, VLESS outbound recording
  the XUDP target): with `ip-version: ipv6`/`ipv6-prefer`, a UDP
  domain target is sent as IPv6 under a DOMAIN rule or
  `IP-CIDR,...,no-resolve`, but as IPv4 when a resolving
  GEOIP/IP-CIDR-style rule runs first -- the rule-stage
  pre-resolve keeps its IPv4-preferring result as the
  destination and the outbound skips its own resolution.
  `dns.prefer-ipv6` and fake-ip do not change this; TCP targets
  and the proxy-server dial still honour `ip-version`.
- New `mihomo/proxy-ip-version-udp-preresolve` warn, scoped to
  UDP-capable proxies (including provider `override`) with
  `ip-version: ipv6`/`ipv6-prefer` reachable at or after a
  resolving IP rule (GEOIP/IP-CIDR/IP-CIDR6/IP-ASN, ipcidr or
  classical RULE-SET, logical rules containing one). No warning
  for `no-resolve` rules, proxies only matched before the first
  resolving rule, `udp: false`, ipv4/dual values, or
  global/direct mode.
  Registry 3,418 -> 3,419 codes; 1,062 tests.

## [0.62.0] - 2026-12-21

### Fixed: Xray quicParams truth audit vs official kernel

- Settles the archived external-mining candidate on xhttp/h3
  finalmask congestion `brutal` currency, measured against the
  official Xray 26.11.9 kernel (`run -test`, placeholder
  configs): `brutal` itself loads fine; the defects were around
  it. New `xray/quic-force-brutal-up-required` error:
  `congestion: "force-brutal"` without a positive `brutalUp`
  (missing, empty or zero) makes Xray refuse the config at load
  ("force-brutal requires up") on inbounds, outbounds and xhttp
  `downloadSettings` alike -- previously silent.
- False positives fixed: `congestion`/`bbrProfile` are compared
  case-insensitively by the kernel and `""` means unset, but drew
  enum errors. `brutalUp`/`brutalDown` bandwidth parsing now
  matches the kernel exactly: only `mbps`/`gbps`/`tbps` units
  (any case, `.5`/`5.` numbers, `""` = unset) load; `kbps`/`bps`/
  `Bps`, bare numbers and non-string values reject at load --
  previously kbps/bare were accepted and `""`/`tbps`/`.5` were
  flagged. `quicParams` under xhttp
  `downloadSettings.finalmask` now reaches the field specs and
  cross checks (it was never visited).
  Registry 3,417 -> 3,418 codes; 1,050 tests.

## [0.61.0] - 2026-12-21

### Added: external-mining batch (upstream issues, locally reproduced)

- Read-only sweep of recent sing-box / mihomo / Xray / Hysteria2
  issues (Oct-Dec 2026), deduped against the registry and prior
  mining records; candidates reproduced locally with placeholder
  configs against the official kernels (Xray 26.11.9 `run -test`,
  mihomo 1.19.35 `-t`). Seven new codes, two existing-code fixes:
  - Xray: `dns.servers` string form has no working explicit-port
    syntax -- bare `8.8.8.8:53` fails startup, `udp://host:5353`
    loads but is misparsed as a hostname with `:53` appended
    (new `xray/dns-server-string-port` error; object form is the
    fix). VLESS `mlkem768x25519plus` encryption/decryption with
    a missing/truncated final key segment crashes or rejects at
    load; only 32-/1184-byte decoded keys load (new
    `xray/vless-mlkem-key-invalid`). WireGuard `remoteDNS`
    hostname entries crash the loader (new
    `xray/wireguard-remote-dns-invalid`; `remoteDNS`/`noKernelTun`
    also stop drawing unknown-field info). Vision `testseed`
    [1]/[3] = 0 passes config test but panics at first write;
    negative/non-integer entries reject at load (new
    `xray/vision-testseed-invalid`; `testseed` stops drawing
    unknown-field info). Shadowsocks 2022 chacha20 with
    `clients` rejects at startup -- only blake3-aes-*-gcm
    supports multi-user (new `xray/ss-2022-chacha-multi-user`),
    and inbound client key length is now checked against the
    settings-level method (existing `xray/ss-2022-key-length`
    was never wired to it).
  - mihomo: correctly spelled `tls.custom-certificates` is
    silently dropped -- the kernel only reads the misspelled
    `custom-certifactes` (new
    `mihomo/custom-certificates-spelling` warn). `rule-set:` keys
    in `proxy-server-nameserver-policy` cannot match during
    startup proxy-provider health checks (rule-providers load
    later), so node-domain lookups fall back and the wrong
    answer is cached (new
    `mihomo/proxy-server-policy-ruleset-health-check` warn).
  - sing-box: ws/httpupgrade with absent Host and endpoint !=
    SNI now draws the existing `robust/cdn-host-mismatch` info
    (default Host is not the SNI; some providers answer 403).
    Previously only a present-but-different Host fired.
  - The xdrive sample's placeholder MLKEM value was itself a
    truncated-key shape; it now carries a valid-length segment.
  Registry 3,410 -> 3,417 codes; 1,037 tests.


## [0.60.0] - 2026-12-21

### Fixed: Shadowsocks / V2Ray enum severity/case truth audit vs official kernels

- The v0.57.0/v0.59.0 method applied to the remaining engines
  with official binaries: bogus and case-variant enum values
  probed against shadowsocks-rust 1.25.0 (config load) and
  V2Ray 5.53.0 (`v2ray test`), placeholder configs only,
  release digests verified. WireGuard has no comparable
  official config-test binary and stays docs-evidence.
  - Startup rejections that were warn or silent, now error:
    shadowsocks `mode` capitalisation, `plugin_mode` outside
    tcp_only/udp_only/tcp_and_udp (the previously accepted
    tcp/udp spellings reject too), `locals` protocol outside
    socks/http/tunnel/redir/dns/tun (socks5 and capitalisation
    reject), and a bare hostname in the rust `dns` field
    (only IPs, scheme URLs or predefined names load; the
    libev `nameserver` field is exempt). Xray and V2Ray both
    reject an unknown inbound/outbound protocol and a routing
    rule type other than field (warn -> error). Two new codes:
    `v2ray/httpupgrade-xray-only` (V2Ray rejects the transport)
    and `v2ray/mtproto-removed` (current V2Ray ships no
    mtproto in either direction; the good sample no longer
    carries an mtproto inbound).
  - Values V2Ray loads and silently ignores, error -> warn in
    the V2Ray engine only (Xray keeps its measured errors):
    VMess user security, stream security, TLS fingerprint,
    sockopt/freedom domainStrategy, REALITY settings and xtls
    flow. The quic transport still loads in V2Ray, so the
    Xray removed-transport error no longer fires there; the
    V2Ray deprecation warning remains.
  - False positives fixed: shadowsocks-rust methods `table`
    (now the broken-cipher error), `aes-*-cfb1/cfb8` and
    `camellia-*-ctr/cfb1/cfb8/ofb` (stream-cipher warnings)
    loaded but drew method-unknown errors; Xray/V2Ray
    `loglevel` capitalisation (`WARNING`) loads in both.
  Registry 3,408 -> 3,410 codes; 1,009 tests.


## [0.59.0] - 2026-12-21

### Fixed: enum severity/case truth audit for sing-box / mihomo / Xray

- The v0.57.0 method applied to the three main cores: bogus and
  case-variant enum values probed against the official kernels
  (sing-box 1.14.10 `check`, mihomo 1.19.35 `-t`, Xray 26.11.9
  `run -test`; placeholder configs only), severities and case
  handling corrected to match measurement. Three new codes:
  - Startup rejections that were warn or silent, now error:
    sing-box `dns.strategy` and certificate provider type
    (both case-sensitive), uTLS fingerprint (case-sensitive;
    versioned names like `chrome_120` are rejected by 1.14.10,
    the wording no longer claims they work), `log.level`
    capitalisation (`INFO` rejected); mihomo Shadowsocks cipher
    (case-sensitive), proxy-group type, DNS server entries with
    an unknown scheme or a space, and default-nameserver
    hostnames (new `mihomo/default-nameserver-hostname`; a
    malformed numeric address loads and keeps the warn); Xray
    TLS/REALITY fingerprint and log `maskAddress`.
  - Values that load silently defaulted/ignored, error -> warn:
    sing-box TUN `stack` (any value passes `check`) and TUIC
    `udp_relay_mode`; mihomo TUN `dns-hijack` entries (not
    validated by `-t`); Xray `loglevel`, DNS `queryStrategy`
    (top-level and per-server), routing `domainStrategy` and
    rule `network`, VMess user `security`, TLS
    `minVersion`/`maxVersion`. Freedom/sockopt `domainStrategy`
    do reject and stay error -- Xray is inconsistent here.
  - False positives fixed: sing-box `log.level: warning` loads;
    Xray fingerprint `Chrome` loads (case-insensitive).
  - Silently-ignored values now warn: mihomo per-proxy
    `client-fingerprint` (new
    `mihomo/proxy-client-fingerprint-unknown`; versioned shapes
    stay quiet) and Xray routing `domainMatcher` (new
    `xray/routing-domain-matcher-unknown`; it is a real field and
    no longer draws the unknown-field note). mihomo
    `global-client-fingerprint` is removed in current mihomo
    (kernel logs the removal, value has no effect): info -> warn,
    wording updated.
  Registry 3,405 -> 3,408 codes; 994 tests.

## [0.58.0] - 2026-12-21

### Added: native-client rule-type registry audit (docs evidence)

- Quantumult X and mihomo already warned on unknown rule types;
  Surge / Loon / Shadowrocket / Stash silently passed typos and
  cross-client spellings (`DOMAIN-SUFIX`, `MATCH` in an INI client,
  `FINAL` in Stash), so split routing changed with no finding.
  Four new warn codes (`surge|loon|sr|stash/unknown-rule-type`).
  No official kernel binaries exist for these clients, so the
  evidence is documentation only and severity stays warn, never
  error: Surge/Stash sets are their official rule-type indexes
  (Surge manual, Stash wiki, checked 2026-12-21); Loon/Shadowrocket
  have no complete official index, so their sets are deliberately
  generous unions of documented types (grade B) and only clear
  typos / foreign catch-alls trip them. Egern already warned via
  `egern/foreign-key`. GEOSITE and Loon RULE-SET lines keep their
  existing specific findings, not double-flagged.
- `stash/policy-undefined` and `egern/policy-undefined` were
  registered but never emitted; both now fire on complete configs
  whose rules point at an undefined policy, suppressed when
  subscription nodes could supply the name (Stash
  `proxy-providers`, Egern `external` policy group) and on
  fragments with no definitions at all.
  Registry 3,401 -> 3,405 codes; 963 tests.

## [0.57.0] - 2026-12-21

### Fixed: Hysteria2 / TUIC enum-registry truth audit vs official kernels

- The v0.54.0/v0.55.0 method applied to the remaining cores with
  official binaries: every enum value treated as merely unknown
  was probed against Hysteria2 2.14.1 (server load and client
  initialise; release digest verified) and the TUIC reference
  client/server 1.0.0 (published sha256sums verified), placeholder
  configs only. Twelve severity corrections warn -> error, two
  false-positive fixes, no new codes:
  - Hysteria2 rejects at startup: unknown `resolver.type`,
    `congestion.type`, `congestion.bbrProfile` (when BBR applies),
    `tls.sniGuard`, `acme.ca`, `acme.type`,
    `outbounds[].direct.mode`, client `transport.type`, and
    bandwidth values that are not an integer plus unit — bare
    numbers (`100`, `"100"`) and decimals (`"1.5 gbps"`) are
    rejected, `"0 mbps"` loads. The matching codes
    (`hysteria2/resolver-type-unknown`,
    `hysteria2/congestion-type-unknown`,
    `hysteria2/congestion-bbr-profile-unknown`,
    `hysteria2/tls-sni-guard-unknown`, `hysteria2/acme-ca-unknown`,
    `hysteria2/acme-type-unknown`,
    `hysteria2/outbound-direct-mode-unknown`,
    `hysteria2/transport-type-unknown`,
    `hysteria2/bandwidth-invalid`) are now errors.
  - TUIC reference rejects at startup: unknown
    `congestion_control`, `udp_relay_mode` and `log_level`
    (`tuic/congestion-unknown`, `tuic/udp-relay-mode-unknown`,
    `tuic/log-level-unknown` now errors).
  - False positives fixed: enum values are case-insensitive in
    both cores, but `direct.mode: AUTO` drew a finding; and with
    `congestion.type: reno` the BBR profile is ignored entirely
    (even a bogus value loads), so it now draws the info note
    instead of the unknown-profile finding.
  - Kept warn on measured evidence: Hysteria2 `realm.ipMode` with
    a bogus value loads (silently defaulted), unknown top-level
    keys load; TUIC unknown fields are rejected by the reference
    core but the code stays warn because fork/panel spellings
    exist — its wording no longer claims the key is ignored.
  Registry unchanged at 3,401 codes; 951 tests.

## [0.56.0] - 2026-12-21

### Fixed: external-mining batch (upstream issues, kernel-reproduced)

- Read-only sweep of recent sing-box / mihomo / Xray issue
  trackers (plus public web), deduped against the registry;
  candidate shapes reproduced locally with placeholder configs
  against mihomo 1.19.35 / Xray 26.11.9. Two new codes and one
  false-positive fix:
  - `mihomo/tuic-ech-opts-ignored` (warn, new): current mihomo
    parses `ech-opts` on a tuic proxy but never applies it when
    dialing, so the real SNI goes out in plaintext in the QUIC
    Initial with no ECH extension. Loads and connects, previously
    silent. Disabled ech-opts and other proxy types stay quiet.
  - `xray/reality-server-name-case` (warn, new): REALITY matches
    client SNI against `serverNames` byte for byte with no case
    folding; uppercase entries (or an uppercase client
    `serverName`) miss the lowercase other side and fall through
    to dest. The dest-in-serverNames comparison is now
    case-insensitive, removing the misleading info that fired
    instead.
  - False positive fixed: mihomo `hosts` domain-to-domain aliases
    are legal (kernel-measured: a chain ending in an IP entry
    dials that IP); they no longer draw
    `mihomo/hosts-invalid-address`. Garbage values, which the
    kernel rejects at startup, keep the error.
  - Already-covered shapes re-verified and archived, not
    re-added: security-none with tls/reality settings ignored,
    TUN dns-hijack with DNS disabled, invalid tun dns-mode,
    WebSocket Host vs TLS SNI mismatch. Kernel-internal or
    runtime-only reports (mixed-case Host rule matching, UDP NAT
    session reuse) have no config-side fix and were not encoded.
  Registry 3,399 -> 3,401 codes; 939 tests.

## [0.55.0] - 2026-12-21

### Fixed: type-registry truth audit for mihomo and Xray

- The v0.54.0 method applied to the other two main cores: every
  type name treated as known was probed against the official
  mihomo 1.19.35 and Xray 26.11.9 kernel config-tests (proxy /
  listener / group / rule types and DNS nameserver schemes;
  inbound/outbound protocols and stream network/security). Six
  new codes, one severity correction, two false-positive fixes,
  all kernel A/B-verified:
  - `mihomo/proxy-type-unsupported` (error, new): PASS and
    COMPATIBLE are built-in rule targets, not definable proxy
    types; a `proxies:` entry with type pass/compatible is
    rejected at startup and previously passed silently. Using
    them as rule targets stays quiet.
  - `mihomo/listener-type-unsupported` (error, new): the
    listener type is `shadowsocks`; `type: ss` on a listener is
    rejected at startup.
  - `mihomo/type-case-mismatch` (error, new): mihomo type names
    are case-sensitive; a proxy/listener/group type differing
    only by capitalisation (`SS`, `SOCKS`, `Select`) is rejected
    as an unsupported type, but the doctor lower-cased before
    checking and stayed silent.
  - `mihomo/dns-nameserver-scheme-unsupported` (error, new):
    h3://, doq://, doh://, dot:// and unix:// nameservers are
    rejected at startup (supported: https/tls/quic/udp/tcp/
    dhcp/rcode/et).
  - `mihomo/group-relay-deprecated` warn -> error: current
    mihomo rejects the removed relay group type at startup, it
    does not merely warn. Code kept stable.
  - `xray/stream-network-removed` (error, new): the http (h2)
    and quic transports were removed from current Xray and are
    rejected at startup; http previously passed silently.
  - `xray/stream-security-removed` (error, new): legacy
    `security: xtls` was removed and is rejected at startup
    (flow xtls-rprx-vision over tls/reality is unaffected).
  - False positives fixed: mihomo `PROCESS-NAME-WILDCARD` /
    `PROCESS-PATH-WILDCARD` rules and the Xray `splithttp`
    transport name (accepted former name of xhttp) no longer
    draw unknown-type findings.
  Registry 3,393 -> 3,399 codes; 928 tests.

## [0.54.0] - 2026-12-21

### Fixed: type-registry truth audit vs the official stable kernel

- Every type name treated as known (inbound / outbound / endpoint /
  service / DNS server) was probed against the official sing-box
  1.14.10 kernel check. Five new codes and three severity
  corrections, all kernel A/B-verified:
  - `outbound/dns-outbound-removed` (error, new): the dns outbound
    was removed in sing-box 1.13.0 and current kernels reject the
    config at startup; it previously shared a warn-level
    "deprecated" code with block, which still loads and keeps the
    warn.
  - `outbound/wireguard-outbound-deprecated` warn -> error: same
    removal (1.13.0), same startup rejection; code kept stable,
    wording updated to "removed".
  - `service/ssm-api-servers-empty` warn -> error: empty/missing
    `servers` crashes the stable kernel on startup (verified
    panic on 1.14.10), it is not merely useless.
  - Non-official types no longer pass silently: service type
    `observability` and DNS server type `rcode` are not official
    sing-box types (kernel: unknown type / unknown transport), so
    they now draw the existing unknown-type warnings. The bundled
    `examples/dns-deep-config.json` used the rcode type and was
    corrected to a hosts server.
  - `inbound|outbound|endpoint|dns/beta-only-type` (info, new):
    tailcat, ikev2/masque endpoints and ikev2 DNS exist only in
    the 1.15 beta line; the stable kernel rejects them as unknown,
    so they now get an explicit note instead of silence. Info, not
    error: beta cores are legitimate.
  Registry 3,388 -> 3,393 codes; 916 tests.

### Plan meta-review (ships with this version, not a version itself)

- Upstream reality check: sing-box stable 1.14.10 with 1.15 still
  in beta, mihomo 1.19.35, Xray 26.11.9 -- identical to the local
  A/B kernels, so no client `verified_up_to` refresh this round
  (refreshing without an upstream release would be padding).
- docs/EVOLUTION.md status header refreshed (was stale at
  v0.47.0) and tracks re-ranked on v0.45-v0.53 evidence:
  correctness audits (type registry, severity calibration,
  false-positive mining) first; upstream-release compatibility
  second (ikev2/masque/tailcat semantics wait for 1.15 stable);
  external mining needs a fresh batch before it yields candidates;
  anti-leak / robustness / live / generator / client-matrix tracks
  show diminishing returns and now require measured or external
  evidence per version instead of rotation. Retired candidates:
  WebRTC host-candidate guide (landed v0.48.0), scheduled
  verified_up_to refresh (now event-driven).

## [0.53.0] - 2026-12-21

### Added: USB/IP and OOM-killer service internals

- Coverage gap closed: the `usbip-client`, `usbip-server` and
  `oom-killer` services were recognised types with no semantic
  checks. 17 new checks from the official service pages and the
  1.14.10 JSON schema, each error shape A/B-tested against the
  official sing-box 1.14.10 kernel check (startup rejection =
  error; loads-but-broken = warn): server provider enum,
  `provider: dynamic` rejecting a `devices` field, default-provider
  devices requirement, empty device matches (a client `{}` entry
  stays quiet -- it imports every exported device), vendor/product
  id uint16 range, exposed server listen, port ranges (0 = the
  3240 default), server detour inbound reference, OOM size-string
  format (`"50MiB"`/`"1.5GB"`/bare numeric strings are rejected by
  the kernel), interval format and min/max ordering, safety margin
  eating the whole limit, implausibly tiny limits, and duplicate
  OOM-killer services. The usbip-client also joins the shared
  dialer checks (detour outbound reference, network strategy/type,
  connect timeout), reusing the existing `dial/*` codes.
  Registry 3,371 -> 3,388 codes; 902 tests. New sample
  `singbox-usbip-oom-services.json` audits clean and passes the
  official kernel check.

## [0.52.0] - 2026-12-21

### Added: OpenVPN/OpenConnect endpoint internals

- Coverage gap closed: OpenVPN client/server and OpenConnect
  endpoints had only type/mode/flavor basics. 37 new semantic
  checks from the official endpoint pages, each shape A/B-tested
  against the official sing-box 1.14.10 kernel check (startup
  rejection = error; loads-but-cannot-work = warn): server/servers
  conflict and entry completeness, network/topology/auth_retry/
  compression enums, tls-mode CA/certificate/key requirements and
  content-vs-path material conflicts, static_key key/address/peer/
  remote requirements and mode-exclusive fields (username, users,
  push, tls object, cipher), server address-pool family limits,
  push routes/DNS shapes, verify_client_certificate enum, and
  OpenConnect token mode/secret requirements. Version-drift field
  names are accepted either way (`remote`/`remote_address`,
  `compression`/`compress`).
- Fixed a false positive: an OpenConnect `server` without the
  `https://` scheme is valid (the scheme is added when omitted,
  kernel-verified), so `openconnect-server-not-https` now only
  fires on an explicit non-HTTPS scheme; user information, queries
  and fragments in the server value are a new error
  (`openconnect-server-url-parts`). Registry 3,334 -> 3,371 codes;
  878 tests. New sample
  `singbox-openvpn-openconnect-endpoints.json` audits clean.

## [0.51.0] - 2026-12-21

### Added: mihomo listener endpoint collisions and semantics

- New error `mihomo/listener-endpoint-duplicate`: two
  listeners, or a listener and a top-level port
  (mixed-port/port/socks-port/redir-port/tproxy-port), binding
  the same address/port/transport. Only same-transport
  overlaps on overlapping bind addresses count, so a UDP
  hysteria2 and a TCP trojan may still share a port number,
  and the same TCP port on different bind addresses is fine.
  Config test does not bind, so this runtime failure was
  previously invisible (kernel A/B on mihomo 1.19.35: -t
  passes all colliding shapes).
- Listener parity with existing proxy checks:
  `listener-hysteria2-obfs-no-password` (error),
  `listener-hysteria2-obfs-password-unused` (info),
  `listener-sudoku-padding-order` (warn), plus
  `listener-client-auth-no-cert` (warn) for
  verify-if-given/require-and-verify without client-auth-cert.
  Registry 3,329 -> 3,334 codes; 867 tests.

## [0.50.0] - 2026-12-21

### Added: Xray sockopt happyEyeballs/customSockopt internal checks

- Coverage gap closed: `happyEyeballs` and `customSockopt`
  internals were unmodelled. New contexts with field-shape
  checks (negative happyEyeballs numbers and wrong container
  types are decode errors, kernel-verified on 26.11.9) plus
  seven semantic warnings from the official sockopt page:
  happyEyeballs present but disabled (tryDelayMs 0/absent or
  maxConcurrentTry 0), ineffective with domainStrategy AsIs,
  neutralised by dialerProxy or by the outbound's
  targetStrategy, and customSockopt entries that load but are
  silently skipped (missing type, non-decimal int value,
  non-decimal level/opt). The documented-valid shape is clean
  and passes the official kernel check. Registry
  3,308 -> 3,329 codes; 866 tests.

## [0.49.0] - 2026-12-21

### Added: Xray freedom fragment/noises internal checks

- Coverage gap closed: freedom `fragment`/`noises` internals
  were unmodelled (and `noises` itself was missing from the
  allowlist, so valid configs drew unknown-field info). New
  contexts with field-shape checks plus three semantic errors:
  packets not `tlshello`/range (kernel-verified startup failure
  on Xray 26.11.9), length range starting at zero, and noise
  packet mismatched to its type (rand range / hex / base64).
  Valid fragment+noises config is clean and passes the
  official kernel check. Registry 3,294 -> 3,308 codes;
  865 tests.

## [0.48.0] - 2026-12-21

### Added: browser WebRTC host-candidate guide item (desktop)

- Field-finding landed: WebRTC enumerates local/TUN interface
  addresses as host candidates for pages/peers; no proxy config
  can stop the browser, and the TUN address itself is a
  recognisable trait. The companion guide for Windows/macOS/
  Linux now carries the browser-side fix (Chrome WebRTC IP
  handling policy = disable non-proxied UDP; Firefox
  `media.peerconnection.ice.no_host`), bilingual, plus a
  symptom->cause row. iOS/Android guides are unchanged
  (platform-scoped, tested). Registry unchanged at 3,294
  codes; 864 tests.

## [0.47.0] - 2026-12-21

### Fixed: intent drift false positives on native clients

- Drift audit only understood sing-box/mihomo/Xray shapes, so a
  generated Quantumult X/Surge/Loon/Shadowrocket/Stash/Egern
  config that exactly matched the declared intent was flagged
  `intent/domestic-direct-missing` + `intent/leak-guards-missing`.
  Rule evidence now covers native INI section lines
  (ChinaMax/domain-set direct, PROTOCOL/DEST-PORT reject,
  udp_drop_list), Stash (mihomo shape) and Egern rule dicts.
  Generated anti-leak configs for all nine cores now drift-audit
  clean against the default intent, and the reverse direction
  still fires. Registry unchanged at 3,294 codes; 863 tests.
- Plan meta-review (not a version): docs/EVOLUTION.md status
  refreshed -- intent loop complete, external-mining queue
  empty, selection priority restated.

## [0.46.0] - 2026-12-21

### Added: fake-ip-filter STUN exemption check

- New info check `mihomo/fake-ip-filter-stun-exempt` (bilingual):
  a blacklist fake-ip-filter entry matching STUN hostnames
  (`stun.*`, `*.stun.*`) resolves them to real addresses,
  bypassing FakeIP split-routing consistency; with STUN ports
  rejected it is dead config, without rejection it is where the
  real interface address can surface. Field-finding item landed
  at info severity: the exemption is not itself a leak, and the
  finding says so. Registry 3,293 -> 3,294 codes; 862 tests.
  The flagged config shape loads on the official mihomo
  1.19.35 kernel.

## [0.45.0] - 2026-12-21

### Added: fail-closed intent decision (no DIRECT fallback)

- New intent field `fail_closed` (default on): proxy selectors
  carry no DIRECT member, so dead nodes fail closed instead of
  silently going direct and exposing the real address. It is a
  consequence-language trade-off question (`fail-closed` answer
  key), appears in explain/diff with explicit risk direction
  (turning it off is risk increase), and is in the published
  JSON Schema.
- Generation honours it: intent/MCP generation drops DIRECT from
  the mihomo PROXY group (sing-box selectors were already
  fail-closed); non-intent generation is unchanged.
- New drift check `intent/direct-fallback-present` (warn,
  bilingual): a fail-closed intent whose config selector/group
  still contains DIRECT. Registry 3,292 -> 3,293 codes; 861
  tests. Fail-closed mihomo config passes the official 1.19.35
  kernel check.

## [0.44.0] - 2026-12-21

### Added: MCP intent tools, published intent JSON Schema, fuzz proof

- Five MCP tools expose the intent layer to agents directly:
  `intent_plan`, `intent_questions`, `intent_explain`,
  `intent_diff`, `intent_schema`; `generate_config` accepts
  `intent`/`preset`/`answers` and derives profile, Apple routing,
  platform, client and server version from the plan (explicit
  profile + intent together is an error, never a silent merge).
- `docs/intent-schema.json` publishes the intent document as JSON
  Schema (draft 2020-12), generated from the same field tables the
  parser enforces (`ai-proxy-doctor intent schema`); a test asserts
  the published file, the schema and the parser cannot drift.
- Fuzz/round-trip property tests: 3,000 seeded mutated documents
  never crash the parser (only `IntentError`), anything accepted
  round-trips exactly, and all 64 boolean/use combinations
  round-trip. Registry unchanged at 3,292 codes; 857 tests.
  Intent-generated configs pass official kernel checks
  (sing-box 1.14.10, mihomo 1.19.35, Xray 26.11.9).

## [0.43.0] - 2026-12-21

### Added: intent explain and consequence-language intent diff

- `intent explain` reads a declared intent back in plain
  language (EN / 简体中文): routing, Apple choice, guard state,
  derived profile, and unresolved trade-offs by name -- so a
  user/agent can confirm the intent says what they meant before
  generating.
- `intent diff --against-json/--against-preset` diffs two
  intents in consequence language, not field names: each change
  carries EN/中文 consequence and an explicit risk direction
  (increase/decrease/neutral). Disabling guards or allowing
  WebRTC is flagged as risk increase; a new intent that disables
  guards without the acknowledgement is reported
  (`requires_acknowledgement`, exit 1) instead of crashing.
- Registry unchanged at 3,292 codes; 851 tests. Preset-generated
  Xray config passes the official 26.11.9 kernel check.

## [0.42.0] - 2026-12-21

### Added: named intent presets with provenance and evidence grades

- Five presets (`domestic-split`, `global-privacy`, `call-ready`,
  `gaming`, `apple-push`) expand to declared intent fields;
  `ai-proxy-doctor intent presets` lists them with bilingual
  descriptions and an honest evidence grade per preset
  (design-rule vs measured basis, never dressed up).
- Every intent field records provenance (`preset:<name>` /
  `user` / `default`) in the plan JSON, so an agent can explain
  where each value in a generated config came from.
- Explicit fields override preset values, but the override is
  warned about by name and marked `user` -- never silent.
  Unknown presets/fields and invalid values are errors.
- CLI: `generate --intent-preset NAME` (combines with flags or a
  JSON document) and `intent plan|questions --preset NAME`.
- Registry unchanged at 3,292 codes; 846 tests. Every preset
  generates 0-error configs on all nine cores; preset-generated
  sing-box config passes the official 1.14.10 kernel check.

## [0.41.0] - 2026-12-21

### Added: intent generation for native clients (all nine cores)

- Intent mode no longer refuses native clients: Quantumult X,
  Surge, Loon, Shadowrocket, Stash and Egern generate from the
  same declared intent as sing-box/mihomo/Xray.
- Hardened profiles now truly differ from split/global on native
  clients: each emits its verified QUIC/STUN reject shape
  (Quantumult X `udp_drop_list`, Surge/Loon `PROTOCOL,QUIC/STUN`,
  Shadowrocket/Stash logical UDP+port rules, Egern
  `and:[protocol, dest_port]`). Before, anti-leak silently
  degraded to the split template there.
- Apple-via-proxy removes Apple direct rules (and Apple system
  DNS overrides) on native clients too; previously the flag was
  ignored outside the three main cores.
- Fixed the INI rule parser misreading logical rules:
  `AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT` reported a
  sub-rule fragment as an undefined policy.
- Registry unchanged at 3,292 codes; 841 tests. Intent-generated
  configs pass official sing-box 1.14.10 / mihomo 1.19.35 /
  Xray 26.11.9 kernel checks; native combos audit 0 errors,
  0 warnings.

## [0.40.0] - 2026-12-21

### Added: trade-off Q&A and acknowledgement records

- `questions_for_intent` lists consequence-language trade-off
  questions (WebRTC for gaming/video-call, Apple routing) with
  options, current value, and whether the user actually resolved
  it or it is still a silent default; `apply_answers` folds
  answers back into the intent, rejecting unknown keys/values.
- Accepted leak consequences are now recorded on the plan
  (`acknowledgements`: key, accepted, consequence in EN + 简体中文)
  for both disabling leak guards and allowing WebRTC, and
  `IntentPlan.to_dict()` exposes the whole plan as agent JSON.
- CLI: `ai-proxy-doctor intent plan|questions --intent-json ...`
  with `--answers '{"webrtc":"allow"}'`, JSON or text, EN/zh.
- Registry unchanged at 3,292 codes; 837 tests. Official kernel
  checks pass for intent-generated configs.

## [0.39.0] - 2026-12-21

### Added: intent drift audit for existing configs

- `audit_intent_drift(config, core, intent)` reads rule-level
  evidence (CN direct, Apple direct, QUIC/STUN reject) from
  sing-box/mihomo/Xray configs as-is and reports where the config
  contradicts the declared intent: five new registered codes
  (`intent/domestic-direct-missing`,
  `intent/domestic-direct-unexpected`,
  `intent/apple-direct-mismatch`, `intent/leak-guards-missing`,
  `intent/webrtc-blocked`), bilingual titles/problem/fix.
  Absence of evidence is a warning, never an error: another
  mechanism (full TUN UDP capture) may implement the intent.
- CLI: `ai-proxy-doctor --intent-file FILE|--intent-json JSON
  config` adds drift findings to the normal audit.
- Generated anti-leak configs for all three cores match the
  default intent with zero drift; each drift direction is
  fixture-tested. Registry 3,287 -> 3,292 codes; 833 tests.
  Official kernel checks pass for intent-generated configs.

## [0.38.0] - 2026-12-21

### Added: platform/client intent drives guide and staleness warnings

- Intent gains `platform`, `client`, `client_version` (JSON fields
  and `--intent-platform/--intent-client/--intent-client-version`).
  They validate against the client knowledge base: unknown
  platform/client and client/platform mismatches are errors, a
  single-platform client implies its platform.
- A declared platform/client makes the companion app/OS settings
  guide required: generation prints the exact guide command when
  `--guide-output` was not given, instead of silently emitting a
  config whose other half (client toggles) is unexamined.
- `client_version` newer than the knowledge base's
  `verified_up_to` warns in the plan and reaches the client audit
  (`client/kb-stale`); `--platform`/`--client` conflicting with the
  declared intent are errors, not silent overrides.
- Registry unchanged at 3,287 codes; 830 tests. Official kernel
  checks pass for intent-generated sing-box/mihomo/Xray configs.

## [0.37.0] - 2026-12-21

### Added: declared server version makes MLKEM severity deterministic

- Intent gains `server_version` (JSON schema field, CLI
  `--intent-server-version`; check gains `--server-version`). It is
  a declared input about the server the config connects to, never
  read from the config itself.
- With a declared Xray >= 26.9.8, the REALITY MLKEM findings
  upgrade: `mihomo/reality-mlkem-not-enabled`,
  `mihomo/reality-mlkem-fingerprint` and
  `xray/reality-mlkem-fingerprint` warn -> error (the server
  rejects such ClientHellos deterministically; measured locally
  against the official 26.11.9 kernel on 2026-12-18), and
  `outbound/reality-mlkem-upstream` info -> warn (patched forks
  exist, so error would blame the config for the build). Unknown
  or older server versions keep the previous severities; nothing
  is ever downgraded.
- Generation fails closed: an intent declaring a new server with
  a node lacking the MLKEM share emits nothing instead of a config
  that cannot connect.
- Registry unchanged at 3,287 codes; 826 tests. Official kernel
  checks pass for intent-generated sing-box/mihomo/Xray configs.

## [0.36.0] - 2026-12-21

### Added: versioned JSON intent schema with strict parsing

- `parse_intent` / `intent_to_dict` (schema_version 1): unknown
  fields, wrong types (including `1`/`"true"` for a boolean), an
  unsupported schema version, and non-object documents are errors
  naming the field -- nothing is silently coerced or ignored, so a
  typo cannot turn the declared intent into a different config.
  Round-trip is exact.
- Conflict validation in `resolve_intent`: a stale
  `acknowledge_leak_risk` without disabling leak guards is an
  error (acknowledgements must not carry over); no-op combinations
  (`apple_via_proxy` under the global profile, `allow_webrtc` with
  guards already off) now warn instead of passing silently.
- CLI: `generate --intent-file FILE` / `--intent-json JSON`,
  mutually exclusive with each other and with `--intent-*` flags.
- Registry unchanged at 3,287 codes; 823 tests. Intent-generated
  sing-box/mihomo/Xray configs pass the official kernel checks
  locally (sing-box 1.14.10, mihomo 1.19.35, Xray 26.11.9).

## [0.35.0] - 2026-12-20

### Added: intent layer v1 (plain-language request -> professional spec)

- New `intent` module: structured intent (`use`, `domestic_direct`,
  `apple_via_proxy`, `allow_webrtc`, leak-guard switches) is mapped
  by rule -- not per-platform templates -- to a generator profile
  plus spec notes. The professional spec (dual-stack FakeIP pools,
  qtype 65 rejection, strict split DNS, strict-route where
  supported) is derived, never asked.
- Trade-offs are surfaced in consequence language (EN + 简体中文):
  Apple via proxy (push reliability vs domestic Apple speed) and
  WebRTC for gaming/video-call (peer discovery vs real interface
  address exposure). Leak guards stay on by default; disabling
  QUIC/STUN rejection requires an explicit acknowledgement and the
  plan records the warning.
- CLI: `generate --intent-use general|browsing|gaming|video-call
  [--no-intent-domestic-direct] [--intent-apple-via-proxy]
  [--intent-allow-webrtc] [--intent-disable-leak-guards
  --intent-acknowledge-leak-risk]` for sing-box/mihomo/Xray; the
  derived plan prints to stderr and the config still must pass the
  full doctor audit at 0 errors. `apple_direct` is now a generator
  parameter (default unchanged).
- Registry unchanged at 3,287 codes; 815 tests. Intent-generated
  sing-box (iOS, video-call + Apple via proxy), mihomo (Windows,
  global) and Xray (gaming + WebRTC allowed) configs pass the
  official kernel checks locally (sing-box 1.14.10, mihomo 1.19.35
  with geo data present, Xray 26.11.9). Plan meta-review: the
  mihomo tlsmirror/AmneziaWG queue item is already landed (deep
  semantic checks exist), so intent was next; external mining found
  only kernel-internal issues this round (sing-box#4818 Tailscale
  PTY ownership, not config-checkable).

## [0.34.0] - 2026-12-19

### Added: sing-box 1.14.10 strict action-field compatibility

- Field finding (real device, 2026-12-19): a DNS rule with
  `action: reject` carrying a leftover `server` field was rejected
  by sing-box 1.14.10 strict decoding (unknown field), so no
  profile started. The doctor only rated it info. Action field
  sets for DNS and route rules are now modelled from the official
  rule-action pages and measured against the official 1.14.10
  kernel with single-variable configs: a field belonging to a
  different action is an error (`dns/rule-action-field-misplaced`,
  `route/rule-action-field-misplaced`; empty lists exempt, as the
  kernel accepts them). `--fix` removes misplaced fields.
- Severity upgrades (same evidence): `dns/rule-server-on-reject`,
  `dns/rewrite-ttl-on-reject`, `route/hijack-dns-with-outbound`
  and `dns/match-response-without-evaluate` info/warn -> error.
- More measured startup rejections now caught: action fields in
  logical sub-rules (`dns/route/rule-action-in-nested-rule`),
  `ccm`/`ocm` services removed in 1.14.10
  (`service/removed-type`), legacy DNS `strategy` combined with
  evaluate/match_response/ip_version/query_type
  (`dns/strategy-legacy-incompatible`), `race` without
  match_response or on a non-final action (`dns/race-invalid`),
  and `respond` with no preceding evaluate
  (`dns/respond-without-evaluate`). External mining
  (sing-box#4792) added `dns/rule-preferred-by-undefined`: the
  kernel `check` accepts a missing preferred_by tag and startup
  fails later.
- Registry 3,278 -> 3,287 (sing-box 461 -> 470); 806 tests.
  Generated sing-box (iOS split, Windows robust) and Xray configs
  pass the official kernel checks locally; the generated mihomo
  config passes doctor with 0 errors and the kernel test with
  geo data present (MMDB download is blocked in the sandbox).
  Plan meta-review: Hysteria2 2.14.1 changes no config fields;
  ccm/ocm deepening is dropped from the queue (removed upstream).

## [0.33.0] - 2026-12-18

### Changed (breaking): protocol-robustness naming, no aliases kept

- Maintainer instruction: public naming follows the technical-research
  positioning with no transition period. The protocol-robustness
  check-code prefix is now `robust/` (was a legacy prefix; old codes
  no longer resolve), the agent JSON sub-score key is now
  `sub_scores.robustness` (old key no longer emitted), and the
  legacy generator profile alias is removed — `--profile robust`
  is the only hardened global preset name (old name now errors).
- Registry size, severities and check semantics unchanged (3,278
  codes); only identifiers changed. Pre-1.0 minor bump per semver
  for the breaking rename.

## [0.32.4] - 2026-12-18

### Fixed: server configs no longer audited as clients

- Field finding: a proxy server config (authenticated Reality
  inbound, direct/freedom egress) collected client-context info
  findings for correct server behaviour. New conservative
  server-context detection (`is_server_config`): an authenticated
  proxy inbound (Xray `settings.clients` / Reality server fields /
  TLS certificates; sing-box `users` / Reality private key) with no
  TUN capture inbound. Client and hybrid (TUN + server inbound)
  configs keep every warning.
- Suppressed in server context only: `xray/freedom-first-outbound`,
  `route/final-direct`, `dns/no-servers`,
  `client/desktop-no-tun`, `client/implicit-defaults`.
  `security/private-key-in-config` title no longer says "client
  config". Registry unchanged at 3,278; no code/severity/schema
  changes. Regression fixtures cover server, client, hybrid,
  unauthenticated-inbound and garbage shapes.

## [0.32.3] - 2026-12-18

### Added: two checks from external forum/issue mining (batch 1)

- Mined GitHub issues (mihomo/sing-box/Xray), V2EX, HN and public
  write-ups read-only; most cases were already covered. Two real
  gaps, each manufactured locally and confirmed uncaught before the
  fix, now warn checks with en+zh text and fixtures:
  `mihomo/group-empty-fallback-fail-open` (provider group without
  empty-fallback silently falls back to direct COMPATIBLE), and
  `mihomo/sniffer-fakeip-proxy-hostname` (sniffer override-destination
  can re-resolve the proxy hostname to FakeIP, mihomo#2740).
- Generator now puts proxy server hostnames in fake-ip-filter;
  - Registry 3,276 -> 3,278.
- A third candidate (absent minClientVer as a default gate,
  mihomo#3039) was disproven by local A/B kernel repro on Xray
  26.11.9 + mihomo 1.19.35 (absent == "0.0.0"; explicit high value
  does reject) and was not shipped.

## [0.32.2] - 2026-12-18

### Added: two checks from a normal-prompt config audit

- Auditing a Gemini-generated mihomo Windows config (normal-user
  prompt, no professional spec) exposed two doctor gaps, now info
  checks with en+zh text and fixtures:
  `mihomo/ipv6-disabled-tun` (ipv6: false seals IPv6 instead of
  capturing it dual-stack) and `mihomo/geox-url-github-direct`
  (geox-url straight from github.com; first geodata download can
  fail and the core may not start).
- Registry 3,274 -> 3,276.

## [0.32.1] - 2026-12-18

### Fixed: DNS fragment parameter parsing (external config audit)

- Auditing an external AI-generated mihomo Windows config exposed
  false positives: `#disable-qtype-65=true` was parsed as a pin to an
  undefined proxy (6 warnings, score 41 for a sound config). Fragment
  parameters containing `=` are no longer treated as proxy pins.
- New check `leak/mihomo-qtype-param-bare` (warn, en+zh): the bare
  form `#disable-qtype-65` without `=true` is parsed by mihomo as a
  proxy/interface pin, so type-65 queries are still sent (externally
  measured: bare form sent 5, `=true` form sent 0).
- `+.localdomain` no longer triggers `leak/mihomo-fake-ip-filter-broad`
  (it is a LAN suffix like `.lan`).
- Generator: Windows mihomo fake-ip-filter now exempts
  `+.msftconnecttest.com` / `+.msftncsi.com` so Windows NCSI keeps
  real resolution (tray "no network" otherwise).

## [0.32.0] - 2026-12-18

### Fixed: Windows/macOS generation now does TUN full capture

- Field finding (2026-12-18): `--platform windows|macos`
  collapsed into the desktop mixed-inbound template, so generated
  split configs had no TUN (UDP/QUIC/STUN uncaptured) and the Win/mac
  outputs were byte-identical. Both cores now generate TUN +
  loopback mixed on Windows/macOS, with real platform fields:
  Windows `strict-route`/`strict_route` (WFP multihomed-DNS guard,
  official mihomo/sing-box TUN docs), macOS mihomo `device: utun123`
  (utun* names only). mihomo gains `fake-ip-range6: 2001:2::1/64` +
  TUN `inet6-address` (benchmarking prefix, never fc00::/7),
  `disable-qtype-65=true` on all split nameservers plus an 8.8.8.8
  DoH backup, and `geox-url` jsDelivr mirrors + geo auto-update so
  first-run geo data does not depend on GitHub release downloads;
  sing-box rule-set URLs move to the jsDelivr mirror for the same
  reason. Verified with official binaries on Linux: sing-box 1.14.9
  `check` and mihomo 1.19.35 `-t` pass all four Win/mac configs
  (mihomo with geo data present; mirror URLs verified HTTP 200).
- New platform checks (en+zh, positive/negative fixtures):
  `client/windows-tun-no-strict-route` (warn: Windows TUN without
  strict route leaks DNS via multihomed resolution) and
  `client/macos-tun-device-name` (warn: macOS TUN device must start
  with utun). Registry 3,271 -> 3,273.


## [0.31.0] - 2026-12-18

### Added: field findings from real-device use (Tier 1 semantic gaps)

- Per the evolution plan's priority rule (Tier 1 cores first;
  real false negatives ahead of the COVERAGE field-modelling
  queue), this version lands the 2026-12-18 real-device findings
  as checks with en+zh text and positive/negative fixtures:
  FakeIP IPv6 pool in ULA fc00::/7 warns for mihomo
  (`mihomo/fakeip6-ula-pool`) and sing-box (`dns/fakeip6-ula-pool`)
  — Chrome Local Network Access prompts, suggest 2001:2::/48-type
  pools with TUN address kept in sync; TUN inet6-address present
  gets `mihomo/tun-inet6-system-check` (info: system IPv6 check
  can silently disable capture on ULA-only hosts,
  SKIP_SYSTEM_IPV6_CHECK=1 guidance); AAAA FakeIPs without TUN
  inet6 warns (`mihomo/fakeip6-without-tun-inet6`);
  log-level warning/error with TUN gets
  `mihomo/log-level-hides-startup` (info); Vision flow without a
  UDP 443 reject gets `mihomo/vision-quic-not-blocked` (info:
  mihomo Vision carries QUIC, does not block it); Reality proxies
  get `mihomo/reality-xray-compat` (info: compatibility with
  xray-core v26.7.11+ is empirical, verify before upgrading);
  all-tagged nameservers with respect-rules unset gets
  `mihomo/respect-rules-implicit` (info). Registry 3,263 ->
  3,271 (mihomo 1,429 -> 1,436, sing-box 455 -> 456).
- Fixed a false negative: `xray/routing-asis-ip-rules` only fired
  on explicit `domainStrategy: "AsIs"`; unset also defaults to
  AsIs, so geoip:private blackhole rules were bypassed by domain
  targets resolving to private/metadata addresses. Unset now
  fires; IPIfNonMatch stays quiet (regression tests both ways).
- `mihomo/allow-lan-no-auth` wording now states the firewall
  context static checks cannot see (single-LAN-IP firewall rules
  shrink exposure but are a single layer).
- docs/live-verification.md field notes: leak-test interpretation
  under DoH+FakeIP+hijack (resolver-count rotation, expected
  IPv6-test failures), DoH latency must be measured with POST
  wireformat not the JSON API (8.8.8.8 ~1.02 s JSON vs ~21 ms
  POST, measured 2026-12-18), STUN hostname resolution loops
  (runtime path, not statically decidable — documented, no check),
  fail-open on proxy death (offer monitoring, respect silent
  deployments).

## [0.30.0] - 2026-12-17

### Added: Xray MASQUE/WARP internals

- `masqueSettings.warp` was dict-level only; now modelled against
  the official MASQUE transport/inbound/outbound and WARP pages
  (checked 2026-12-17): new `masque-warp` context (3 field-shape
  checks + unknown-field INFO) and 16 semantic checks — protocol/
  transport pairing, path template variables (only
  `{target}`/`{ipproto}`), forbidden headers (Host/Capsule-Protocol,
  Authorization with user/pass), host-as-URL, warp+user/pass
  conflict, P-256 privateKey shape (PEM/base64 PKCS#8/SEC 1) with a
  dedicated code for the common WireGuard-key mistake, SPKI
  publicKey shape and its ignored-when-pinned case, warp address
  /32+/128 shape, ECH rejected by the WARP edge, inbound
  client-only fields ignored, inbound no-users (all 401),
  duplicate user email (case-insensitive), inbound address prefix
  shape (one per family, <=/30 and <=/126), and quicParams having
  no effect over HTTP/2. Inbound `address` and outbound `port` are
  now required when their settings object is present (officially
  required). `hysteriaSettings`/`masqueSettings` blocks on the
  wrong transport now also fire `stream-settings-mismatch`.
  Registry 3,243 -> 3,263 (Xray 709 -> 729). New sample
  `xray-masque-warp.json` (official-shape WARP outbound + MASQUE
  inbound, throwaway P-256 pair), 0 findings.

## [0.29.0] - 2026-12-16

### Added: mihomo tlsmirror-opts internals + AmneziaWG version gates

- `tlsmirror-opts` was dict-level only; now modelled against the
  official TLS page (checked 2026-12-16): 9 new contexts
  (opts/defer/padding/enrolment/generator/step/step-wait/header/
  next-step), 37 field-shape checks, and 6 semantic checks —
  tlsmirror is VMess-only, requires `tls: true`, `primary-key` is
  required base64 of exactly 32 bytes, explicit-nonce ciphersuites
  are uint16 TLS IDs, `next-step` goto-location must index an
  existing step, and a carrier header setting both `value` and
  `values` is ambiguous. Registry 3,197 -> 3,243 (mihomo
  1,368 -> 1,414). New sample `mihomo-tlsmirror-amnezia.yaml`,
  0 tlsmirror/amnezia findings.
- AmneziaWG fields verified against the official WireGuard page:
  the schema-derived type guesses that contradicted the docs are
  fixed (`h1`-`h4` accept a single int or a v2+ range string; the
  v3 timing fields accept int or string — the official example no
  longer trips type checks), the unverified cap is lifted, and 3
  semantic checks are added: version-gate mismatches (j1/j2/j3/
  itime removed in v2+; header-protection/rekey/padding fields
  need v3 — judged only when `version` is explicit), `jmin > jmax`
  inverted range, and `header-protection-key` not base64 of
  32 bytes.

## [0.28.0] - 2026-12-16

### Added: Xray XHTTP extra/xmux/downloadSettings internals

- The current XHTTP form (`host`/`path`/`mode` top-level, everything
  else under `extra`) was previously unmodelled: `extra` itself was
  an unknown field and nothing inside it was checked. Now modelled
  against the official XHTTP page (checked 2026-12-16): 3 new
  contexts (`xhttp-extra`, `xhttp-xmux`, `xhttp-download`),
  44 field-shape checks (padding appearance fields, sc* limits,
  all six xmux fields, downloadSettings address/port/network/
  security + nested settings objects), 3 unknown-field contexts,
  and 6 semantic cross checks (xmux maxConcurrency/maxConnections
  conflict, partial xmux losing rotation defaults, extra shadowing
  flat fields, downloadSettings path mismatch, missing download
  network, client-only xmux/downloadSettings on an inbound).
  Flat legacy form still accepted and walked. Registry
  3,145 -> 3,197 (Xray 657 -> 709). New sample
  `xray-xhttp-extra.json`, 0 findings.
- Removed `xray/xhttp-download-settings-mismatch`: it assumed
  downloadSettings wraps a nested `streamSettings`, but per the
  official docs downloadSettings *is* the downstream
  streamSettings plus address/port, and differing entry points
  (address/SNI/security) are explicitly legitimate. The path and
  network checks above replace it with verified semantics.

## [0.27.0] - 2026-12-15

### Added: Xray FinalMask per-mask settings internals

- Every documented FinalMask mask now has its `settings` modelled
  (official FinalMask page checked 2026-12-15): TCP
  header-custom (2-D clients/servers/errors), proxy-protocol
  version, fragment (packets/lengths/delays/maxSplit), sudoku,
  filter; UDP header-custom, mkcp-legacy, noise (incl. `exp`
  packet expressions), salamander/gecko packetSize (upper bound
  2048), xdns (domains/resolvers/extraPoll, alphabet, edns0,
  record types), xicmp, realm (+portMapping), udphop, filter.
  65 field-shape checks + 19 unknown-field contexts + 10 semantic
  cross checks (filter outermost/inbound-only, fragment last
  length 0, delay-0 tlshello coalescing, rand/packet conflict,
  sudoku padding order, xdns mKCP-only and https-resolver
  tlsConfig, noise exp shape, mkcp-legacy ignored value).
  Registry 3,051 -> 3,145 (Xray 563 -> 657). Values the docs leave
  open (sudoku ascii/customTable, realm ipMode) are type-checked
  only, never enum-guessed; official empty-string/empty-list forms
  stay clean (new sample `xray-finalmask.json`, 0 findings).
- False positives fixed in the same area: mKCP `tti` error range
  widened 10-100 -> 10-1000 (core accepts it; the official xdns
  guide recommends TTI 200), and a FinalMask UDP mask now counts
  as the mKCP obfuscation it replaces, so `xray/kcp-no-seed` and
  `robust/xray-kcp-no-header-obfs` stay silent when one is present.

## [0.26.0] - 2026-12-15

### Fixed: same-class bugs from real-device lessons + Tier 1 deepening

- Advice no longer teaches deprecated fields: rule-set example uses
  `http_client` (not `download_detour`); direct-IPv6 check reads
  `domain_resolver.strategy` / `route.default_domain_resolver` and its
  example uses the modern form (deprecated `domain_strategy` still read).
- Unknown-key false positives removed on free-form maps: mihomo known
  keys now union spec tables (amnezia-wg-option, smart groups, listener
  configs, plugin-opts); sing-box ssm-api `servers` path map and
  `dns01_challenge` provider keys exempt.
- Prefix/suffix matching hardened: Apple-direct dot-boundary
  (`notapple.com` no longer matches, trailing dot handled);
  fake-ip-filter `.com` warns, `+.lan.` whitelisted; `*.*`/`+.*`
  fake-ip-filter-all fires; CN rule-set token-boundary (`cname-rules`
  no longer suppresses); private-host case/trailing-dot normalized.
- YAML scalar typing gates on strict token shape: `_100`, `1__2`,
  `0x_1f`, non-ASCII digits stay strings like Go yaml.v3.
- sing-box `network: ["tcp","udp"]` list form is legal (was error).
- verified_up_to filled from official releases: Throne 1.4.6,
  PassWall 26.12.13-1, PassWall2 26.12.1-1, Nikki 1.27.0 (34/42);
  Shadowrocket stays empty (no official manual, not guessed).
- 4 new Tier 1 false-positive samples (http_client rule-sets, logical
  rules/hosts, mihomo sniffer/policy maps, xray policy levels), all
  0 errors / 0 warnings.

## [0.25.3] - 2026-12-15

### Changed: live disclosure wording

- Disclosure header no longer says "what will leave this machine"
  (read as bulk exfiltration). It now states only the few listed
  probes are sent, each naming its destination, and explicitly
  lists what does NOT leave: config, UUIDs, passwords, keys,
  browsing history, files; no third-party leak-test site.

## [0.25.2] - 2026-12-15

### Fixed: mihomo real-config bugs (YAML overflow crash, false positives)

- YAML parser crashed with "float overflow" on an unquoted REALITY
  short-id whose hex text resembles scientific notation
  (e.g. `12345678e9012345`). Overflow float tokens now parse as
  strings, matching Go yaml.v3 decoding into a string field
  (mihomo `short-id`); type checks still flag them where a number
  is required. A short-id that parsed as a (non-overflow) number
  now warns `mihomo/proxy-reality-short-id-malformed` advising to
  quote it, since the original hex text is lost.
- `mihomo/unknown-nested-key` false positives: child keys of the
  free-form maps `dns.nameserver-policy`,
  `dns.proxy-server-nameserver-policy` (domain/geosite/rule-set
  selectors) and `sniffer.sniff` (protocol names HTTP/QUIC/TLS)
  are user data, not config keys, and are no longer flagged.
  Bogus nested keys elsewhere are still reported.
- `leak/mihomo-fake-ip-filter-broad` false positive on `+.lan` /
  `+.local`: the whitelist compared the prefixed form against bare
  names. `+.` / `*.` prefixes are now stripped before the
  whitelist check (`+.com` still warns).

## [0.25.1] - 2026-12-15

### Fixed: rule-set http_client false positive (real-device)

- `route/rule-set-no-download-detour` fired even when the rule-set
  already pinned downloads via `http_client` (or
  `route.default_http_client`); following its advice to add
  `download_detour` made sing-box fail to start ("http_client is
  conflict with deprecated download_detour field", verified on a
  real iOS device). The check now stays silent when either
  http_client form is present, and its advice prefers `http_client`
  over the deprecated field.
- New error `route/rule-set-download-conflict`: both `http_client`
  (per-set or default) and `download_detour` present. `--fix`
  removes the deprecated field. Registry 3,050 -> 3,051.
- Generator audited: it emits only `download_detour` (no
  http_client), so no conflict; kept for older-core compatibility.

## [0.25.0] - 2026-12-15

### Quantumult X UDP/IPv6 hardening (maintainer approved)

- **Generator**: QX output now writes
  `fallback_udp_policy = reject` explicitly in `[general]`
  (official sample: default is reject since v1.0.19; explicit so
  a changed default/setting cannot silently send unrelayable UDP
  direct) and IPv6 LAN direct rules (`ip6-cidr ::1/128`,
  `fe80::/10`, `fc00::/7`) so pure-IPv6 LAN traffic no longer
  falls through to `final, proxy`. IPv6 stays enabled (no
  `no-ipv6`).
- **New checks** (evidence grade B, official sample):
  `qx/fallback-udp-direct` (warn: `fallback_udp_policy = direct`
  sends UDP the node cannot relay -- STUN/WebRTC, QUIC,
  DNS-over-UDP -- out on the real network, exposing the real
  IP) and `qx/fallback-udp-default` (info: key absent, relying
  on the documented default reject). One code, one severity.
  Registry 3,048 -> 3,050 (Quantumult X 31 -> 33).
- Examples regenerated (good: explicit reject + IPv6 LAN rules;
  bad: `fallback_udp_policy = direct` triggers the warn);
  docs/QUANTUMULTX-GEOSITE.md updated.

## [0.24.0] - 2026-12-15

### Security / correctness (external-audit mindset, Task B)

- **YAML subset parser silent-divergence fixes**: block scalars now
  keep comment/blank lines as content with real chomping, folding
  and indent-indicator semantics (dedent below the block indent is
  rejected); comment stripping is quote-context aware (apostrophes
  in plain scalars and escaped quotes no longer swallow the
  comment); flow mappings keep `{x}` / `{x:}` / `{x:1}` entries and
  `[x: 1]` single-pair mappings; BOM, `--- value`, document-end
  `...`, colon-bearing plain keys (`a:b: 1`) parse as the core
  reads them. Explicitly rejected instead of silently misparsed:
  tab indentation, YAML 1.1 boolean words (yes/no/on/off -- Go
  yaml.v3 resolves them by target type), plain scalars containing
  `: ` / ending `:` / starting `%`/`@`/backtick, malformed
  anchors/aliases, merge keys with non-mapping values, explicit
  and anchored/alias keys, empty flow entries, unterminated
  quoted/flow scalars, directives. Documented residuals:
  unresolved aliases stay as `*name` (core would reject; checks
  skip them), y/n stay strings, base-60/timestamps stay strings
  (matching yaml.v3 generic decoding).
- **Severity consistency** (philosophy in docs/STABILITY.md; one
  code, one severity): client certificate verification off with
  no pin is now error in every core (`mihomo/proxy-skip-cert-verify`
  and `qx/tls-verification-off` warn -> error); with a verifiable
  pin it is info via new `outbound/tls-insecure-pinned`,
  `xray/tls-allow-insecure-pinned`,
  `mihomo/proxy-skip-cert-verify-pinned` (QX pin enforcement is
  undocumented, so `qx/tls-verification-off-pinned` is warn);
  sing-box server-side insecure split to `inbound/tls-insecure`
  (warn) while DNS/http-client insecure joins the outbound error;
  Xray unknown inbound/outbound protocol error -> warn (extensible
  registry, like sing-box/mihomo unknown type); live registry
  severities corrected to emitted severities
  (`live/egress-same` warn, `live/egress-proxy-auth` /
  `live/dns-test-doh-bypass` info). Registry +5 codes.
- **Evidence grades in hardening output**: every leak/robust
  finding carries `evidence_grade` (A measurement literature,
  B official docs, C community/observational, D inference) in
  agent JSON findings/next_actions, legacy JSON, human output and
  the MCP catalog; ungraded checks surface `""`. Additive,
  schema 1.0 unchanged. Apple split-routing guidance is grade C
  (observational), never official; Apple defaults unchanged.

### Tier1 deepening round 2 (upstream latest, fetched 2026-12-15)

- mihomo v1.19.35/v1.19.34: `gost-relay` proxy type recognised
  with ws/mux/forward/username/password/certificate/private-key/
  name-cert-verify fields (relay+ws/wss/mws/mwss, PR #3507) --
  previously unknown-type warn; `dns.fake-ip-disable-mapping`
  (PR #3496); Snell `mode` enum plus userkey/mode v6 gating and
  the 255-byte userkey limit mihomo enforces (PR #3460);
  multi-user Shadowsocks listener `users` map (free-form
  usernames no longer flagged as unknown keys).
- Hysteria2 2.14.0 expr ACL: `{legacy}`/`{legacyFile}` entries
  mixed into `acl.rules` no longer error as missing outbound;
  built-in `default` outbound and case-insensitive outbound
  names recognised (both ACL engines); new
  `hysteria2/acl-rule-hijack-not-ip` (hijack must be an IP).
  Release feed updated apernet -> HyNetworks.
- Xray v26.11.9 XDRIVE: `xray/xdrive-non-vless`,
  `xray/xdrive-reality-security`, `xray/xdrive-without-encryption`
  (VLESS only, security none/tls, VLESS Encryption required).
- sing-box 1.14.9: `client/ios-loopback-address` warn (App Store
  builds reject `tun.loopback_address`). Official schema re-diff
  unchanged (2995 path-fields / 624 leaves, gap 0); 1.15 beta
  IKEv2/MASQUE endpoint shapes already in schema.
- Client KB: verified_up_to re-verified for ClashMetaForAndroid
  2.11.38, OpenClash 0.48.002, Clash Party 2.0.5, sing-box MT
  1.14.12, sing-box official 1.14.9, with official setting-name
  renames (Bypass Private Network, DNS Override, Auto-Switch
  Profile by WiFi SSID, Proxy IPv6 Traffic). Details:
  docs/CLIENT-SETTINGS.md.
- New legit samples (0 errors): mihomo gost-relay + Snell v6,
  Hysteria2 expr ACL, Xray XDRIVE client, sing-box IKEv2/MASQUE
  endpoints. Registry +21 codes (3,048 total; the previous
  3,022 headline was already stale against the measured 3,027).

## [0.23.0] - 2026-12-15

### Priority tiers + Tier1 deepening

- docs/PRIORITY.md: evidence-based popularity ranking (GitHub
  stars fetched 2026-12-15, proxy-metric limits stated) and
  Tier1 deepen / Tier2 maintain / Tier3 monitor-only maintenance
  order; EVOLUTION.md points daily selection at Tier1 first.


- Client KB: `verified_up_to` + `changelog_url` filled for 8 Tier1
  clients after checking official releases/tags/docs/App Store
  listings and confirming recorded setting names still exist
  (Clash Verge Rev 2.5.10, v2rayN 7.25.6, FlClash 0.9.5,
  Hiddify 5.9.15, NekoBox 1.4.2, Quantumult X 1.9.1,
  Surge 6.12.0 Mac line, Loon 3.5.4). Renames applied: Hiddify
  Connection sharing, FlClash App access control, NekoBox Apps
  TUN mode, v2rayN Allow connections from the LAN. FlClash repo
  moved chen08209 -> concord-net (links updated); NekoBox repo
  archived. Shadowrocket stays unversioned (no official manual;
  App Store 2.2.93 text does not name the recorded toggles).
  Verified clients 22 -> 30 of 42. Details:
  docs/CLIENT-SETTINGS.md.
- Fixed sing-box schema-enum false positives found by re-diffing
  the official schema (field counts unchanged since 2026-12-14:
  2995 path-fields / 624 leaves, no new fields): `strategy:
  "as_is"` no longer errors, and the `chrome_pq`/`chrome_psk`
  uTLS fingerprint family is recognised. See docs/COVERAGE.md.
- New legit-shaped samples (0 errors, wired into existing gates):
  sing-box inline/local/remote rule-sets + WireGuard endpoint,
  mihomo proxy/rule providers + url-test/fallback/load-balance
  groups + logic rules, Xray leastPing balancer + observatory.

## [0.22.0] - 2026-12-15

### Security (external code-audit hypotheses H1-H4, each reproduced first)

- H1 YAML: alias expansion now charged by materialised size
  (nested-anchor bomb rejected); flow aliases and merge-key
  sequences resolve; YAML tags raise instead of silently
  misparsing. Unsupported features documented in the parser.
- H2 live: `--yes` refused in non-TTY sessions unless the user
  set `AI_PROXY_DOCTOR_ALLOW_LIVE=1`; an agent cannot
  self-authorise probes with a flag.
- H3 injection: long quoted config values truncated in agent
  output, `content_trust` notice added, next_actions never carry
  raw config strings; CR/bidi/zero-width stripped centrally;
  live disclosure and node dict sanitized.
- H4 SSRF residuals: absolute fetch deadline enforced during
  body read (slow-drip), https->http redirect downgrade refused.
  (Private-IP/redirect/size/timeout/pinned-IP guards already held.)
- Medium: .bak capped at 0600; live binary stdin closed, minimal
  env, cwd-planted PATH binary refused
  (`live/binary-untrusted-path`, registry 3,022);
  --client-link credential warning; evidence counts documented
  (156 settings: 76 official / 70 community / 10 inferred);
  kb-stale verified date-independent (version comparison only).
- docs/RELEASING.md: PyPI name-squat risk, tag/release guidance.

## [0.21.1] - 2026-12-15

### Added

- `generate --official-check [--core-binary PATH]`: runs the
  official core binary's validate-only command (sing-box check /
  mihomo -t / xray run -test) when present; reported as skipped,
  never passed, when absent. Generator self-check does not
  replace official validation.
- docs/PERMISSIONS.md: three-stage permission boundary
  (read-only audit -> workspace-only edits -> human-authorized
  deploy/live, no root) and the limits of static audit / live
  probing (cannot prove no real-network leak).

## [0.21.0] - 2026-12-15

### Added

- **Purification pass** (registry 3,003 -> 3,021, +18 codes):
  sing-box TUN `route_exclude_address` vs Apple-proxy rule intent
  conflict (neutral consistency warn; Apple direct stays the
  sensible default, auth-domain split is optional info guidance
  only, never a forced default), Apple auth/push split info,
  sing-box/mihomo DNS bootstrap gaps; DNS bootstrap + remote-list
  shadowing checks for Surge/Loon/Shadowrocket/Stash/Egern
  (Loon priority honestly unverifiable-info); nested unknown-key
  INFO for sing-box/mihomo (known-key inventories, capped,
  free-form maps skipped); per-code `docs_url` in agent JSON
  (additive, schema 1.0 unchanged); referenced-list audit
  registry coverage across all generator outputs with drift check.
- **Atomic write hardening**: dir-fd pinned paths, hardlink and
  non-regular target refusal, symlink identity re-verification,
  expected-content race guard in `--fix`, metadata preservation
  without special bits, backup mode capping.
- Shadowrocket generator/example use IP-form DoH bootstrap;
  examples/agent-workflow.md regenerated from real v0.20 output;
  schema leaf-match wording now states name-only matching.

## [0.20.0] - 2026-12-15

### Added

- **Quantumult X external-audit fixes** (each claim verified
  against the official crossutility sample.conf v1.9.0 build 973
  before implementing; 9 new codes, registry 2,994 -> 3,003,
  QX 21 -> 30): `qx/remote-not-inserted` (warn, evidence grade
  B -- official sample puts `inserted-resource=true` on
  FILTER_REGION/FILTER_LAN but does not document semantics;
  non-inserted remote lists may lose to the local
  `host-keyword, .,` catch-all), `qx/dns-bootstrap` (warn:
  no-system + domain-only DoH has no bootstrap path; official
  sample says add a customized server like 223.5.5.5), and
  info-level trade-offs `qx/server-check-http`,
  `qx/reality-tls-verification`, `qx/no-ipv6-absent`,
  `qx/apple-system-dns`, `qx/udp-relay-quic`,
  `qx/filter-lan-redundant`, `qx/remote-list-unpinned`.
  Generator: `inserted-resource=true` on every filter_remote
  line, IP-form DoH (223.5.5.5 + 1.12.12.12, endpoints
  verified live), https server_check_url, Reality lines drop
  tls-verification (official Reality examples omit it),
  FILTER_LAN replaces duplicated local private ip-cidr lines.
  IPv6 is kept by default (no no-ipv6 forced). Docs gain
  Reality dest ASN-matching and OPSEC guidance
  (docs/QUANTUMULTX-GEOSITE.md section 6).

## [0.19.0] - 2026-12-15

### Added

- **Native iOS client engines: Surge, Loon, Shadowrocket, Stash,
  Egern** (`--core surge|loon|shadowrocket|stash|egern`,
  auto-detected except Stash, whose Clash shape needs the explicit
  flag). 79 new codes (registry 2,915 -> 2,994), tailored per
  client from official docs, not a Quantumult X template:
  Surge/Loon/Shadowrocket/Egern have no geosite (error + domain-list
  equivalence), Stash geosite is native (first-use github.com fetch
  noted); IP rules without `no-resolve` resolve-to-test in all five
  (Egern `no_resolve` lives inside the set file, so remote sets are
  flagged unverifiable, not verified); Loon/Shadowrocket split
  lists must be subscribed in both halves; Shadowrocket `_Resolve`
  variants strip no-resolve; Surge ChinaMaxNoIP is a 137-rule
  fragment, not the China domain set; Stash classical sets need
  per-entry no-resolve or the `_Classical_No_Resolve` variant, and
  mihomo-only keys are flagged unverified. Every referenced
  blackmatrix7 list was content-audited (downloaded and counted,
  `scripts/audit_client_lists.py`); generator
  (`generate --core surge|loon|shadowrocket|stash|egern`) references
  only audited lists and self-verifies 0 errors. Docs:
  docs/CLIENT-RULE-LISTS.md.

## [0.18.1] - 2026-12-15

### Fixed

- **QX generator no longer references IP-bearing lists.** Every
  referenced blackmatrix7 list was content-audited (downloaded and
  counted, `scripts/audit_qx_lists.py`): ChinaMaxNoIP 110230 rules /
  0 IP, Microsoft 712/0, but Global 36014/119, Apple 1880/13,
  Advertising 291159/489, Netflix 1158/1119, Telegram 40/15 (no
  NoIP variants exist; Sukka non_ip is Surge format without an
  official QX parser guarantee, ACL4SSR ProxyGFWlist has 84 IP
  rules). Global is redundant under the proxy catch-all and Apple
  is replaced by 8 local host-suffix rules, so the generator now
  references only verified 0-IP lists. `qx/remote-ip-rules` now
  flags any known IP-bearing remote list even with a catch-all
  (remote evaluation order is undocumented), with audit counts in
  the finding detail. Registry: `quantumultx.QX_LIST_AUDIT`.

## [0.18.0] - 2026-12-15

### Added

- **Quantumult X engine (`--core quantumultx`, auto-detected)**:
  native .conf parser/checker for the geosite-equivalence problem.
  21 `qx/*` codes (registry 2,894 -> 2,915): geosite misuse,
  geoip/FILTER_REGION resolve-to-test DNS leak without a domain
  catch-all, IP-bearing filter_remote lists (China/ChinaMax ->
  ChinaMaxNoIP), catch-all shadowing/direct, final missing/direct,
  no-system missing, DoH `server=https://` syntax error, plaintext
  DNS, dns_exclusion_list overbroad, undefined policy, TLS
  verification off. Bilingual beginner text; good/bad examples.
- **Quantumult X generator** (`generate --core quantumultx`):
  share links/subscriptions -> leak-free .conf with filter_remote
  domain lists (ChinaMaxNoIP/Global/Apple force-policy, the
  geosite equivalent), official `host-keyword, ., proxy` catch-all
  before final, no-system + domestic DoH + Apple system binding.
  Self-verified 0 errors/0 warnings before output. vless/vmess/
  trojan/shadowsocks incl. Reality; hysteria2/tuic rejected
  (absent from the official QX sample). Geosite mapping table in
  docs/QUANTUMULTX-GEOSITE.md.

## [0.17.10] - 2026-12-14

### Fixed

- **Proprietary-format clients no longer misjudged as core consumers**
  Shadowrocket/Quantumult X/Surge/Loon/Egern/Surfboard/Potatso/daed
  use their own config formats; core-mismatch and implicit-default
  judgements no longer fire for them, and guidance states the
  native-format caveat explicitly.

## [0.17.9] - 2026-12-14

### Fixed

- **Plan-doc status headers and stability policy**
  EVOLUTION/MULTI-CORE/ROADMAP-ROBUSTNESS get dated status headers
  (audit drift); docs/STABILITY.md defines code/severity/exit-code
  stability and deprecation policy.

## [0.17.8] - 2026-12-14

### Fixed

- **Score caps, dedupe, next_actions/settings noise**
  Exact duplicate findings de-duplicated centrally. Score: warning
  penalty capped at 3 per code, info penalty capped at 10 total.
  next_actions excludes info when errors/warnings exist.
  client/settings-reminder only when a client is named.

## [0.17.7] - 2026-12-14

### Fixed

- **MCP amplification caps, keyed fingerprints, community files**
  explain_check code capped, unknown-method echo truncated, MCP
  profiles include robust/anti-leak and full platform list.
  explain/diff credential fingerprints are per-process keyed HMAC
  instead of unsalted SHA-256. pytest pythonpath=src for
  clone-and-run. SECURITY.md + issue template added.

## [0.17.6] - 2026-12-15

### Fixed

- **Live SSRF/loopback/DNS-response hardening**
  Egress URL rejects non-public IP literals (incl. fec0::/10,
  CGNAT, metadata) and localhost/.local; local proxy and DNS
  inbound extraction only probes loopback; DNS UDP replies must
  match id + QR + source port + qname; core-binary output capped
  and decode-replaced.


## [0.17.5] - 2026-12-15

### Fixed

- **live/* codes registered; honest per-core attribution**
  41 live/* codes join TITLES/ZH/FIXES/SEVERITIES and the MCP
  catalog (2,894 total, severity complete). leak/robust/client/live
  are attributed cross-core instead of inflating sing-box; clash/*
  counts as mihomo. README/llms counts updated.


## [0.17.4] - 2026-12-15

### Fixed

- **Counting honesty, exit-code false passes, read caps, MCP severity (audit fix 10)**
  --only/--ignore unknown codes now exit 2 instead of filtering every
  error into score 100; BrokenPipe preserves the computed audit
  result (141 if unknown) instead of returning 0; convert invalid
  input exits 2. Config reads capped at 10 MiB, non-regular files
  refused, MCP readline capped with bounded drain. MCP catalog
  severity complete for all 2,853 codes (SEVERITIES registry).
  COVERAGE.md/CLIENT-SETTINGS.md honesty headers: schema-100%
  tautology, semantic coverage estimates, verified_up_to 22/42.


## [0.17.3] - 2026-12-15

### Fixed

- **YAML parser silent-divergence fixes (audit H4)**
  Duplicate keys (block, list-item and flow), multiple documents and
  trailing unparsed lines now raise instead of silently auditing a
  truncated/merged view; flow collections are depth-capped with a
  linear pre-scan; alias expansions are capped and deep-copied.
  Duplicate JSON keys are rejected in check. Flow-style rules get a
  quote-it hint. Fuzz/strict tests added.


## [0.17.2] - 2026-12-15

### Fixed

- **Guide cross-platform leakage filter (audit High)**
  Settings carry a platform scope; client_guidance and guide
  rendering filter by platform (Apple NE toggles only ios/macos,
  Android per-app only android, desktop TUN only desktop, router
  only router), troubleshooting rows are platform-filtered, and a
  mismatched client/platform pair now warns in the guide instead of
  silently mixing settings. All 99 combos tested.


## [0.17.1] - 2026-12-15

### Fixed

- **Chinese {detail} placeholder completion (audit High)**
  Finding now carries detail/params from emit sites (mihomo detail,
  sing-box deep-check value/field/type/tag); zh rendering substitutes
  the concrete value, falling back to a grammatical Simplified
  Chinese generic noun. MCP catalog and en fix templates are filled
  the same way. Tests assert no literal placeholder remains in
  rendered zh/en text or the MCP catalog for any code.


## [0.17.0] - 2026-12-15

### Fixed

- **BREAKING: full rename to ai-proxy-doctor / ai_proxy_doctor**
  Package directory src/proxy_doctor -> src/ai_proxy_doctor, all
  imports updated, sing_box_doctor shim removed, no old-name import
  shim kept. CLI, distribution, MCP server name, agent JSON
  tool.name, guide/live strings and all docs/examples use
  ai-proxy-doctor; GitHub URLs point at
  github.com/BrianProjectGit/ai-proxy-doctor (repo rename pending,
  old URL redirects). Historical CHANGELOG entries keep the old name
  as history. The only remaining bare proxy-doctor mentions are
  warnings that the PyPI name belongs to a stranger's package.


## [0.16.0] - 2026-12-15

### Fixed

- **BREAKING: CLI command renamed to ai-proxy-doctor**
  The console command is now ai-proxy-doctor everywhere (help, guide
  output, MCP docs, examples, suggested commands). The proxy-doctor
  and sing-box-doctor command aliases are removed entirely: the bare
  proxy-doctor name on PyPI is a different person's package, and
  keeping the command would let their install masquerade as this
  tool. Distribution name ai-proxy-doctor (not yet published; install
  from GitHub until then). Import package proxy_doctor and
  python -m proxy_doctor are unchanged. Agent JSON tool.name is now
  ai-proxy-doctor.


## [0.15.6] - 2026-12-15

### Fixed

- **README rewrite + distribution renamed ai-proxy-doctor (audit H1/H2/H3)**
  Both READMEs rewritten to current reality: 8 cores, generator/live/
  guide/MCP/fix/convert, honest check counting (2,853 codes, 824
  generated field-shape disclosed), 99 guide combos with evidence
  honesty (22/42 version-pinned, not device-verified), corrected
  example numbers, qualified offline/read-only positioning.
  Distribution name is now ai-proxy-doctor (maintainer decision;
  CLI/import names unchanged, not yet published to PyPI; bare
  proxy-doctor on PyPI remains a stranger's package). llms.txt
  counts/labels aligned.


## [0.15.5] - 2026-12-15

### Fixed

- **Findings secret redaction + terminal escape sanitization (audit H3)**
  Central sanitize_text applied to every Finding (message/hint/path/
  title/example), localized zh rendering, source path and explain
  strings: C0/C1 control characters stripped (terminal injection),
  URL credentials/query redacted, secret-typed key=value and long
  key-like values redacted, length capped. Malformed UUIDs and
  WireGuard lines are no longer echoed. Fix diff context lines and
  live binary-output redaction (quoted JSON secrets) hardened too.


## [0.15.4] - 2026-12-15

### Fixed

- **Guide output atomic write + no file destruction (audit H1)**
  Guide writes (guide -o, generate/generate-server --guide-output) now
  go through atomic temp+fsync+rename with .bak kept, refuse to
  overwrite the input/generated config or write through a symlink,
  and fail with exit 2 before any secret config is emitted.
  generate-server --guide-output is implemented instead of silently
  ignored.


## [0.15.3] - 2026-12-15

### Fixed

- **Live privacy disclosure matches actual endpoints (audit H5)**
  README and docs/live-verification.md named stale defaults (ipify,
  baidu/google); they now name the code defaults (Cloudflare
  1.1.1.1/cdn-cgi/trace + fallback, www.gov.cn / en.wikipedia.org).
  Disclosure now names the --core-binary binary actually run, DoH
  display discloses a redacted query string, and egress URL display
  redacts token-bearing paths. Tests assert docs/disclosure endpoints
  equal the code constants.


## [0.15.2] - 2026-12-15

### Fixed

- **REALITY MLKEM checks (audit C2)**
  New evidence-graded checks: mihomo/reality-mlkem-not-enabled (warn,
  config-fixable), mihomo/reality-mlkem-fingerprint (warn),
  xray/reality-mlkem-fingerprint (warn), outbound/reality-mlkem-upstream
  (info; upstream sing-box strips the share, no config fix). Xray
  >= 26.9.8 servers reject ClientHellos without X25519MLKEM768 before
  X25519. Generator now emits support-x25519mlkem768: true for mihomo
  Reality (link parameter preserved). Wrong blanket MLKEM claim in
  research docs corrected with core/utls qualification.


## [0.15.1] - 2026-12-15

### Fixed

- **Remove PyPI install instructions (audit C1, supply-chain)**:
  the `proxy-doctor` name on PyPI belongs to an unrelated project.
  README (en/zh), AGENTS, SKILL and llms.txt now install from GitHub
  (`pip install git+https://github.com/BrianProjectGit/proxy-doctor.git`)
  and warn against the bare PyPI name. Distribution rename is still
  pending a maintainer decision; no PyPI release exists.

## [0.15.0] - 2026-12-15

### Added

- **Client matrix expanded to 99 verified combos** (42 clients):
  Stash, Egern, Clash Mi, Clash Party, ClashMetaForAndroid,
  Surfboard, v2rayNG, Husi, Karing, Bettbox, Sparkle, V2RayXS,
  V2rayU, ClashX Meta, OpenClash, PassWall, PassWall2, SSR-Plus,
  Nikki, daed, Exclave, WireGuard, AmneziaWG, AmneziaVPN, Happ,
  Potatso, Fair VPN, NapsternetV, Throne, plus Shadowrocket/Loon/
  v2rayN macOS. Every entry verified against official docs/GitHub/
  store listings with evidence grades; unverifiable clients skipped
  (FoXray, AnXray, V2Box settings, HomeProxy settings, dead
  NekoRay/Qv2ray/Matsuri). Guide generation tested for all 99.

## [0.14.0] - 2026-12-15

### Added

- **Client/platform dimension**: config correctness depends on
  app + OS settings, not just the file. 13 clients x 6 platforms
  knowledge base (sing-box MT/official, Streisand, Shadowrocket,
  Quantumult X, Surge, Loon, Hiddify, Clash Verge Rev, FlClash,
  v2rayN, NekoBox, OpenWrt; iOS/Android/Windows/macOS/Linux/router)
  with per-setting expected value, danger class, and evidence grade.
  Docs: docs/CLIENT-SETTINGS.md （简体中文）.
- **Platform/client-aware checks**: `check --platform ... --client
  ... [--client-version X]` adds 16 `client/*` checks (iOS process
  rules, route_address/enforceRoutes, clash_api/system-http-proxy
  on iOS, desktop capture gaps, router DNS hijack, mismatches).
  Total check codes: **2,849**. Agent JSON gains additive
  `platform`/`client`/`client_guidance[]`.
- **Companion setup guide**: `proxy-doctor guide --platform ios
  --client sing-box-mt --lang zh config.json` prints the app/OS
  checklist, config notes, verification steps, and symptom->cause
  table; `generate --guide-output guide.md` emits it alongside a
  generated config. Generator platforms expanded to
  ios/android/windows/macos/linux/router (+desktop alias) and
  `--client` aware.
- **Versioned knowledge base + sync mechanism**: each client entry
  records verified-up-to version, changelog URL, last-verified
  date; `client/kb-stale` warns when the declared client version is
  newer; deprecation lifecycle table drives version-aware
  `client/deprecated-setting`; official release feeds listed for
  daily-evolution watching (diff changelog -> update matrix/checks/
  guide -> regression samples).

## [0.13.0] - 2026-12-15

### Added

- **Anti-leak + protocol-robustness semantic checks**: 85 new `leak/` +
  `robust/` checks across all cores (DNS/IPv6/UDP leak paths, ECS,
  FakeIP gaps, over-broad direct rules, protocol fingerprintability,
  Reality/masquerade quality, TLS shape, weak ciphers/passwords).
  Total check codes: **2,833**. Docs: docs/ANTI-LEAK.md,
  docs/PROTOCOL-ROBUSTNESS.md, docs/ROADMAP-ROBUSTNESS.md （简体中文）.
- **Sub-scores**: `sub_scores.leak` / `sub_scores.robustness`
  (0-100, higher safer) in agent/JSON output and text summary.
- **Hardened generator profiles**: `--profile robust` (global +
  QUIC/STUN reject + strict DNS) and `--profile anti-leak` (split +
  same hardening), self-verified 0 errors across cores/platforms.
- **Live privacy endpoints**: default egress is now Cloudflare
  `https://1.1.1.1/cdn-cgi/trace` (fallback cloudflare.com;
  ipify demoted to documented `--egress-url` alternative);
  reference DoH Cloudflare/Quad9; low-tracking spot domains
  (www.gov.cn / en.wikipedia.org); docs/LIVE-PRIVACY.md with
  operator analysis, never-list, and self-hosting.
- **Live feedback loop**: live report emits `feedback_suggestions`
  mapping live findings to static checks, generator fixes, and
  regression samples.

## [0.12.0] - 2026-12-14

### Added

- **Live verification** (`proxy-doctor live config`, opt-in only): core
  binary validation, node reachability/latency, egress IP direct vs via
  local proxy inbound, DNS leak test via user's own authoritative domain
  (no third-party leak sites by default), FakeIP spot checks. Privacy
  disclosure + consent before any probe; static audit stays offline.
  Docs: docs/live-verification.md; README static-vs-live comparison.

## [0.11.0] - 2026-12-14

### Added

- **Schema-driven derivation**: official sing-box schema.json + mihomo
  meta-json-schema used as coverage denominator (ideas only, nothing
  bundled); gap fields added. Total check codes: **2,748**.
- **Generator v2**: ACL4SSR-style profile, Surge/Quantumult X/Loon node
  lines, full Clash YAML input, server-side generation (Reality/Hysteria2
  with `secrets` keys), atomic writes (temp+fsync+rename, .bak).
- **Convert / explain / diff**: cross-core conversion via unified node
  model (0-error gate), plain-language config explanation, semantic diff.
- Hardening: expanded fuzz + performance tests.

## [0.10.0] - 2026-12-14

### Added

- **Official-docs coverage matrix** (docs/COVERAGE.md): per-core documented
  fields vs inventoried vs checked; gap fields added with checks.
- **Community pitfalls** (docs/COMMUNITY-PITFALLS.md): Reddit/GitHub
  misconfigurations harvested with sources; top candidates implemented
  as checks.
- **Auto-fix** (`--fix` dry-run diff, `--fix --write` apply): safe
  mechanical fixes only, idempotent, re-audit verified.
- **MCP server** (`proxy-doctor mcp`, stdio, zero-dep): check_config,
  generate_config, list_checks, explain_check tools.
- **Shadowsocks engine** (92 codes) + V2Ray detection (17 codes).
- Total check codes: **2,569** (mihomo 1,171; Xray 558; sing-box ~490;
  Hysteria2 126; Shadowsocks 92; TUIC 69; WireGuard 68).

## [0.9.0] - 2026-12-14

### Added

- **Massive schema-driven check expansion: 1,802 check codes total.**
  Field inventories built from official docs (docs/field-inventory-*.md):
  mihomo 679 codes (329 fields), Xray 432 (420 field entries),
  sing-box ~438 (376 field rows), Hysteria2 122 (120 fields),
  TUIC 66, WireGuard 65. Every documented field gets
  type/range/enum/required/cross-field checks where applicable.
- **Samples corpus** examples/samples/: 19 sanitized legitimate configs
  across all cores; all pass with 0 errors (false-positive gate).

## [0.8.0] - 2026-12-14

### Added

- **Config generator (`proxy-doctor generate`):** share-link parsers
  (vless/vmess/trojan/ss/hysteria2/tuic), subscription input (base64 list,
  Clash YAML, sing-box JSON; URL fetch with SSRF/size guards), generation
  for sing-box/mihomo/xray × split/global/minimal × ios/android/desktop,
  self-verify loop (generated config must pass doctor with 0 errors or
  nothing is emitted).

## [0.7.0] - 2026-12-14

### Added

- **Hysteria2 engine (32 checks, YAML server + client):** missing/weak
  auth, unknown auth type, HTTP-auth insecure, TLS missing/incomplete,
  tls+acme conflict, client `tls.insecure` (error; info when
  `pinSHA256` pins the cert), obfs unknown type / no password / gecko
  packet size, obfs+masquerade conflict, masquerade type/incomplete/
  proxy-insecure, trafficStats exposed without secret, plaintext or
  insecure resolver, ACL multiple sources and dangling outbound
  references (rules + inline), sniff rewriteDomain, bandwidth
  invalid/absurd/tiny/ignored, congestion type, QUIC window absurd,
  local socks5/http listen exposed, listen port invalid.
- **TUIC engine (18 checks, JSON client + server):** uuid missing/
  malformed, weak password, token+uuid mixing, unknown congestion
  control / UDP relay mode, ALPN missing or without h3, 0-RTT replay
  warning, heartbeat and max-packet absurd values, skip_cert_verify,
  local listen exposed, server users empty, certificate/private_key
  missing or incomplete, listen port invalid.
- **WireGuard engine (21 checks, INI .conf)** with a zero-dependency
  INI parser (repeated [Peer] sections, fuzz-tested): interface/peer
  missing, private/public/preshared key format (44-char base64),
  address missing/invalid, full-tunnel DNS missing, DNS outside the
  tunnel, AllowedIPs missing/invalid/overlapping across peers,
  IPv6/IPv4 leak (0.0.0.0/0 without ::/0 and vice versa), endpoint
  missing/invalid, MTU and PersistentKeepalive absurd, ListenPort
  invalid. Server peers without Endpoint (with ListenPort) and
  split-tunnel configs are legitimate and stay clean.
- Core auto-detection and `--core` extended:
  `auto|sing-box|mihomo|xray|hysteria2|tuic|wireguard`. Agent/JSON
  schema unchanged; `core` gains the three new values. All new checks
  have EN + 简体中文 beginner text and fix examples where feasible.
- Examples scoring 100: `examples/hysteria2-config.yaml`,
  `examples/tuic-config.json`, `examples/wireguard.conf`.
- **Generator plan** (`docs/GENERATOR-PLAN.md`, planning only): generate
  configs from share links / subscriptions / manual fields via
  templates, emitted only after doctor self-verify passes with
  0 errors; slotted as the next major phase after v0.7.0 in
  AI-FIRST-PLAN / EVOLUTION / MULTI-CORE-PLAN.

## [0.6.0] - 2026-12-14

### Changed

- **Renamed: sing-box-doctor -> proxy-doctor.** The verifier now covers
  multiple proxy cores, so the name no longer fits one core. Package
  `sing_box_doctor` -> `proxy_doctor`; the old package and the
  `sing-box-doctor` command remain as compatibility aliases. Repository
  URLs point at github.com/BrianProjectGit/proxy-doctor (GitHub
  redirects the old name). Plan: `docs/MULTI-CORE-PLAN.md`.

### Added

- **Multi-core engines.** `--core auto|sing-box|mihomo|xray` (auto =
  detect from structure; ambiguous configs still default to sing-box).
  Agent/JSON output gains an additive `core` field; schema version,
  codes, severities, and exit codes unchanged.
- **Xray engine (16 checks):** open-proxy socks/http inbounds, default
  listen warning, API inbound exposure, REALITY dest/serverNames/
  shortIds/serverName, TLS allowInsecure, routing outboundTag/
  balancerTag dangling references, plaintext DNS, sniffing
  destOverride, debug loglevel, freedom-first-outbound direct
  fallback, duplicate tags, invalid ports.
- **mihomo engine (15 checks)** with a zero-dependency YAML subset
  parser (fuzz-tested, never crashes): allow-lan without auth,
  external-controller exposure, FakeIP range overlap/invalid/missing,
  enhanced-mode vs TUN, plaintext DNS (bootstrap default-nameserver
  exempt), duplicate names, empty groups, dangling group members and
  rule targets, missing MATCH fallback, TUN auto/strict-route.
- Examples: `examples/xray-config.json`, `examples/mihomo-config.yaml`
  (both score 100). All new checks have EN + 简体中文 beginner text.

## [0.5.0] - 2026-12-14

### Changed

- **AI-first repositioning.** Primary user is now the AI agent writing
  sing-box configs; humans second. Plan: `docs/AI-FIRST-PLAN.md`
  (P1 agent interface → P2 auto-fix → P3 MCP/skill → P4 CI/SARIF →
  P5 ecosystem). EVOLUTION roadmap reordered to interleave the phases.
- README (both languages) rewritten around the new positioning, with
  "For AI agents" / "For humans" quickstarts. Human text output,
  colors, and EN/简体中文 explanations unchanged.

### Added

- `--format agent`: stable versioned JSON schema (`schema_version`
  "1.0") for AI agents — tool version, score, counts, findings with
  code/severity/path/title/problem/fix/example, and
  `summary.next_actions` (priority-ordered top fixes, max 10).
  Documented in `docs/agent-output-schema.md`. Legacy `--json`
  unchanged; exit codes identical across formats.
- `AGENTS.md` (agent operating manual: when to run, fix loop with
  5-iteration cap, do-not list), `llms.txt` (machine-readable summary),
  `SKILL.md` (agent skill packaging).
- `examples/agent-workflow.md`: worked fix-loop transcript with real
  output (score 3/100, 6 errors → 99/100, 0 errors).

## [0.4.4] - 2026-12-14

### Added

- Complete Simplified Chinese (Mandarin) text for **all** checks: every
  code now has a Chinese title, problem and fix. No English fallback
  remains in `--lang zh` output (technical terms like DNS/FakeIP/detour
  stay, explained in plain words).
- `--lang auto` is now the default: language is detected from
  `LC_ALL`/`LANG` (`zh*` locales get Simplified Chinese, everything else
  English). Explicit `--lang en|zh` always wins; an invalid value is a
  clear error (exit 2).
- Language switcher at the top of both READMEs, with `--lang` examples.

## [0.4.3] - 2026-12-14

### Changed

- `--lang zh` output is now standard Mandarin in Simplified Chinese
  throughout （位置/问题/怎么改/示例/总结）; earlier Cantonese wording
  replaced. English output unchanged.

## [0.4.2] - 2026-12-14

### Added

- Beginner-friendly output: every finding now shows a plain-language
  title, Where / Problem / Fix sections, and — for 50+ common checks —
  a short corrected JSON Example you can copy. Colors in terminals
  (error red, warning yellow, info cyan, fix/example green, score by
  band); auto-off when piped, `NO_COLOR` and `--no-color` honored,
  `--color always|never|auto` to force. JSON output is never colored
  and gains additive `title`/`example` fields.
- `--lang zh`: Chinese labels （位置/问题/怎么改/示例/总结） with full
  Chinese problem/fix text for the most important checks (others fall
  back to English text with Chinese labels). Default stays `en`.

## [0.4.1] - 2026-12-14

### Fixed

- Crash-proofing: unhashable tags, deeply nested/cyclic configs
  (iterative bounded walk), non-UTF-8 files, UTF-8 BOM, deeply nested
  JSON, lone-surrogate strings in output, and broken pipes no longer
  produce tracebacks; the CLI always exits 0/1/2 with a readable
  message. Check groups are isolated (`config/check-failed`) and
  findings are capped (`config/findings-truncated`). Seeded fuzz tests
  added (`tests/test_fuzz.py`, 600 audit + 200 text mutations).
- False positives (full review: `docs/false-positive-review.md`):
  removed `route/domain-suffix-leading-dot` and
  `dns/domain-suffix-leading-dot` (`.cn` is the documented official
  style) and `dns/no-independent-cache` /
  `dns/independent-cache-single-server` (`independent_cache` is
  deprecated since sing-box 1.14). Plaintext DNS is now judged by path
  (tunneled/local-stub = info, explicit direct to a public resolver =
  error); `default_mode: Rule` without clash_mode rules, FakeIP as
  `dns.final`, WireGuard `private_key`, TUN `mtu: 0`, group members
  that are endpoints, and minimal server-side configs no longer
  over-fire. Several opinionated warnings downgraded to info
  (`route/no-final`, `route/final-direct`, `fakeip/missing-with-tun`,
  `platform/enforce-routes` error→warn, and others — see review doc).
- Catch-all detection: `invert: true` and newer match fields
  (wifi_ssid, network_type, match_response, ...) are no longer misread
  as catch-alls; `hijack-dns`/`bypass`/`predefined`/`respond` are
  recognised as final actions per official rule-action docs.
- `dns/cache-capacity-tiny` threshold corrected to the documented
  <1024-ignored behaviour.

## [0.4.0] - 2026-12-14

### Added

- DNS deep II checks (roadmap Day 1, design `docs/dns-deep-design.md`):
  `rcode` servers (invalid response code, rcode as `dns.final`, useless
  detour), `dhcp` servers (ISP-resolver leak, dhcp as final), `hosts`
  servers (empty, non-IP predefined values), `dns.final` pointing at a
  special-purpose server (fakeip/hosts/local), `client_subnet` EDNS
  checks at dns/server/rule level (invalid, `/32`-too-specific,
  private, present-as-info), cache flags (`disable_cache`,
  `disable_expire`, both-set conflict), `independent_cache` placement
  (single-server, misplaced on server/rule), `cache_capacity` sanity,
  DNS-rule `rewrite_ttl` sanity (invalid/zero/>1h/on-reject) plus
  FakeIP rules without a short TTL, encrypted-DNS bootstrap-by-domain,
  `server_port` range, and unknown per-rule `strategy`.
- `examples/dns-deep-config.json`: coherent rcode/hosts/ECS/cache
  config (0 errors, 0 warnings); good/clash examples now set
  `rewrite_ttl: 1` on their FakeIP rules; bad example extended with
  DNS-deep mistakes (now 26 errors / 25 warnings / 12 info).

## [0.3.0] - 2026-12-14

### Added

- Clash Mode cross-engine consistency checks (`clash/*`): Clash Mode is a
  switch over two independent rule engines, so modes are collected
  generically from route + DNS rules (including custom modes and
  `clash_mode` items nested in logical rules) and verified as pairs —
  `default_mode` with no rules, mode-name casing mismatches,
  Global/Direct route rules without matching DNS rules (and vice versa),
  Direct DNS detoured via proxy, Global DNS plaintext/direct (leak),
  Global route pointing direct, Direct route pointing at a proxy/group,
  mode rules shadowed by a catch-all or placed after broad split rules,
  FakeIP + Direct conflicts, `default_mode: Direct`, missing
  `external_controller`, and unknown/custom modes. Design:
  `docs/clash-mode-design.md`.
- `examples/clash-mode-config.json`: coherent Rule/Global/Direct config
  with matching DNS rules (0 errors, score 98/100); bad example extended
  with Clash conflicts.
- `docs/EVOLUTION.md`: 30-day daily-version roadmap to v1.0.0 covering
  all sing-box areas, with operating rules and a verification gate.

## [0.2.0] - 2026-12-14

### Added

- Outbound checks: Reality/TLS missing `server_name`, malformed/missing
  VLESS/VMess UUID, bootstrap-DNS leak (domain server without
  `domain_resolver`), detour cycles, empty/undefined selector & urltest
  groups, aggressive urltest intervals.
- Route checks: unreachable rules after a catch-all, invalid CIDRs,
  `domain_suffix` leading-dot mistakes, `process_name` platform note,
  remote rule-sets without `download_detour` or updating too often.
- DNS checks: unknown strategy, FakeIP missing an address family,
  independent-cache / reverse-mapping suggestions, tag shadowing,
  unreachable DNS rules.
- Inbound checks: absurd TUN MTU, TUN without address, LAN proxy inbounds
  without auth, tproxy/redirect firewall reminders.
- Ops/security checks: verbose log levels, cache file in temp dir, Clash
  `default_mode: Global`, plaintext secrets, `private_key` in client config.
- Health score (0-100) in text and JSON output; `score_findings()` API.
- CLI: `--format text|json`, `--only`, `--ignore`, `--min-severity`.
- JSONC tolerance: `//` and `/* */` comments are stripped before parsing.

## [0.1.0] - 2026-12-14

### Added

- Initial release.
- DNS checks: plaintext UDP/TCP servers, local resolver use, detour
  validation, encrypted-DNS-via-direct notice, `dns.final` validation,
  HTTPS/SVCB rejection, AAAA handling.
- FakeIP checks: missing with TUN, defined-but-unrouted, LAN-overlapping
  ranges, invalid CIDRs.
- Routing checks: `route.final` validation, `final: direct` warning,
  undefined outbound/rule-set references, missing CN-direct split rule.
- Exposure checks: Clash API bound to all interfaces (with/without secret),
  unauthenticated mixed/http/socks inbounds.
- Platform checks: `enforceRoutes`, missing `cache_file`, TUN
  `auto_route`/`strict_route`.
- Hygiene checks: duplicate tags, `tls.insecure`.
- CLI with `--json`, `--strict`, `--quiet`, stdin support, and CI-friendly
  exit codes (0 clean, 1 errors, 2 unreadable).
- English and Simplified Chinese READMEs, good/bad example configs, tests,
  and GitHub Actions CI.
