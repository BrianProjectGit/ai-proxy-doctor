# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
