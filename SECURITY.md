# Security Policy

ai-proxy-doctor audits proxy configurations, which contain secrets
(UUIDs, passwords, private keys). Reports of secret leakage in
findings/output, SSRF in live mode, or unsafe file writes are
treated as security bugs.

- Please report privately via GitHub Security Advisories on this
  repository instead of a public issue, and never paste a real
  config/secret into a report — use a redacted sample.
- Supported version: the latest release only.
- Note: the PyPI name `proxy-doctor` belongs to an unrelated
  project. Install only `ai-proxy-doctor` (once published) or from
  this repository.
