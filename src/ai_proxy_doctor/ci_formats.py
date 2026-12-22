"""CI output formats: SARIF 2.1.0 and GitHub Actions annotations.

``--format sarif`` emits a SARIF 2.1.0 log for GitHub code
scanning (and any SARIF consumer); ``--format github`` emits
GitHub Actions workflow-command annotations
(``::error|warning|notice file=...,line=1,title=...::message``)
for pull-request checks.  Both are pure renderings of the same
findings as ``--format agent``: check codes become stable SARIF
``ruleId`` values, severities map error->error, warn->warning,
info->note/notice, and finding text goes through the same
sanitize/truncate path, so quoted config values stay data.

Findings carry a JSON path, not a source line, so locations
point at line 1 of the config file and the exact path rides in
the message / result properties.  ``partialFingerprints`` are
derived from (code, path, occurrence) only -- never from
message text, which may quote config values -- so the same
problem keeps one alert across runs without leaking values
into a hash.  No ``security-severity`` is claimed: these are
configuration-correctness findings, not vulnerability scores.

Workflow-command escaping follows the actions/toolkit rules
the runner implements: message data escapes ``%``, CR and LF;
property values additionally escape ``:`` and ``,``.  That
keeps a config value containing a newline plus ``::add-mask::``
from becoming a second workflow command.
"""

from __future__ import annotations

import hashlib
import os

from . import __version__
from .checks import Finding, Severity, sanitize_text

_LEVEL = {Severity.ERROR: "error", Severity.WARN: "warning",
          Severity.INFO: "note"}
_ANNOTATION = {Severity.ERROR: "error", Severity.WARN: "warning",
               Severity.INFO: "notice"}
_REPO_URL = "https://github.com/BrianProjectGit/ai-proxy-doctor"


def _artifact_uri(source: str) -> str:
    """Repo-relative URI for SARIF artifactLocation / annotations.

    GitHub matches alerts to files by repository-relative path,
    so an absolute path under the working directory is made
    relative; anything else keeps its final component rather
    than leaking a machine-specific absolute path.  Stdin has
    no file: a stable placeholder keeps the URI non-empty.
    """
    if source == "-":
        return "stdin-config"
    path = source.replace("\\", "/")
    if os.path.isabs(source):
        rel = os.path.relpath(source).replace("\\", "/")
        path = rel if not rel.startswith("../") else \
            os.path.basename(source)
    return path.lstrip("./") or "config"


def _fix_label(lang: str) -> str:
    return "怎么改" if lang == "zh" else "Fix"


def _localized(finding: Finding, lang: str):
    # Deferred: cli imports this module lazily, and the shared
    # sanitize/truncate/localize path lives there.
    from .cli import _localized as localize
    return localize(finding, lang)


def sarif_payload(source: str, findings: list[Finding],
                  lang: str = "en",
                  error: str | None = None) -> dict:
    """Build the --format sarif document. Pure; unit-tested."""
    from .present import docs_url

    uri = _artifact_uri(source)
    rules: list[dict] = []
    rule_index: dict[str, int] = {}
    results: list[dict] = []
    seen: dict[tuple[str, str], int] = {}
    for finding in findings:
        title, problem, fix, example = _localized(finding, lang)
        if finding.code not in rule_index:
            rule_index[finding.code] = len(rules)
            help_text = fix or problem
            if example:
                help_text = f"{help_text}\n\n{example}"
            rules.append({
                "id": finding.code,
                "shortDescription": {"text": title},
                "fullDescription": {"text": problem or title},
                "help": {"text": help_text},
                "helpUri": docs_url(finding.code),
                "defaultConfiguration": {
                    "level": _LEVEL[finding.severity]},
                "properties": {
                    "tags": ["proxy-config",
                             finding.code.split("/")[0]],
                },
            })
        key = (finding.code, finding.path)
        occurrence = seen.get(key, 0)
        seen[key] = occurrence + 1
        fingerprint = hashlib.sha256(
            f"{finding.code}\0{finding.path}\0{occurrence}"
            .encode("utf-8")).hexdigest()
        message = f"{title}: {problem}" if problem else title
        if finding.path:
            message += f" (at {finding.path})"
        if fix:
            message += f" {_fix_label(lang)}: {fix}"
        properties = {"path": finding.path}
        if finding.evidence_grade:
            properties["evidenceGrade"] = finding.evidence_grade
        results.append({
            "ruleId": finding.code,
            "ruleIndex": rule_index[finding.code],
            "level": _LEVEL[finding.severity],
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": uri,
                        "uriBaseId": "SRCROOT",
                    },
                    "region": {"startLine": 1},
                },
            }],
            "partialFingerprints": {
                "aiProxyDoctor/v1": fingerprint},
            "properties": properties,
        })
    invocation: dict = {"executionSuccessful": error is None}
    if error is not None:
        invocation["toolExecutionNotifications"] = [{
            "level": "error",
            "message": {"text": sanitize_text(error)},
            "associatedRule": {"id": "ai-proxy-doctor/unreadable"},
        }]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "ai-proxy-doctor",
                "version": __version__,
                "semanticVersion": __version__,
                "informationUri": _REPO_URL,
                "rules": rules,
            }},
            "automationDetails": {"id": f"ai-proxy-doctor/{uri}"},
            "invocations": [invocation],
            "results": results,
        }],
    }


def _escape_data(text: str) -> str:
    return (text.replace("%", "%25")
                .replace("\r", "%0D")
                .replace("\n", "%0A"))


def _escape_property(text: str) -> str:
    return (_escape_data(text)
            .replace(":", "%3A")
            .replace(",", "%2C"))


def github_annotations(source: str, findings: list[Finding],
                       lang: str = "en",
                       error: str | None = None) -> str:
    """Render --format github workflow-command annotations.

    One line per finding; no findings means no output (the
    exit code still carries the verdict).
    """
    lines: list[str] = []
    uri = None if source == "-" else _artifact_uri(source)
    if error is not None:
        props = "title=ai-proxy-doctor"
        if uri:
            props = f"file={_escape_property(uri)},line=1,{props}"
        lines.append(f"::error {props}::"
                     f"{_escape_data(sanitize_text(error))}")
        return "\n".join(lines)
    for finding in findings:
        title, problem, fix, _example = _localized(finding, lang)
        message = problem or title
        if finding.path:
            message += f" (at {finding.path})"
        if fix:
            message += f" {_fix_label(lang)}: {fix}"
        props = (f"title={_escape_property(finding.code + ' ' + title)}")
        if uri:
            props = f"file={_escape_property(uri)},line=1,{props}"
        lines.append(
            f"::{_ANNOTATION[finding.severity]} {props}::"
            f"{_escape_data(message)}")
    return "\n".join(lines)
