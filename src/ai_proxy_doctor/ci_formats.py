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

Findings carry a JSON path, not a source line; when the
config text is available the path is located in the text
(JSON/JSONC scanner, YAML/INI indentation scan) so alerts
land on the real line, falling back to line 1 when the path
cannot be located.  ``partialFingerprints`` are derived from
the code, the index-free path and a semantic anchor (the
``tag``/``name`` of the indexed element, when the parsed
config is available) -- never from message text, which may
quote config values, and never from array indices, so
inserting a node before the flagged one keeps one alert
instead of closing and reopening it.  No ``security-severity`` is claimed: these are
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
import re
from urllib.parse import quote, unquote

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
    # Windows forms a POSIX host cannot parse (and drive-relative
    # or parent-relative paths anywhere): keep only the final
    # component rather than leaking a machine-specific path.
    if re.match(r"^[A-Za-z]:", path) or path.startswith("//"):
        if os.name != "nt" or not os.path.isabs(source):
            path = re.sub(r"^[A-Za-z]:", "", path)
            path = path.rstrip("/").rsplit("/", 1)[-1]
    # Rooted forms count as absolute-like even where the host
    # says otherwise: Python 3.13 ntpath.isabs("/elsewhere/x")
    # is False (rooted but drive-relative), which skipped this
    # fallback and leaked the machine path into the URI.
    if os.path.isabs(source) or path.startswith("/"):
        try:
            rel = os.path.relpath(source).replace("\\", "/")
        except ValueError:
            # Windows: source on a different drive than cwd.
            rel = "../"
        path = rel if not rel.startswith("../") else \
            path.rstrip("/").rsplit("/", 1)[-1]
    while path.startswith("./"):
        path = path[2:]
    if path.startswith("../") or path == "..":
        path = path.rstrip("/").rsplit("/", 1)[-1]
    path = path or "config"
    return quote(path, safe="/:@!$&'()*+,;=-._~")


_PATH_SEGMENT = re.compile(r"([^.\[\]]+)|\[([0-9]+)\]")


def _path_segments(path: str) -> list:
    """'dns.servers[0].tag' -> [('key','dns'),('key','servers'),
    ('idx',0),('key','tag')].  Empty path -> []."""
    segments = []
    for match in _PATH_SEGMENT.finditer(path or ""):
        if match.group(2) is not None:
            segments.append(("idx", int(match.group(2))))
        elif match.group(1):
            segments.append(("key", match.group(1)))
    return segments


class _JsonScanner:
    """Best-effort JSON/JSONC scan recording the start line of
    every node by path segments.  Tolerant of comments and
    trailing commas; bails out (empty map) on anything odd."""

    def __init__(self, text: str):
        self.text = text
        self.pos = 0
        self.line = 1
        self.lines: dict[tuple, int] = {}

    def _peek(self) -> str:
        return self.text[self.pos] if self.pos < len(self.text) \
            else ""

    def _advance(self, count: int = 1) -> None:
        for _ in range(count):
            if self.pos < len(self.text):
                if self.text[self.pos] == "\n":
                    self.line += 1
                self.pos += 1

    def _skip_ws(self) -> None:
        while self.pos < len(self.text):
            ch = self._peek()
            if ch in " \t\r\n":
                self._advance()
            elif self.text.startswith("//", self.pos):
                while self._peek() not in ("", "\n"):
                    self._advance()
            elif self.text.startswith("/*", self.pos):
                end = self.text.find("*/", self.pos + 2)
                if end < 0:
                    raise ValueError("unterminated comment")
                while self.pos < end + 2:
                    self._advance()
            else:
                return

    def _string(self) -> str:
        import json as _json
        start = self.pos
        self._advance()  # opening quote
        while True:
            ch = self._peek()
            if not ch:
                raise ValueError("unterminated string")
            if ch == "\\":
                self._advance(2)
            elif ch == '"':
                self._advance()
                break
            else:
                self._advance()
        return _json.loads(self.text[start:self.pos])

    def _value(self, segments: tuple) -> None:
        self._skip_ws()
        self.lines.setdefault(segments, self.line)
        ch = self._peek()
        if ch == "{":
            self._advance()
            while True:
                self._skip_ws()
                if self._peek() == "}":
                    self._advance()
                    return
                key_line = self.line
                key = self._string()
                child = segments + (("key", key),)
                self.lines.setdefault(child, key_line)
                self._skip_ws()
                if self._peek() != ":":
                    raise ValueError("expected colon")
                self._advance()
                self._value(child)
                self._skip_ws()
                if self._peek() == ",":
                    self._advance()
                elif self._peek() != "}":
                    raise ValueError("expected comma")
        elif ch == "[":
            self._advance()
            index = 0
            while True:
                self._skip_ws()
                if self._peek() == "]":
                    self._advance()
                    return
                self._value(segments + (("idx", index),))
                index += 1
                self._skip_ws()
                if self._peek() == ",":
                    self._advance()
                elif self._peek() != "]":
                    raise ValueError("expected comma")
        elif ch == '"':
            self._string()
        else:
            while self._peek() and self._peek() not in ",}] \t\r\n":
                self._advance()

    def scan(self) -> dict:
        try:
            self._value(())
        except (ValueError, RecursionError):
            return {}
        return self.lines


_YAML_KEY = re.compile(
    r"^(?P<indent> *)(?:- +)?"
    r"(?P<key>[A-Za-z0-9_][A-Za-z0-9_.-]*|'[^']+'|\"[^\"]+\")"
    r"[ \t\n\r\f\v]*:(?:[ \t\n\r\f\v]|$)")
_INI_SECTION = re.compile(r"^[ \t\n\r\f\v]*\[([^\]]+)\][ \t\n\r\f\v]*$")
_INI_KEY = re.compile(r"^[ \t\n\r\f\v]*([A-Za-z0-9_.-]+)[ \t\n\r\f\v]*=")


def _scan_indented(text: str) -> dict:
    """YAML-subset / INI line map by path segments.

    Indentation stack for YAML mappings and ``- `` sequences;
    repeated INI sections count as indices (Peer[0], Peer[1]).
    Best-effort: unrecognised lines are skipped.
    """
    lines: dict[tuple, int] = {}
    stack: list[tuple[int, tuple]] = []  # (indent, segments)
    counters: dict[tuple, int] = {}
    ini_section: tuple | None = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        section = _INI_SECTION.match(raw)
        if section and not raw[:1].isspace():
            name = section.group(1).strip()
            count = counters.get(("ini", name), 0)
            counters[("ini", name)] = count + 1
            ini_section = (("key", name), ("idx", count))
            lines.setdefault(ini_section, lineno)
            lines.setdefault((("key", name),), lineno)
            continue
        if ini_section is not None:
            key = _INI_KEY.match(raw)
            if key:
                lines.setdefault(
                    ini_section + (("key", key.group(1)),), lineno)
                continue
        match = _YAML_KEY.match(raw)
        stripped = raw.lstrip(" ")
        indent = len(raw) - len(stripped)
        if stripped.startswith("- ") or stripped == "-":
            while stack and stack[-1][0] >= indent:
                stack.pop()
            parent = stack[-1][1] if stack else ()
            index = counters.get(parent, 0)
            counters[parent] = index + 1
            segments = parent + (("idx", index),)
            lines.setdefault(segments, lineno)
            stack.append((indent, segments))
            if match:  # '- name: x' inline first key
                key = match.group("key").strip("'\"")
                child = segments + (("key", key),)
                lines.setdefault(child, lineno)
                stack.append((indent + 2, child))
            continue
        if not match:
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        parent = stack[-1][1] if stack else ()
        key = match.group("key").strip("'\"")
        segments = parent + (("key", key),)
        lines.setdefault(segments, lineno)
        stack.append((indent, segments))
    return lines


def _line_map(text: str | None) -> dict:
    if not text:
        return {}
    stripped = text.lstrip("\ufeff \t\r\n")
    if stripped[:1] in ("{", "["):
        scanned = _JsonScanner(text).scan()
        if scanned:
            return scanned
    return _scan_indented(text)


def _locate(line_map: dict, path: str) -> int:
    """Real line for a finding path, else 1 (documented
    fallback: path missing from text or text unavailable)."""
    segments = tuple(_path_segments(path))
    while segments:
        line = line_map.get(segments)
        if line:
            return line
        segments = segments[:-1]
    return 1


def _anchor(config, segments: list) -> str:
    """Semantic anchor for fingerprinting: tag/name of the
    deepest indexed element the path passes through."""
    node = config
    anchor = ""
    for kind, value in segments:
        try:
            node = node[value] if kind == "idx" else node[value]
        except (KeyError, IndexError, TypeError):
            break
        if kind == "idx" and isinstance(node, dict):
            for field in ("tag", "name"):
                if isinstance(node.get(field), str) and node[field]:
                    anchor = node[field]
                    break
    return anchor


def _fingerprint(finding: Finding, config, seen: dict) -> str:
    segments = _path_segments(finding.path)
    index_free = ".".join(
        value if kind == "key" else "[]"
        for kind, value in segments)
    anchor = _anchor(config, segments) if config is not None \
        else ""
    key = (finding.code, index_free, anchor)
    occurrence = seen.get(key, 0)
    seen[key] = occurrence + 1
    material = "\0".join(
        [finding.code, index_free, anchor, str(occurrence)])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _fix_label(lang: str) -> str:
    return "怎么改" if lang == "zh" else "Fix"


def _localized(finding: Finding, lang: str):
    # Deferred: cli imports this module lazily, and the shared
    # sanitize/truncate/localize path lives there.
    from .cli import _localized as localize
    return localize(finding, lang)


def sarif_payload(source: str, findings: list[Finding],
                  lang: str = "en",
                  error: str | None = None,
                  text: str | None = None,
                  config=None) -> dict:
    """Build the --format sarif document. Pure; unit-tested."""
    from .present import docs_url

    uri = _artifact_uri(source)
    rules: list[dict] = []
    rule_index: dict[str, int] = {}
    results: list[dict] = []
    seen: dict[tuple, int] = {}
    line_map = _line_map(text)
    for finding in findings:
        title, problem, fix, example = _localized(finding, lang)
        if finding.code not in rule_index:
            rule_index[finding.code] = len(rules)
            # Rule descriptors describe the rule, never the first
            # instance: instance problem/fix text (which may quote
            # config values) lives only in result messages.
            rules.append({
                "id": finding.code,
                "shortDescription": {"text": title},
                "fullDescription": {"text": title},
                "help": {"text": "See the result message for the "
                                 "instance detail and fix; rule "
                                 "documentation at helpUri."},
                "helpUri": docs_url(finding.code),
                "defaultConfiguration": {
                    "level": _LEVEL[finding.severity]},
                "properties": {
                    "tags": ["proxy-config",
                             finding.code.split("/")[0]],
                },
            })
        fingerprint = _fingerprint(finding, config, seen)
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
                    "region": {
                        "startLine": _locate(line_map,
                                             finding.path)},
                },
            }],
            "partialFingerprints": {
                "aiProxyDoctor/v1": fingerprint},
            "properties": properties,
        })
    invocation: dict = {"executionSuccessful": error is None}
    if error is not None:
        if "ai-proxy-doctor/unreadable" not in rule_index:
            rule_index["ai-proxy-doctor/unreadable"] = len(rules)
            rules.append({
                "id": "ai-proxy-doctor/unreadable",
                "shortDescription": {
                    "text": "Config could not be read"},
                "fullDescription": {
                    "text": "The config file was unreadable or "
                            "not valid for its core format."},
                "help": {"text": "Fix the file so it can be "
                                 "read and parsed, then re-run."},
                "defaultConfiguration": {"level": "error"},
                "properties": {"tags": ["proxy-config"]},
            })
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
            "automationDetails": {
                "id": "ai-proxy-doctor/" + uri + "#" +
                      hashlib.sha256(
                          source.replace("\\", "/")
                          .encode("utf-8")).hexdigest()[:8]},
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
                       error: str | None = None,
                       text: str | None = None) -> str:
    """Render --format github workflow-command annotations.

    One line per finding; no findings means no output (the
    exit code still carries the verdict).
    """
    lines: list[str] = []
    uri = None if source == "-" else _artifact_uri(source)
    line_map = _line_map(text)
    if error is not None:
        props = "title=ai-proxy-doctor"
        if uri:
            props = f"file={_escape_property(unquote(uri))},line=1,{props}"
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
        if finding.evidence_grade:
            message += f" [evidence grade {finding.evidence_grade}]"
        props = (f"title={_escape_property(finding.code + ' ' + title)}")
        if uri:
            line = _locate(line_map, finding.path)
            props = (f"file={_escape_property(unquote(uri))},"
                     f"line={line},{props}")
        lines.append(
            f"::{_ANNOTATION[finding.severity]} {props}::"
            f"{_escape_data(message)}")
    return "\n".join(lines)
