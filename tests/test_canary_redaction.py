"""v0.94.0 canary redaction regressions (F-24).

Credential-typed field values must never echo verbatim into any
output surface (finding text/agent JSON/SARIF/GitHub annotations/
zh rendering, --fix dry-run diff context lines), even when the
value is invalid-shaped -- the classic swapped-field paste puts a
real secret into the wrong field, and CI logs / agent transcripts
are exactly where findings land.  A 140-config x 14-surface canary
sweep against v0.93.0 found the echoes pinned below; each test
failed before the fix.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

CANARY = "CANARYSECRET7f3a9b2e"


def _run(args, files):
    """files: {name: text}; returns combined stdout+stderr."""
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        paths = {}
        for name, text in files.items():
            p = Path(td) / name
            p.write_text(text, encoding="utf-8", newline="\n")
            paths[name] = str(p)
        argv = [paths.get(a, a) for a in args]
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        r = subprocess.run(
            [sys.executable, "-m", "ai_proxy_doctor"] + argv,
            capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, cwd=ROOT)
        return r.stdout + r.stderr


def _assert_clean(args, files):
    out = _run(args, files)
    assert CANARY not in out, out[:2000]


MIHOMO_UUID = f"""
mixed-port: 7890
mode: rule
proxies:
  - name: vl1
    type: vless
    server: node.example.com
    port: 443
    uuid: {CANARY}
    tls: true
    servername: www.example.com
  - name: wg1
    type: wireguard
    server: wg.example.com
    port: 51820
    private-key: {CANARY}
    public-key: {CANARY}
    ip: 172.16.0.2/32
  - name: vl2
    type: vless
    server: node2.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: www.example.com
    reality-opts:
      public-key: {CANARY}
      short-id: {CANARY}
proxy-groups:
  - name: PROXY
    type: select
    proxies: [vl1, DIRECT]
rules:
  - MATCH,PROXY
"""

SINGBOX_SHORT_ID = json.dumps({
    "outbounds": [{
        "type": "vless", "tag": "proxy", "server": "node.example.com",
        "server_port": 443,
        "uuid": "11111111-2222-3333-4444-555555555555",
        "tls": {"enabled": True, "server_name": "www.example.com",
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {"enabled": True,
                            "public_key": "A" * 43,
                            "short_id": CANARY}}},
        {"type": "direct", "tag": "direct"}],
    "route": {"final": "proxy"}})

XRAY_REALITY = json.dumps({
    "outbounds": [{
        "protocol": "vless", "tag": "proxy",
        "settings": {"vnext": [{
            "address": "node.example.com", "port": 443,
            "users": [{"id": "11111111-2222-3333-4444-555555555555",
                       "encryption": "none"}]}]},
        "streamSettings": {
            "network": "tcp", "security": "reality",
            "realitySettings": {"serverName": "www.example.com",
                                "publicKey": CANARY,
                                "shortId": CANARY}}},
        {"protocol": "freedom", "tag": "direct"}]})

TUIC_SERVER = json.dumps({
    "server": "[::]:443",
    "users": {CANARY: "some-password"},
    "certificate": "-----BEGIN CERTIFICATE-----\n" + CANARY +
                   "\n-----END CERTIFICATE-----",
    "private_key": CANARY,
    "congestion_control": "bbr"})


def test_mihomo_credential_format_echoes():
    for args in (["m.yaml"], ["--format", "agent", "m.yaml"],
                 ["--format", "sarif", "m.yaml"],
                 ["--format", "github", "m.yaml"],
                 ["--lang", "zh", "m.yaml"]):
        _assert_clean(args, {"m.yaml": MIHOMO_UUID})


def test_singbox_reality_short_id_echo():
    for args in (["s.json"], ["--format", "agent", "s.json"],
                 ["--lang", "zh", "s.json"]):
        _assert_clean(args, {"s.json": SINGBOX_SHORT_ID})


def test_xray_reality_key_echoes():
    for args in (["x.json"], ["--format", "agent", "x.json"]):
        _assert_clean(args, {"x.json": XRAY_REALITY})


def test_tuic_server_uuid_key_and_pem_echoes():
    for args in (["t.json"], ["--format", "agent", "t.json"]):
        _assert_clean(args, {"t.json": TUIC_SERVER})


def _fix_diff(original, fixed):
    from ai_proxy_doctor.fix import FixResult
    result = FixResult(text=fixed, core="sing-box", format="json",
                       changed=True)
    result._original = original
    return result.diff("config.json")


def test_fix_diff_quoted_json_secret():
    original = (
        '{\n  "log": {"level": "debug"},\n'
        '  "experimental": {"clash_api": {\n'
        '    "external_controller": "127.0.0.1:9090",\n'
        f'    "secret": "{CANARY}"\n'
        '  }}\n}\n')
    fixed = original.replace('"debug"', '"info"')
    assert CANARY not in _fix_diff(original, fixed)


def test_fix_diff_qx_reality_fields():
    original = (
        "vless=node.example.com:443, method=none, "
        "password=11111111-2222-3333-4444-555555555555, "
        "obfs=over-tls, obfs-host=www.example.com, "
        f"reality-base64-pubkey={CANARY}, "
        f"reality-hex-shortid={CANARY}, tag=vl1\n"
        "final, direct\n")
    fixed = original.replace("final, direct", "final, proxy")
    assert CANARY not in _fix_diff(original, fixed)


def test_sanitize_quoted_and_reality_kv():
    from ai_proxy_doctor.checks import sanitize_text
    for text in (f'"secret": "{CANARY}"',
                 f"'password': '{CANARY}'",
                 f"reality-base64-pubkey={CANARY}",
                 f"reality-hex-shortid={CANARY}",
                 f"short-id: {CANARY}",
                 f"publicKey={CANARY}",
                 f"private-key: {CANARY}"):
        assert CANARY not in sanitize_text(text), text


def test_noncredential_echoes_still_useful():
    """Redaction is credential-scoped: a mistyped cipher (not a
    secret) may still be quoted so the user sees the typo."""
    yaml = MIHOMO_UUID.replace("type: vless", "type: ss", 1).replace(
        f"uuid: {CANARY}", f"cipher: {CANARY}\n    password: x")
    out = _run(["m.yaml"], {"m.yaml": yaml})
    assert CANARY in out  # cipher typo quoted, by design
