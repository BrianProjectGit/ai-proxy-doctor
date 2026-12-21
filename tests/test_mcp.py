import base64
import io
import json
import random
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from ai_proxy_doctor.cli import main
from ai_proxy_doctor.mcp_server import (TOOL_NAMES, call_tool, handle_line,
                                    handle_message, mcp_main, serve)

GOOD_SS = json.dumps({
    "server": "example.com", "server_port": 8388,
    "local_address": "127.0.0.1", "local_port": 1080,
    "password": "dummy-long-random-password-42",
    "method": "chacha20-ietf-poly1305", "mode": "tcp_and_udp"})
SS_LINK = ("ss://" + base64.urlsafe_b64encode(
    b"aes-256-gcm:secretpass").decode().rstrip("=")
    + "@ss.example.com:8388#SS%20Node")


def rpc(method, params=None, request_id=1):
    message = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        message["params"] = params
    return handle_message(message)


def tool_result(name, arguments, request_id=9):
    response = rpc("tools/call", {"name": name, "arguments": arguments},
                   request_id)
    assert "result" in response, response
    result = response["result"]
    # content text mirrors structuredContent (MCP backwards compat).
    assert json.loads(result["content"][0]["text"]) == \
        result["structuredContent"]
    return result["structuredContent"], result["isError"]


class HandshakeTest(unittest.TestCase):
    def test_initialize_negotiates_and_lists_tools(self):
        response = rpc("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"}})
        result = response["result"]
        self.assertEqual(result["protocolVersion"], "2025-06-18")
        self.assertEqual(result["serverInfo"]["name"], "ai-proxy-doctor")
        self.assertIn("tools", result["capabilities"])
        # Unsupported version: offer ours, client decides.
        response = rpc("initialize", {"protocolVersion": "1999-01-01"})
        self.assertNotEqual(response["result"]["protocolVersion"],
                            "1999-01-01")
        # Notification: no response, ever.
        self.assertIsNone(handle_message(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertIsNone(handle_message(
            {"jsonrpc": "2.0", "method": "notifications/unknown"}))
        self.assertEqual(rpc("ping")["result"], {})

    def test_tools_list_shape(self):
        tools = rpc("tools/list")["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], list(TOOL_NAMES))
        self.assertEqual(set(TOOL_NAMES),
                         {"check_config", "generate_config",
                          "convert_config", "explain_config",
                          "diff_configs", "list_checks",
                          "explain_check", "intent_plan",
                          "intent_questions", "intent_explain",
                          "intent_diff", "intent_schema"})
        for tool in tools:
            self.assertTrue(tool["description"])
            self.assertEqual(tool["inputSchema"]["type"], "object")
            self.assertTrue(tool["annotations"]["readOnlyHint"])
            self.assertFalse(tool["annotations"]["openWorldHint"])


class ToolsTest(unittest.TestCase):
    def test_check_config_good_bad_zh_and_invalid(self):
        payload, is_error = tool_result("check_config", {"text": GOOD_SS})
        self.assertFalse(is_error)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["core"], "shadowsocks")
        self.assertGreaterEqual(payload["score"], 90)

        bad = json.dumps({"server": "example.com", "server_port": 8388,
                          "password": "123456", "method": "rc4-md5"})
        payload, is_error = tool_result(
            "check_config", {"text": bad, "lang": "zh"})
        self.assertFalse(is_error)  # audit ran; findings are the result
        self.assertFalse(payload["ok"])
        codes = {f["code"] for f in payload["findings"]}
        self.assertIn("shadowsocks/method-broken-cipher", codes)
        self.assertRegex(payload["findings"][0]["title"],
                         r"[\u4e00-\u9fff]")

        payload, is_error = tool_result("check_config",
                                        {"text": "{not json"})
        self.assertTrue(is_error)
        self.assertFalse(payload["ok"])
        self.assertIn("error", payload)

        payload, _ = tool_result("check_config", {
            "text": "mixed-port: 7890\nproxies: []\nrules:\n"
                    "  - MATCH,DIRECT\n"})
        self.assertEqual(payload["core"], "mihomo")

    def test_generate_config_link_subscription_and_url_refusal(self):
        payload, is_error = tool_result("generate_config", {
            "text": SS_LINK, "core": "sing-box", "profile": "minimal",
            "platform": "desktop"})
        self.assertFalse(is_error)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["nodes"], 1)
        self.assertEqual(payload["summary"]["errors"], 0)
        self.assertGreaterEqual(payload["score"], 90)
        json.loads(payload["config"])

        subscription = base64.b64encode(SS_LINK.encode()).decode()
        payload, is_error = tool_result("generate_config", {
            "text": subscription, "core": "mihomo", "profile": "split",
            "platform": "ios"})
        self.assertTrue(payload["ok"])
        self.assertIn("proxies:", payload["config"])

        payload, is_error = tool_result("generate_config", {
            "text": "https://example.com/sub?token=secretmarker"})
        self.assertTrue(is_error)
        self.assertNotIn("secretmarker", json.dumps(payload))

        payload, is_error = tool_result("generate_config", {
            "text": "vless://not-a-uuid@example.com:443"})
        self.assertTrue(is_error)
        self.assertFalse(payload["ok"])

    def test_list_and_explain_checks(self):
        payload, is_error = tool_result("list_checks", {})
        self.assertFalse(is_error)
        self.assertEqual(payload["count"], len(payload["codes"]))
        self.assertGreater(payload["count"], 1000)
        self.assertIn("dns/plaintext-via-direct", payload["codes"])

        payload, _ = tool_result("list_checks",
                                 {"core": "shadowsocks"})
        ss_codes = [c for c in payload["codes"]
                    if c.startswith("shadowsocks/")]
        self.assertGreaterEqual(len(ss_codes), 40)
        self.assertTrue(all(c.startswith(("shadowsocks/", "config/"))
                            for c in payload["codes"]))

        payload, _ = tool_result("list_checks", {"prefix": "v2ray/"})
        self.assertTrue(payload["codes"])
        self.assertTrue(all(c.startswith("v2ray/")
                            for c in payload["codes"]))

        payload, is_error = tool_result(
            "explain_check",
            {"code": "shadowsocks/ss2022-password-length"})
        self.assertFalse(is_error)
        self.assertEqual(payload["core"], "shadowsocks")
        self.assertEqual(payload["severity"], "error")
        for lang in ("en", "zh"):
            for field in ("title", "problem", "fix", "example"):
                self.assertTrue(payload[lang][field], (lang, field))
        self.assertRegex(payload["zh"]["problem"], r"[\u4e00-\u9fff]")

        payload, _ = tool_result("explain_check",
                                 {"code": "dns/plaintext-via-direct"})
        self.assertEqual(payload["core"], "sing-box")
        self.assertTrue(payload["en"]["fix"])
        self.assertTrue(payload["zh"]["fix"])

        payload, is_error = tool_result(
            "explain_check", {"code": "shadowsocks/method-unkown"})
        self.assertTrue(is_error)
        self.assertIn("shadowsocks/method-unknown",
                      payload["suggestions"])


class MalformedTest(unittest.TestCase):
    def test_jsonrpc_errors(self):
        self.assertEqual(handle_line("not json")["error"]["code"], -32700)
        self.assertIsNone(handle_line(""))
        self.assertIsNone(handle_line("   \n"))
        self.assertEqual(handle_line("[1,2]")["error"]["code"], -32600)
        self.assertEqual(handle_line("42")["error"]["code"], -32600)
        self.assertEqual(handle_line('"text"')["error"]["code"], -32600)
        bad_id = handle_message({"jsonrpc": "2.0", "id": None,
                                 "method": "ping"})
        self.assertEqual(bad_id["error"]["code"], -32600)
        self.assertIsNone(bad_id["id"])
        bad_id = handle_message({"jsonrpc": "2.0", "id": [1],
                                 "method": "ping"})
        self.assertEqual(bad_id["error"]["code"], -32600)
        wrong = handle_message({"jsonrpc": "1.0", "id": "abc",
                                "method": "ping"})
        self.assertEqual(wrong["error"]["code"], -32600)
        self.assertEqual(wrong["id"], "abc")
        self.assertEqual(rpc("no/such-method")["error"]["code"], -32601)
        self.assertEqual(rpc("resources/list")["error"]["code"], -32601)
        # Invalid params: -32602.
        self.assertEqual(rpc("initialize", {})["error"]["code"], -32602)
        self.assertEqual(rpc("initialize", [])["error"]["code"], -32602)
        self.assertEqual(rpc("tools/call", {})["error"]["code"], -32602)
        self.assertEqual(rpc("tools/call", {"name": "nope"})[
            "error"]["code"], -32602)
        self.assertEqual(rpc("tools/call", {
            "name": "check_config", "arguments": {"text": 42}})[
            "error"]["code"], -32602)
        self.assertEqual(rpc("tools/call", {
            "name": "check_config",
            "arguments": {"text": "{}", "core": "clash"}})[
            "error"]["code"], -32602)
        self.assertEqual(rpc("tools/call", {
            "name": "generate_config",
            "arguments": {"text": SS_LINK, "core": "v2ray"}})[
            "error"]["code"], -32602)
        # Deeply nested JSON: parse error, not a crash.
        deep = "[" * 5000 + "]" * 5000
        self.assertIn(handle_line(deep)["error"]["code"],
                      (-32700, -32600))

    def test_serve_loop_stdout_is_only_protocol(self):
        lines = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                        "params": {"protocolVersion": "2025-03-26"}}),
            json.dumps({"jsonrpc": "2.0",
                        "method": "notifications/initialized"}),
            "",
            "garbage{",
            json.dumps({"jsonrpc": "2.0", "id": 2,
                        "method": "tools/call",
                        "params": {"name": "list_checks",
                                   "arguments": {"core": "v2ray"}}}),
        ]
        out = io.StringIO()
        self.assertEqual(
            serve(io.BytesIO(("\n".join(lines) + "\n").encode()), out), 0)
        responses = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual([r["id"] for r in responses], [1, None, 2])
        self.assertEqual(responses[0]["result"]["protocolVersion"],
                         "2025-03-26")

    def test_cli_mcp_subcommand(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(mcp_main(["--help"]), 0)
        self.assertIn("check_config", out.getvalue())
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            self.assertEqual(mcp_main(["bogus"]), 2)
        # Through the main CLI dispatch, stdin is the protocol channel.
        stdin = io.StringIO(json.dumps(
            {"jsonrpc": "2.0", "id": 7, "method": "ping"}) + "\n")
        out = io.StringIO()
        with mock.patch("sys.stdin", stdin), redirect_stdout(out):
            self.assertEqual(main(["mcp"]), 0)
        self.assertEqual(json.loads(out.getvalue())["id"], 7)

    def test_fuzz_never_crashes(self):
        rng = random.Random(20261214)
        alphabet = '{}[]",:0123456789truefalsenullmethodidjsonrpcping \n'
        for _ in range(500):
            line = "".join(rng.choice(alphabet)
                           for _ in range(rng.randrange(0, 120)))
            response = handle_line(line)
            if response is not None:
                json.dumps(response)
        atoms = [None, True, 0, 1.5, "", "ping", [], {}, [1], {"x": 1}]
        for _ in range(500):
            message = {rng.choice(["jsonrpc", "id", "method", "params"]):
                       rng.choice(atoms)
                       for _ in range(rng.randrange(0, 5))}
            response = handle_message(message)
            if response is not None:
                json.dumps(response)
        # Tool argument fuzz.
        for _ in range(200):
            args = {rng.choice(["text", "core", "lang", "code", "prefix"]):
                    rng.choice(atoms) for _ in range(rng.randrange(0, 4))}
            for name in TOOL_NAMES:
                try:
                    structured, _is_error = call_tool(name, args)
                    json.dumps(structured)
                except ValueError:
                    pass  # _InvalidParams is the expected shape error


if __name__ == "__main__":
    unittest.main()


class IntentToolsTest(unittest.TestCase):
    def test_intent_plan_questions_explain_diff_schema(self):
        payload, is_error = tool_result(
            "intent_plan", {"preset": "gaming"})
        self.assertFalse(is_error)
        self.assertEqual(payload["plan"]["profile"], "anti-leak")
        self.assertEqual(
            payload["plan"]["provenance"]["use"], "preset:gaming")

        payload, _ = tool_result("intent_questions", {
            "intent": {"use": "video-call"}})
        self.assertIn("webrtc", payload["unresolved"])

        payload, _ = tool_result("intent_explain", {
            "preset": "apple-push", "lang": "zh"})
        self.assertTrue(any("Apple" in line
                            for line in payload["explain"]))

        payload, is_error = tool_result("intent_diff", {
            "before_preset": "domestic-split",
            "after": {"disable_leak_guards": True}})
        self.assertTrue(payload["requires_acknowledgement"])
        self.assertTrue(is_error)

        payload, _ = tool_result("intent_schema", {})
        self.assertFalse(
            payload["schema"]["additionalProperties"])
        self.assertEqual(len(payload["presets"]), 5)

        payload, is_error = tool_result("intent_plan", {
            "intent": {"disable_leak_guards": True}})
        self.assertTrue(is_error)
        self.assertFalse(payload["ok"])

    def test_generate_config_from_intent(self):
        payload, is_error = tool_result("generate_config", {
            "text": SS_LINK, "core": "sing-box",
            "intent": {"use": "video-call",
                       "apple_via_proxy": True},
            "answers": {"webrtc": "allow"}})
        self.assertFalse(is_error)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["summary"]["errors"], 0)
        self.assertIn("intent_plan", payload)
        self.assertFalse(payload["intent_plan"]["apple_direct"])
        json.loads(payload["config"])
