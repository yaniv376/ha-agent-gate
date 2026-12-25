"""Unit tests for the Agent Gate policy checks and tool list.

They import gate.py with a temporary data folder and a small options file, so
nothing touches /data, the Supervisor or MQTT. main() is never called.

Run from the repository root:
    python -m unittest discover -s agent_gate/tests
"""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ADDON = os.path.dirname(HERE)

_TMP = tempfile.mkdtemp(prefix="agent_gate_test_")
_OPTIONS = os.path.join(_TMP, "options.json")
with open(_OPTIONS, "w", encoding="utf-8") as f:
    json.dump({
        "upstream_mcp_url": "http://127.0.0.1:9583/private_upstream_path_123456",
        "protected_patterns": ["agent_gate"],
        "destructive_patterns": [r"\brm\b", r"\brmdir\b", r"\bunlink\b", r"\bmv\b", r"\bdd\b",
                                 r"\bchmod\b", r"\bdocker\b", r">\s*/"],
        "redact_secrets": True,
    }, f)
os.environ["GATE_OPTIONS"] = _OPTIONS
os.environ["GATE_DATA"] = _TMP
os.environ.setdefault("SUPERVISOR_TOKEN", "")
sys.path.insert(0, ADDON)

import gate  # noqa: E402


class ToolListTests(unittest.TestCase):
    def test_tool_names_match(self):
        self.assertEqual(tuple(t["name"] for t in gate.GATE_TOOLS), gate.GATE_TOOL_NAMES)

    def test_every_tool_has_annotations(self):
        keys = {"title", "readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}
        for tool in gate.GATE_TOOLS:
            with self.subTest(tool=tool["name"]):
                self.assertTrue(keys.issubset(tool.get("annotations", {})))
                self.assertEqual(tool["inputSchema"]["type"], "object")

    def test_annotation_values(self):
        ann = {t["name"]: t["annotations"] for t in gate.GATE_TOOLS}
        self.assertTrue(ann["gate_status"]["readOnlyHint"])
        self.assertFalse(ann["gate_status"]["destructiveHint"])
        self.assertTrue(ann["gate_run_command"]["destructiveHint"])
        self.assertFalse(ann["gate_run_command"]["readOnlyHint"])
        self.assertTrue(ann["gate_agent_files"]["destructiveHint"])

    def test_inject_replaces_upstream_tools_with_same_name(self):
        msg = {"result": {"tools": [{"name": "ha_get_state"},
                                    {"name": "gate_run_command", "description": "fake"}]}}
        out = gate.inject_gate_tools(msg)
        names = [t["name"] for t in out["result"]["tools"]]
        self.assertEqual(names.count("gate_run_command"), 1)
        self.assertIn("ha_get_state", names)
        fake = [t for t in out["result"]["tools"] if t.get("description") == "fake"]
        self.assertEqual(fake, [])

    def test_rewrite_tools_list_sse(self):
        body = 'event: message\ndata: {"result": {"tools": []}}\n\n'.encode()
        out = gate.rewrite_tools_list_body("text/event-stream", body).decode()
        self.assertIn("gate_status", out)
        self.assertIn("readOnlyHint", out)


class ProtectedTests(unittest.TestCase):
    def test_plain_name(self):
        self.assertTrue(gate.touches_protected({"slug": "local_agent_gate"}))

    def test_split_with_quotes(self):
        self.assertTrue(gate.touches_protected({"cmd": 'agent_g""ate'}))

    def test_unicode_escape(self):
        self.assertTrue(gate.touches_protected({"x": "agent\\u005fgate"}))

    def test_hassio_template(self):
        self.assertTrue(gate.touches_protected(
            {"action": "hassio.addon_stop", "data": {"addon": "{{ 'x' }}"}}))

    def test_unrelated_call(self):
        self.assertFalse(gate.touches_protected({"entity_id": "light.kitchen"}))


class GateControlTests(unittest.TestCase):
    def test_mqtt_with_template(self):
        self.assertTrue(gate.reaches_gate_controls(
            "ha_call_service", {"domain": "mqtt", "topic": "{{ 'agent' ~ '_gate' }}"}))

    def test_mqtt_discovery_prefix(self):
        self.assertTrue(gate.reaches_gate_controls(
            "ha_call_service", {"domain": "mqtt", "topic": "homeassistant/switch/x/config"}))

    def test_firing_phone_action(self):
        self.assertTrue(gate.reaches_gate_controls(
            "ha_call_event", {"event_type": "mobile_app_notification_action"}))

    def test_plain_mqtt_is_allowed(self):
        self.assertEqual(gate.reaches_gate_controls(
            "ha_call_service", {"domain": "mqtt", "topic": "lights/kitchen/set"}), "")


class ReadToolTests(unittest.TestCase):
    def test_read_patterns(self):
        self.assertTrue(gate.is_read_tool("ha_get_state"))
        self.assertTrue(gate.is_read_tool("ha_config_get_automation"))

    def test_camera_excluded(self):
        self.assertFalse(gate.is_read_tool("ha_get_camera_image"))

    def test_write_tool(self):
        self.assertFalse(gate.is_read_tool("ha_call_service"))


class DestructiveTests(unittest.TestCase):
    def test_destructive(self):
        for cmd in ("rm -rf /addons/x", "mv a b", "docker ps", "echo hi > /homeassistant/x"):
            with self.subTest(cmd=cmd):
                self.assertTrue(gate.is_destructive(cmd))

    def test_harmless(self):
        for cmd in ("ls -la /addons", "cat README.md", "grep -r foo ."):
            with self.subTest(cmd=cmd):
                self.assertFalse(gate.is_destructive(cmd))


class RedactionTests(unittest.TestCase):
    def test_key_value(self):
        text, n = gate.redact_text("password: hunter2secret")
        self.assertNotIn("hunter2secret", text)
        self.assertGreaterEqual(n, 1)

    def test_jwt(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"
        text, _ = gate.redact_text("token " + jwt)
        self.assertNotIn(jwt, text)

    def test_upstream_path_is_hidden(self):
        text, _ = gate.redact_text("url is http://x/private_upstream_path_123456/mcp")
        self.assertNotIn("private_upstream_path_123456", text)

    def test_plain_text_unchanged(self):
        self.assertEqual(gate.redact_text("hello world"), ("hello world", 0))

    def test_secret_helper_state_json(self):
        val = "0123456789abcdef0123456789abcdef01234567"   # fake value
        txt = ('{"entities":[{"entity_id":"input_text.my_service_token","friendly_name":"Token",'
               '"state":"%s"},{"entity_id":"input_text.browse_path","state":"video"}]}' % val)
        out, _ = gate.redact_text(txt)
        self.assertNotIn(val, out)
        self.assertIn('"state":"video"', out)

    def test_secret_helper_state_first(self):
        val = "fakevalue1234"
        out, _ = gate.redact_text('{"state": "%s", "entity_id": "input_text.router_password"}' % val)
        self.assertNotIn(val, out)

    def test_secret_helper_yaml(self):
        out, _ = gate.redact_text("entity_id: input_text.vault_api_key\nstate: fakeabcd1234\n")
        self.assertNotIn("fakeabcd1234", out)

    def test_other_entities_unchanged(self):
        txt = '{"entity_id":"binary_sensor.gate_ssh","state":"off"}'
        self.assertEqual(gate.redact_text(txt)[0], txt)
        txt2 = '{"entity_id":"input_text.password_status","state":"unknown"}'
        self.assertEqual(gate.redact_text(txt2)[0], txt2)


class ApprovalExplanation(unittest.TestCase):
    def test_schema_has_explanation(self):
        tool = [t for t in gate.GATE_TOOLS if t["name"] == "gate_run_command"][0]
        self.assertIn("explanation", tool["inputSchema"]["properties"])

    def test_clean_explanation_one_line(self):
        self.assertEqual(gate.clean_explanation("  moves one\n file  to the bin "), "moves one file to the bin")
        self.assertEqual(gate.clean_explanation(None), "")

    def test_clean_explanation_refuses_hidden_and_long(self):
        with self.assertRaises(ValueError):
            gate.clean_explanation("safe\u202e text")
        with self.assertRaises(ValueError):
            gate.clean_explanation("x" * (gate.EXPLANATION_MAX_CHARS + 1))

    def test_message_order(self):
        msg = gate.approval_message("abc123", "mv a.txt _to_delete/", "Moves an old log to the bin.")
        lines = msg.split("\n")
        self.assertIn(gate.plain_command("mv a.txt _to_delete/"), lines[0])
        self.assertIn("Moves an old log to the bin.", lines[1])
        self.assertEqual(lines[-1], "[abc123] mv a.txt _to_delete/")

    def test_message_without_explanation(self):
        msg = gate.approval_message("abc123", "rm x")
        self.assertIn(gate.T("approve_no_explanation"), msg)
        self.assertTrue(msg.endswith("[abc123] rm x"))

    def test_held_command_without_explanation_is_refused(self):
        old = gate.is_active
        gate.is_active = lambda key: True
        try:
            before = dict(gate.STATE["pending"])
            res = gate.run_gate_tool("gate_run_command", {"command": "rm /homeassistant/gate_test_nothing"}) \
                if hasattr(gate, "run_gate_tool") else None
        finally:
            gate.is_active = old
        if res is not None:
            self.assertIn("explanation", json.dumps(res))
            self.assertEqual(gate.STATE["pending"], before)



class NoApprovalTests(unittest.TestCase):
    def setUp(self):
        self.top = os.path.realpath(tempfile.mkdtemp(prefix="gate_na_"))
        self.t, self.keep = os.path.join(self.top, "temp"), os.path.join(self.top, "keep")
        os.makedirs(self.t + "/work")
        os.makedirs(self.keep)
        for p in (self.t + "/a.txt", self.t + "/work/b.txt", self.keep + "/precious.txt"):
            open(p, "w").close()
        self.old, gate.OPT["temp_dirs"] = gate.OPT.get("temp_dirs"), [self.t]

    def tearDown(self):
        gate.OPT["temp_dirs"] = self.old

    def why(self, cmd):
        cmd = cmd.replace("T/", self.t + "/").replace("K/", self.keep + "/")
        self.assertTrue(gate.is_destructive(cmd), cmd)
        return gate.runs_without_approval(cmd)

    def test_temp_deletes_run(self):
        for cmd in ("rm T/a.txt", "rm -rf T/work", "rm -rf T/work/", "rm -f T/work/*.txt", "rm -f -- T/a.txt",
                    "rmdir T/work && rm T/a.txt", "rm -rf T/work T/a.txt; ls T/", "unlink T/a.txt",
                    "rm -rf T/work 2>/dev/null", "rm -rf T/arm01*", "rm -rf T/not_there/x"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.why(cmd), "temp")

    def test_everything_else_is_held(self):
        for cmd in ("rm K/precious.txt", "rm T/a.txt K/precious.txt", "rm T/a.txt; rm K/precious.txt",
                    "rm -rf T/../keep", "rm -rf T/work/../../keep", "rm -rf T/", "rm -rf T/*", "rm -rf T/.*",
                    "rm -rf T/*/x", "rm a.txt", "cd T/ && rm a.txt", "rm", "rm -rf", "rm --no-preserve-root T/a",
                    'rm "T/a.txt"', "rm $X", "rm T/$X", "rm T/$(echo a)", "rm T/`echo a`", "rm T/{a,b}",
                    "rm T/a.txt | rm K/x", "rm T/a.txt & rm K/precious.txt", "rm T/a.txt || rm K/x",
                    "find K/ | xargs rm T/a.txt", "sudo rm T/a.txt", "rm T/a.txt # x", "rm T/a.txt\nrm K/x",
                    "mv T/a.txt K/", "docker ps; rm T/a.txt", "rm -rf /tmpx/a", "rm ~/x",
                    "ln -s K/ T/work/l; rm -rf T/work/l/precious.txt",
                    "cp -a K/ T/new; rm -rf T/new/x", "rm T/a.txt\u202e"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.why(cmd), "")

    def test_links_do_not_lead_out(self):
        os.symlink(self.keep, self.t + "/elsewhere")
        self.assertEqual(self.why("rm -rf T/elsewhere/precious.txt"), "")
        self.assertEqual(self.why("rm -rf T/elsewhere/"), "")
        self.assertEqual(self.why("rm -rf T/elsewhere/*.txt"), "")
        self.assertEqual(self.why("rm T/elsewhere"), "temp")          # only the link itself goes
        os.symlink(self.keep + "/precious.txt", self.t + "/out")
        self.assertEqual(self.why("echo x > T/out"), "")

    def test_output(self):
        for cmd in ("grep x /etc/hosts 2>/dev/null", "ls >/dev/null 2>&1", "ls &>/dev/null; echo ok",
                    "echo hi > T/new.txt", "ls 2> /dev/null | sort"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.why(cmd), "output")
        for cmd in ("echo hi > K/precious.txt", "ls 2>/dev/null > K/precious.txt", "echo x >/dev/sda",
                    "echo x > T/../keep/precious.txt", "rm K/x 2>/dev/null", "ls >/dev/null;rm K/x",
                    "echo x > /dev/nullx", "ln -s K/precious.txt T/z; echo x > T/z"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.why(cmd), "")

    def test_folders_that_are_never_temporary(self):
        os.symlink(self.keep, self.top + "/fake")
        os.makedirs(self.top + "/_to_delete/x")
        gate.OPT["temp_dirs"] = ["/", "/share", "/homeassistant/", "tmp", "/tmp/../share", "", None,
                                 self.top + "/fake", self.top + "/fake/sub", self.top + "/_to_delete",
                                 self.top + "/_to_delete/x", self.t + "/"]
        self.assertEqual(gate.temp_dirs(), [self.t])

    def test_runs_and_is_logged(self):
        old, gate.is_active = gate.is_active, lambda key: True
        ran = []
        ex, gate.execute_command = gate.execute_command, lambda *a, **k: ran.append((a, k)) or gate.tool_text("ok")
        try:
            gate.run_gate_tool("gate_run_command", {"command": f"rm -rf {self.t}/work"})
            held = gate.run_gate_tool("gate_run_command", {"command": f"rm -rf {self.keep}"})
        finally:
            gate.is_active, gate.execute_command = old, ex
        self.assertEqual(len(ran), 1)
        self.assertEqual(ran[0][1]["no_approval"], "temp")
        self.assertIn("explanation", json.dumps(held))
        with open(gate.AUDIT_PATH, encoding="utf-8") as f:
            self.assertIn(self.t + "/work", f.read().splitlines()[-1])

    def test_status_lists_them(self):
        old, gate._LAST_ACTUAL = gate._LAST_ACTUAL, {"x": {}}
        try:
            self.assertIn(self.t, gate.gate_status_text())
        finally:
            gate._LAST_ACTUAL = old


if __name__ == "__main__":
    unittest.main()
