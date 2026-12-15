import json
import os
import subprocess
import sys
import tempfile
import unittest

import helpers


def run(*args):
    env = dict(os.environ, PYTHONPATH=helpers.SRC)
    p = subprocess.run([sys.executable, "-m", "resolvwho", *args], capture_output=True, text=True, env=env)
    return p.returncode, p.stdout, p.stderr


def facts(n):
    return "--facts", helpers.snapshot_path(n)


class Cli(unittest.TestCase):
    def test_version(self):
        code, out, _ = run("--version")
        self.assertEqual((code, out.strip()), (0, "resolvwho 0.1.0"))

    def test_exit_codes(self):
        self.assertEqual(run("status", *facts("ubuntu-resolved-stub"))[0], 0)
        self.assertEqual(run(*facts("tailscale-split"))[0], 0)  # default command is status
        self.assertEqual(run("status", *facts("nm-overwrites"))[0], 1)
        self.assertEqual(run("status", *facts("plain-static"))[0], 1)  # warn
        self.assertEqual(run("status", "--fail-on", "error", *facts("plain-static"))[0], 0)
        self.assertEqual(run("status", "--fail-on", "error", *facts("nm-overwrites"))[0], 1)

    def test_usage_and_internal_errors_exit_2(self):
        self.assertEqual(run("status", "--fail-on", "bogus")[0], 2)
        code, _, err = run("status", "--facts", "/nonexistent/facts.json")
        self.assertEqual(code, 2)
        self.assertIn("resolvwho: error", err)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as t:
            t.write("not json")
        try:
            self.assertEqual(run("status", "--facts", t.name)[0], 2)
        finally:
            os.unlink(t.name)

    def test_status_text_and_json(self):
        _, out, _ = run("status", *facts("nm-overwrites"))
        self.assertIn("[ERROR] nm-overwrites-resolv-conf", out)
        self.assertIn("written by    : NetworkManager", out)
        code, out, _ = run("status", "--json", *facts("wireguard-leak"))
        d = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual([x["id"] for x in d["findings"]], ["possible-dns-leak", "vpn-all-dns"])
        self.assertEqual(d["mode"], "stub")

    def test_route(self):
        code, out, _ = run("route", "host.tailnet.example.test", *facts("tailscale-split"))
        self.assertEqual(code, 0)
        self.assertIn("tailscale0", out)
        _, out, _ = run("route", "x.example.org", "--json", *facts("plain-static"))
        self.assertEqual(json.loads(out)["via"], "resolv.conf")

    def test_snapshot_roundtrip_and_redact(self):
        env_root = os.path.join(helpers.FIXTURES, "tailscale-split", "root")
        code, out, _ = run("snapshot", "--root", env_root)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["resolv_conf"]["target"], "../run/systemd/resolve/stub-resolv.conf")
        code, out, _ = run("snapshot", "--redact", *facts("tailscale-split"))
        self.assertNotIn("tailnet", out)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.json")
            run("snapshot", "--redact", "-o", p, *facts("tailscale-split"))
            code, out, _ = run("route", "a.b", "--facts", p)
            self.assertEqual(code, 0)
            # redacted snapshot still routes by suffix: the tailscale suffix label chain maps consistently
            with open(p) as fh:
                red = json.load(fh)
            dom = red["resolved"]["links"][1]["domains"][0].lstrip("~")
            _, out, _ = run("route", "host." + dom, "--json", "--facts", p)
            self.assertEqual(json.loads(out)["targets"][0]["link"], "tailscale0")


if __name__ == "__main__":
    unittest.main()
