import struct
import unittest

import helpers
from resolvwho import route


def targets(res):
    return {t["link"]: t["servers"] for t in res["targets"]}


class Route(unittest.TestCase):
    def setUp(self):
        self.ts = helpers.fixture_facts("tailscale-split")

    def test_longest_suffix_wins(self):
        r = route.explain(self.ts, "host.tailnet.example.test")
        self.assertEqual(r["via"], "systemd-resolved")
        self.assertEqual(targets(r), {"tailscale0": ["100.100.100.100"]})
        self.assertEqual(r["matched"][0]["kind"], "routing")

    def test_unmatched_uses_default_route_links(self):
        self.assertEqual(targets(route.explain(self.ts, "www.example.org")), {"eth0": ["192.0.2.1"]})

    def test_search_domain_matches_and_normalises(self):
        r = route.explain(self.ts, "Host.EXAMPLE.test.")
        self.assertEqual(r["domain"], "host.example.test")
        self.assertEqual(r["matched"][0]["kind"], "search")
        self.assertEqual(list(targets(r)), ["eth0"])

    def test_suffix_must_match_on_label_boundary(self):
        r = route.explain(self.ts, "nottailnet.example.test")
        self.assertEqual(r["matched"][0]["link"], "eth0")  # example.test, not tailnet.example.test

    def test_catchall_excludes_default_route_links(self):
        r = route.explain(helpers.fixture_facts("wireguard-catchall"), "www.example.org")
        self.assertEqual(list(targets(r)), ["wg0"])  # eth0 has DefaultRoute=yes but is not asked
        self.assertIn("not asked", r["reason"])

    def test_two_catchalls_and_two_default_routes_are_parallel(self):
        f = helpers.fixture_facts("wireguard-catchall")
        eth, wg = f["resolved"]["links"]
        eth["domains"] = ["~."]
        r = route.explain(f, "www.example.org")
        self.assertEqual(set(targets(r)), {"eth0", "wg0"})
        self.assertTrue(any("parallel" in n for n in r["notes"]))
        eth["domains"], wg["domains"] = [], []
        self.assertEqual(set(targets(route.explain(f, "www.example.org"))), {"eth0", "wg0"})

    def test_global_servers(self):
        f = helpers.fixture_facts("tailscale-split")
        f["resolved"]["global"]["dns"] = ["203.0.113.1"]
        self.assertEqual(set(targets(route.explain(f, "www.example.org"))), {"eth0", "(global)"})
        f["resolved"]["global"]["domains"] = ["~glob.test"]
        self.assertEqual(list(targets(route.explain(f, "a.glob.test"))), ["(global)"])
        w = helpers.fixture_facts("wireguard-catchall")
        w["resolved"]["global"]["dns"] = ["203.0.113.1"]
        self.assertEqual(list(targets(route.explain(w, "www.example.org"))), ["wg0"])

    def test_nothing_responsible(self):
        f = helpers.fixture_facts("tailscale-split")
        for l in f["resolved"]["links"]:
            l["default_route"] = False
        r = route.explain(f, "www.example.org")
        self.assertEqual(r["targets"], [])
        self.assertTrue(any("lookups fail" in n for n in r["notes"]))
        for l in f["resolved"]["links"]:
            l["dns"] = []
        self.assertTrue(any("FallbackDNS" in n for n in route.explain(f, "www.example.org")["notes"]))

    def test_single_label_and_local(self):
        f = helpers.fixture_facts("wireguard-catchall")
        self.assertEqual(list(targets(route.explain(f, "printer"))), ["eth0"])  # eth0 has a search domain
        self.assertEqual(route.explain(self.ts, "printer.local")["targets"], [])
        self.assertEqual(list(targets(route.explain(f, "printer.local"))), ["wg0"])  # ~. matches explicitly

    def test_specific_domain_beats_catchall(self):
        r = route.explain(helpers.fixture_facts("wireguard-catchall"), "host.example.test")
        self.assertEqual(list(targets(r)), ["eth0"])

    def test_direct_mode_uses_first_three(self):
        r = route.explain(helpers.fixture_facts("plain-static"), "example.org")
        self.assertEqual(r["via"], "resolv.conf")
        self.assertIn("nameserver 192.0.2.1", r["reason"])
        self.assertEqual(len(r["targets"][0]["servers"]), 3)
        self.assertTrue(any("198.51.100.2" in n for n in r["notes"]))

    def test_bypassed_resolved_noted(self):
        r = route.explain(helpers.fixture_facts("nm-overwrites"), "host.tailnet.example.test")
        self.assertEqual(r["via"], "resolv.conf")
        self.assertTrue(any("bypassed" in n for n in r["notes"]))

    def test_unknown_when_nothing_known(self):
        self.assertEqual(route.explain({}, "example.org")["via"], "unknown")


class DnsPacket(unittest.TestCase):
    def test_query_layout(self):
        q = route.build_query("www.example.test", txid=0x1234)
        self.assertEqual(q[:12], bytes.fromhex("1234 0100 0001 0000 0000 0000".replace(" ", "")))
        self.assertEqual(q[12:], b"\x03www\x07example\x04test\x00\x00\x01\x00\x01")

    def test_roundtrip_with_compressed_answers(self):
        q = route.build_query("www.example.test", txid=7)
        resp = bytearray(q)
        resp[2:4] = struct.pack(">H", 0x8180)
        resp[6:8] = struct.pack(">H", 2)
        resp += b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, 2) + b"\xc0\x0c"  # CNAME (skipped)
        resp += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 7])
        p = route.parse_response(bytes(resp))
        self.assertEqual(p, {"id": 7, "rcode": 0, "answers": ["192.0.2.7"]})

    def test_nxdomain_and_garbage(self):
        resp = bytearray(route.build_query("nope.example.test", txid=9))
        resp[2:4] = struct.pack(">H", 0x8183)
        self.assertEqual(route.parse_response(bytes(resp))["rcode"], 3)
        with self.assertRaises(ValueError):
            route.parse_response(b"\x00\x01")

    def test_bad_label(self):
        with self.assertRaises(ValueError):
            route.build_query("a..example.test")

    def test_server_addr(self):
        self.assertEqual(route.server_addr("192.0.2.1"), ("192.0.2.1", 53))
        self.assertEqual(route.server_addr("192.0.2.1:5353"), ("192.0.2.1", 5353))
        self.assertEqual(route.server_addr("192.0.2.1#dns.example.test"), ("192.0.2.1", 53))
        self.assertEqual(route.server_addr("[2001:db8::1]:53"), ("2001:db8::1", 53))
        self.assertEqual(route.server_addr("2001:db8::1"), ("2001:db8::1", 53))


if __name__ == "__main__":
    unittest.main()
