import unittest

import helpers
from resolvwho import rules


def ids(f):
    return {x.id for x in rules.evaluate(f)}


class Rules(unittest.TestCase):
    def test_healthy_fixtures_have_no_findings(self):
        for n in ("ubuntu-resolved-stub", "tailscale-split", "wsl-generated"):
            self.assertEqual(ids(helpers.fixture_facts(n)), set(), n)

    def test_resolved_bypassed(self):
        f = helpers.fixture_facts("nm-overwrites")
        self.assertIn("resolved-bypassed", ids(f))
        f["resolved"]["active"] = None
        self.assertNotIn("resolved-bypassed", ids(f))  # unknown -> skipped

    def test_resolved_bypassed_severity_and_wsl(self):
        sev = lambda f, i: next(x.severity for x in rules.evaluate(f) if x.id == i)
        f = helpers.fixture_facts("nm-overwrites")
        self.assertEqual(sev(f, "resolved-bypassed"), "error")
        f["resolved"]["active_source"] = "run-dir"
        self.assertEqual(sev(f, "resolved-bypassed"), "warn")
        f = helpers.variant("wsl-generated", resolved__active=True)
        self.assertNotIn("resolved-bypassed", ids(f))
        self.assertEqual(sev(f, "wsl-manages-dns"), "info")

    def test_stub_without_resolved(self):
        f = helpers.variant("ubuntu-resolved-stub", resolved__active=False)
        self.assertIn("stub-without-resolved", ids(f))
        self.assertEqual([x.severity for x in rules.evaluate(f)], ["error"])
        self.assertNotIn("stub-without-resolved", ids(helpers.variant("ubuntu-resolved-stub", resolved__active=None)))

    def test_nm_overwrites(self):
        f = helpers.fixture_facts("nm-overwrites")
        self.assertIn("nm-overwrites-resolv-conf", ids(f))
        f["networkmanager"]["dns"] = "default"
        self.assertIn("nm-overwrites-resolv-conf", ids(f))
        f["networkmanager"]["rc_manager"] = "unmanaged"
        self.assertNotIn("nm-overwrites-resolv-conf", ids(f))
        f["networkmanager"].update(rc_manager=None, running=False)
        self.assertNotIn("nm-overwrites-resolv-conf", ids(f))

    def test_multiple_writers(self):
        f = helpers.fixture_facts("nm-overwrites")
        self.assertNotIn("multiple-writers", ids(f))  # header + NM are the same writer
        f["resolv_conf"]["writer"] = "Tailscale"
        found = [x for x in rules.evaluate(f) if x.id == "multiple-writers"]
        self.assertEqual(sorted(found[0].facts["writers"]), ["NetworkManager", "Tailscale"])
        self.assertNotIn("multiple-writers", ids(helpers.fixture_facts("ubuntu-resolved-stub")))

    def test_vpn_dns_unused(self):
        f = helpers.fixture_facts("tailscale-split")
        self.assertNotIn("vpn-dns-unused", ids(f))
        ts = f["resolved"]["links"][1]
        ts["dns"], ts["domains"] = [], []
        self.assertIn("vpn-dns-unused", ids(f))
        f["resolved"]["links"].pop()  # link absent from resolved entirely
        self.assertIn("vpn-dns-unused", ids(f))
        f["resolved"]["status_available"] = False  # unknown -> skip
        self.assertNotIn("vpn-dns-unused", ids(f))

    def test_vpn_no_routing_domain(self):
        f = helpers.fixture_facts("wireguard-catchall")
        wg = f["resolved"]["links"][1]
        wg["domains"] = []
        self.assertIn("vpn-dns-no-routing-domain", ids(f))
        wg["domains"] = ["~corp.example.test"]
        self.assertNotIn("vpn-dns-no-routing-domain", ids(f))
        self.assertNotIn("vpn-dns-no-routing-domain", ids(helpers.fixture_facts("wireguard-catchall")))  # ~.

    def test_vpn_catchall_info_and_leak(self):
        f = helpers.fixture_facts("wireguard-catchall")
        found = {x.id: x for x in rules.evaluate(f)}
        self.assertEqual(found["vpn-all-dns"].severity, "info")
        self.assertEqual(found["vpn-all-dns"].facts["exceptions"], ["example.test (eth0)"])
        self.assertNotIn("possible-dns-leak", found)  # DefaultRoute=yes on eth0 alone is no leak
        f["resolved"]["links"][0]["domains"] = ["~."]
        found = {x.id: x for x in rules.evaluate(f)}
        self.assertEqual(found["possible-dns-leak"].severity, "warn")
        self.assertEqual(found["possible-dns-leak"].facts["other_links"], ["eth0"])
        f["resolved"]["links"][0]["domains"] = []
        f["resolved"]["global"].update(dns=["203.0.113.1"], domains=["~."])
        self.assertIn("possible-dns-leak", ids(f))

    def test_global_servers_count_as_default_route(self):
        f = helpers.fixture_facts("wireguard-catchall")
        eth, wg = f["resolved"]["links"]
        eth["default_route"], wg["domains"] = False, []
        self.assertNotIn("vpn-dns-no-routing-domain", ids(f))
        f["resolved"]["global"]["dns"] = ["203.0.113.1"]
        self.assertIn("vpn-dns-no-routing-domain", ids(f))

    def test_resolv_limits(self):
        f = helpers.fixture_facts("plain-static")
        self.assertEqual(ids(f), {"too-many-nameservers"})
        f["resolv_conf"]["nameservers"] = f["resolv_conf"]["nameservers"][:3]
        self.assertEqual(ids(f), set())
        f["resolv_conf"]["search"] = ["d%d.example.test" % i for i in range(7)]
        self.assertEqual(ids(f), {"search-list-limits"})
        f["resolv_conf"]["search"] = ["x" * 60 + ".example.test"] * 4
        self.assertEqual(ids(f), {"search-list-limits"})

    def test_wsl_overwrite(self):
        f = helpers.variant("wsl-generated", resolv_conf__writer=None)
        self.assertIn("wsl-overwrite", ids(f))
        f["wsl"]["generate_resolv_conf"] = False
        self.assertNotIn("wsl-overwrite", ids(f))
        self.assertNotIn("wsl-overwrite", ids(helpers.fixture_facts("wsl-generated")))

    def test_stale_nm_header(self):
        f = helpers.variant("wsl-generated", resolv_conf__writer="NetworkManager")
        self.assertIn("stale-nm-header", ids(f))
        f["networkmanager"]["running"] = None
        self.assertNotIn("stale-nm-header", ids(f))

    def test_findings_sorted_and_have_fix_or_info(self):
        f = helpers.fixture_facts("wireguard-catchall")
        f["resolved"]["links"][0]["domains"] = ["~."]
        self.assertEqual([x.severity for x in rules.evaluate(f)], ["warn", "info"])
        for n in helpers.NAMES:
            for x in rules.evaluate(helpers.fixture_facts(n)):
                self.assertTrue(x.explanation and x.title)
                if x.severity != "info":
                    self.assertTrue(x.fix, x.id)

    def test_owner_mode(self):
        self.assertEqual(rules.owner_mode(helpers.fixture_facts("ubuntu-resolved-stub")), ("systemd-resolved", "stub"))
        self.assertEqual(rules.owner_mode(helpers.fixture_facts("plain-static")), (None, "manual"))
        self.assertEqual(rules.owner_mode(helpers.fixture_facts("wsl-generated")), ("WSL", "direct"))

    def test_no_facts_no_findings(self):
        self.assertEqual(rules.evaluate({}), [])


if __name__ == "__main__":
    unittest.main()
