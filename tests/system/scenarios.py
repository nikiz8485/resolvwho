#!/usr/bin/env python3
"""System test: compare resolvwho's predictions with what systemd-resolved really does.

Run on a throwaway Linux VM with systemd: sudo python3 tests/system/scenarios.py
It changes the host's DNS setup and restores it on exit.
"""
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.dont_write_bytecode = True

from resolvwho.route import query_server  # noqa: E402  (only used to wait for dnsmasq)

# link -> (netns, host address, server address, A record the server returns)
LINKS = {
    "wg0": ("rw-vpn", "192.0.2.1", "192.0.2.53", "10.0.1.1"),
    "phys0": ("rw-phys", "198.51.100.1", "198.51.100.53", "10.0.2.1"),
    "glob0": ("rw-glob", "203.0.113.1", "203.0.113.53", "10.0.3.1"),
}
VPN, PHYS, GLOB = (LINKS[n][2] for n in ("wg0", "phys0", "glob0"))
NAMES = {VPN: "vpn", PHYS: "phys", GLOB: "glob"}
RESOLV = "/etc/resolv.conf"
STUB_FILE = "/run/systemd/resolve/stub-resolv.conf"
DROPIN = "/run/systemd/resolved.conf.d/zz-resolvwho-test.conf"
NETWORKD_DROPIN = "zz-resolvwho-test.conf"

# name, global settings (DNS, Domains), links {name: (domains, default_route)}, suffixes to query
ROUTING = [
    ("a specific", ("", ""), {"wg0": (["~vpn.test"], "no"), "phys0": ([], "yes")},
     ["vpn.test", "other.test"]),
    ("b catchall", ("", ""), {"wg0": (["~."], None), "phys0": ([], "yes")}, ["other.test"]),
    ("c both-default (control)", ("", ""), {"wg0": ([], "yes"), "phys0": ([], "yes")}, ["other.test"]),
    ("d catchall-plus-specific", ("", ""), {"wg0": (["~."], None), "phys0": (["corp.test"], "yes")},
     ["corp.test", "other.test"]),
    ("e vpn-no-domain", ("", ""), {"wg0": ([], "no"), "phys0": ([], "yes")}, ["other.test"]),
    ("f global-dns", (GLOB, ""), {"phys0": ([], "yes")}, ["other.test"]),
    ("g global-dns-only", (GLOB, ""), {"phys0": ([], "no")}, ["other.test"]),
    ("h global-domains", (GLOB, "~glob.test"), {"phys0": ([], "yes")}, ["glob.test", "other.test"]),
    ("i global-with-catchall", (GLOB, ""), {"wg0": (["~."], None)}, ["other.test"]),
    ("j two-catchalls", ("", ""), {"wg0": (["~."], None), "phys0": (["~."], None)}, ["other.test"]),
    ("k local-name", ("", ""), {"phys0": ([], "yes")}, ["local"]),
    ("l nobody-responsible", ("", ""), {"phys0": ([], "no")}, ["other.test"]),
]
# Findings about VPN leaks expected in a routing scenario: (present, absent)
LEAKS = {"b catchall": (["vpn-all-dns"], ["possible-dns-leak"]),
         "j two-catchalls": (["vpn-all-dns", "possible-dns-leak"], [])}

failures = []
processes = []
logs = {}


class HarnessError(Exception):
    pass


def run(*args, check=True, timeout=15, env=None):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                           env=env or dict(os.environ, LC_ALL="C"))
    except subprocess.TimeoutExpired:
        if check:
            raise HarnessError("timeout: " + " ".join(args))
        return subprocess.CompletedProcess(args, 124, "", "timeout")
    if check and p.returncode:
        raise HarnessError("%s: exit %d: %s" % (" ".join(args), p.returncode, (p.stderr or p.stdout).strip()))
    return p


def wait_for(what, predicate, timeout=20):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.25)
    raise HarnessError("timed out waiting for " + what)


def resolvwho(*args):
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"), PYTHONDONTWRITEBYTECODE="1", LC_ALL="C")
    p = run(sys.executable, "-m", "resolvwho", *args, check=False, env=env, timeout=30)
    # `status` exits 1 when it reports warnings or errors.
    if p.returncode not in (0, 1):
        raise HarnessError("resolvwho %s: exit %d: %s" % (" ".join(args), p.returncode, p.stderr.strip()))
    return json.loads(p.stdout)


def report(ok, label, expected, actual, diagnostics=None, kind="FAIL"):
    print("%s %s: expected %s, actual %s" % ("PASS" if ok else kind, label, expected, actual), flush=True)
    if not ok:
        failures.append("%s %s" % (kind, label))
        if diagnostics:
            diagnostics()


def dump(title, text):
    print("----- %s -----\n%s\n----- end %s -----" % (title, str(text).rstrip(), title), flush=True)


# ---- test network -----------------------------------------------------------------------

def setup_network(tmp):
    for link, (ns, host, server, answer) in LINKS.items():
        run("ip", "netns", "add", ns)
        run("ip", "link", "add", link, "type", "veth", "peer", "name", link + "p")
        run("ip", "link", "set", link + "p", "netns", ns)
        run("ip", "addr", "add", host + "/24", "dev", link)
        run("ip", "link", "set", link, "up")
        run("ip", "-n", ns, "addr", "add", server + "/24", "dev", link + "p")
        run("ip", "-n", ns, "link", "set", "lo", "up")
        run("ip", "-n", ns, "link", "set", link + "p", "up")
        # /var/log/dnsmasq*.log is also writable under Ubuntu's AppArmor profile.
        logs[server] = "/var/log/dnsmasq-resolvwho-%s.log" % link
        if os.path.exists(logs[server]):
            os.unlink(logs[server])
        with open(os.path.join(tmp, link + ".err"), "w") as err:
            processes.append(subprocess.Popen(
                ["ip", "netns", "exec", ns, "dnsmasq", "--no-daemon", "--conf-file=/dev/null",
                 "--user=root", "--no-resolv", "--no-hosts", "--bind-interfaces",
                 "--listen-address=" + server, "--log-queries", "--log-facility=" + logs[server],
                 "--address=/#/" + answer, "--address=/test/" + answer],
                stdout=subprocess.DEVNULL, stderr=err))
    for link, (_, _, server, answer) in LINKS.items():
        try:
            wait_for("dnsmasq on " + server,
                     lambda: query_server(server, "ready.test", 0.5).get("answers") == [answer], 10)
        except HarnessError:
            with open(os.path.join(tmp, link + ".err")) as f:
                dump("dnsmasq stderr " + link, f.read())
            raise


# ---- systemd-resolved -------------------------------------------------------------------

def parse_link_values(text):
    """Parse `resolvectl dns|domain|default-route` output into {link: [values]}."""
    out, cur = {}, None
    for line in text.splitlines():
        m = re.match(r"^Link \d+ \((.+?)\):(.*)$", line)
        if m:
            cur = m.group(1).split("@")[0]
            out[cur] = m.group(2).split()
        elif cur and line[:1].isspace():
            out[cur].extend(line.split())
        else:
            cur = None
    return out


def foreign_dns_links():
    values = parse_link_values(run("resolvectl", "dns").stdout)
    return {k: v for k, v in values.items() if v and k not in LINKS and k != "lo"}


class Foreign:
    """Takes the DNS configuration of the VM's real interfaces out of the picture."""

    def __init__(self):
        self.saved = {}      # link -> (dns, domains, default_route), changed with resolvectl
        self.networkd = {}   # link -> drop-in path, for links managed by systemd-networkd

    def neutralize(self):
        domains = parse_link_values(run("resolvectl", "domain").stdout)
        routes = parse_link_values(run("resolvectl", "default-route").stdout)
        for link, dns in foreign_dns_links().items():
            print("neutralizing DNS of %s (was %s)" % (link, " ".join(dns)))
            p = run("resolvectl", "dns", link, "", check=False)
            if p.returncode == 0:
                self.saved[link] = (dns, domains.get(link, []), routes.get(link, []))
                run("resolvectl", "domain", link, "")
                run("resolvectl", "default-route", link, "no")
                try:
                    wait_for(link + " to lose its DNS servers", lambda: link not in foreign_dns_links(), 3)
                except HarnessError:
                    # DHCP-provided servers can survive the runtime override.
                    run("resolvectl", "revert", link, check=False)
                    del self.saved[link]
                    self.neutralize_networkd(link)
            elif "managed" in p.stderr:
                self.neutralize_networkd(link)
            else:
                raise HarnessError("cannot clear DNS of %s: %s" % (link, p.stderr.strip()))
        wait_for("real interfaces to lose their DNS servers", lambda: not foreign_dns_links())

    def neutralize_networkd(self, link):
        """resolvectl refuses links managed by networkd, so override their .network file."""
        status = run("networkctl", "status", link, "--no-pager").stdout
        m = re.search(r"Network File: (\S+\.network)", status)
        if not m:
            raise HarnessError("no .network file for managed link " + link)
        directory = "/run/systemd/network/%s.d" % os.path.basename(m.group(1))
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, NETWORKD_DROPIN)
        self.networkd[link] = path
        with open(path, "w") as f:
            f.write("[Network]\nDNS=\nDomains=\nDNSDefaultRoute=no\n"
                    "[DHCPv4]\nUseDNS=no\nUseDomains=no\n"
                    "[DHCPv6]\nUseDNS=no\n"
                    "[IPv6AcceptRA]\nUseDNS=no\nUseDomains=no\n")
        os.chmod(path, 0o644)
        self.reconfigure(link)

    @staticmethod
    def reconfigure(link):
        run("networkctl", "reload", timeout=30)
        run("networkctl", "reconfigure", link, timeout=30)
        wait_for(link + " to get its default route back",
                 lambda: link in run("ip", "route", "show", "default").stdout, 30)

    def restore(self):
        for link, (dns, domains, route) in self.saved.items():
            run("resolvectl", "revert", link, check=False)
            run("resolvectl", "dns", link, *dns, check=False)
            if domains:
                run("resolvectl", "domain", link, *domains, check=False)
            if route:
                run("resolvectl", "default-route", link, route[0], check=False)
        for link, path in self.networkd.items():
            if os.path.exists(path):
                os.unlink(path)
            self.reconfigure(link)


def restart_resolved():
    run("systemctl", "reset-failed", "systemd-resolved", check=False)
    run("systemctl", "restart", "systemd-resolved", timeout=30)
    wait_for("systemd-resolved", lambda: run("resolvectl", "status", check=False, timeout=5).returncode == 0)


def write_dropin(dns, domains):
    os.makedirs(os.path.dirname(DROPIN), exist_ok=True)
    # The empty assignments reset lists set in other configuration files.
    text = "[Resolve]\nDNS=\nDomains=\nFallbackDNS=\n"
    if dns:
        text += "DNS=%s\n" % dns
    if domains:
        text += "Domains=%s\n" % domains
    text += "DNSSEC=no\nLLMNR=no\nMulticastDNS=no\nDNSOverTLS=no\n"
    with open(DROPIN, "w") as f:
        f.write(text)
    os.chmod(DROPIN, 0o644)
    restart_resolved()


def resolvectl_set(*args):
    """Retry: a new link counts as managed until networkd has looked at it."""
    end = time.monotonic() + 5
    while True:
        p = run("resolvectl", *args, check=False)
        if p.returncode == 0:
            return
        if time.monotonic() > end:
            raise HarnessError("resolvectl %s: %s" % (" ".join(args), p.stderr.strip()))
        time.sleep(0.25)


def configure_links(config):
    for link in LINKS:
        resolvectl_set("revert", link)
        for cmd in ("dnssec", "llmnr", "mdns", "dnsovertls"):
            resolvectl_set(cmd, link, "no")
    for link, (domains, default_route) in config.items():
        resolvectl_set("dns", link, LINKS[link][2])
        if domains:
            resolvectl_set("domain", link, *domains)
        if default_route:
            resolvectl_set("default-route", link, default_route)
    run("resolvectl", "flush-caches")


# ---- routing scenarios ------------------------------------------------------------------

def log_lines(text, name):
    """Lines of a dnsmasq log that record an A query for exactly this name."""
    pattern = re.compile(r"query\[A\] %s from " % re.escape(name), re.IGNORECASE)
    return [line for line in text.splitlines() if pattern.search(line)]


def server_host(server):
    return server.split("#", 1)[0]


def show(servers):
    return "{%s}" % ", ".join("%s %s" % (NAMES.get(s, "?"), s) for s in sorted(servers))


def routing_check(scenario, suffix):
    name = "q%08x.%s" % (random.getrandbits(32), suffix)
    label = "[%s] %s" % (scenario, name)
    prediction = resolvwho("route", name, "--json")
    predicted = {server_host(s) for t in prediction["targets"] for s in t["servers"]}
    query = run("resolvectl", "query", "--legend=no", "-4", name, check=False, timeout=10)
    time.sleep(1)
    seen, lines = set(), []
    for server, path in logs.items():
        with open(path, errors="replace") as f:
            found = log_lines(f.read(), name)
        if found:
            seen.add(server)
            lines += ["%s: %s" % (NAMES[server], x) for x in found]

    def diagnostics():
        dump("resolvectl status", run("resolvectl", "status", check=False).stdout)
        dump("resolvectl query", query.stdout + query.stderr)
        dump("resolvwho route --json", json.dumps(prediction, indent=2))
        dump("dnsmasq log lines", "\n".join(lines) or "(none)")

    # Failures that say nothing about resolvwho's prediction are labelled HARNESS.
    if prediction["via"] != "systemd-resolved":
        report(False, label, "resolvwho path systemd-resolved", prediction["via"], diagnostics, "HARNESS")
    elif scenario.startswith("c ") and seen != {VPN, PHYS}:
        report(False, label + " test setup is broken", show({VPN, PHYS}), show(seen), diagnostics, "HARNESS")
    elif not seen and predicted:
        report(False, label + " no test server saw the query",
               "(resolvwho) " + show(predicted), show(seen), diagnostics, "HARNESS")
    else:
        report(predicted == seen, label, "(resolvwho) " + show(predicted), "(logs) " + show(seen), diagnostics)


def routing_scenarios():
    current = ("", "")
    for scenario, global_config, links, suffixes in ROUTING:
        try:
            if global_config != current:
                current = None
                write_dropin(*global_config)
                current = global_config
            if foreign_dns_links():
                raise HarnessError("real interfaces have DNS again: %s" % foreign_dns_links())
            configure_links(links)
            for suffix in suffixes:
                routing_check(scenario, suffix)
            if scenario in LEAKS:
                status_check(scenario, *LEAKS[scenario])
            if scenario.startswith("b "):  # real output, quoted in the README
                for args in (["status"], ["route", "www.example.org"]):
                    dump("resolvwho " + " ".join(args), run(
                        sys.executable, "-m", "resolvwho", *args, check=False,
                        env=dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"), LC_ALL="C")).stdout)
        except Exception as e:
            report(False, "[%s]" % scenario, "scenario to run", e, traceback.print_exc, "HARNESS")


# ---- status scenarios -------------------------------------------------------------------

def set_stub_symlink():
    if os.path.lexists(RESOLV):
        os.unlink(RESOLV)
    os.symlink("../run/systemd/resolve/stub-resolv.conf", RESOLV)


def set_regular_resolv_conf(text):
    # Unlink first: writing through the symlink would clobber resolved's file.
    if os.path.lexists(RESOLV):
        os.unlink(RESOLV)
    with open(RESOLV, "w") as f:
        f.write(text)
    os.chmod(RESOLV, 0o644)


def finding_ids(status):
    return sorted(x["id"] for x in status["findings"])


def status_check(label, present=(), absent=()):
    status = resolvwho("status", "--json")
    ids = finding_ids(status)
    ok = all(i in ids for i in present) and not any(i in ids for i in absent)

    def diagnostics():
        # No resolvectl here: it would D-Bus activate a stopped resolved.
        dump("systemctl status", run("systemctl", "status", "systemd-resolved", "--no-pager", check=False).stdout)
        dump("resolvwho status --json", json.dumps(status, indent=2))

    expected = ", ".join(["with " + i for i in present] + ["without " + i for i in absent])
    report(ok, "[%s]" % label, expected, ids, diagnostics)


def wireguard_check():
    run("ip", "link", "add", "wg9", "type", "wireguard")
    try:
        run("ip", "link", "set", "wg9", "up")
        facts = resolvwho("snapshot")
        found = [i for i in facts["interfaces"] if i["name"] == "wg9"]
        report(bool(found) and found[0]["vpn"] is True, "[wireguard snapshot]", "wg9 with vpn=true", found,
               lambda: dump("resolvwho snapshot", json.dumps(facts, indent=2)))
        status = resolvwho("status", "--json")
        named = [i for x in status["findings"] if x["id"] == "vpn-dns-unused" for i in x["facts"]["interfaces"]]
        report("wg9" in named, "[wireguard finding]", "vpn-dns-unused naming wg9", named,
               lambda: dump("resolvwho status --json", json.dumps(status, indent=2)))
    finally:
        run("ip", "link", "del", "wg9", check=False)


def stopped_resolved_check():
    listed = run("systemctl", "list-units", "--all", "--plain", "--no-legend", "systemd-resolved*.socket",
                 check=False).stdout
    units = [line.split()[0] for line in listed.splitlines() if line.strip()]
    run("systemctl", "stop", *units, "systemd-resolved", timeout=30)

    def state():
        return run("systemctl", "is-active", "systemd-resolved", check=False).stdout.strip()

    before = state()
    if before == "active" or not os.path.exists(RESOLV):
        raise HarnessError("need resolved stopped and a readable stub file (state %s)" % before)
    status_check("resolved stopped", present=["stub-without-resolved"])
    if state() == "active":
        raise HarnessError("systemd-resolved was reactivated during the check")


def status_scenarios():
    def normal():
        write_dropin("", "")
        configure_links({"phys0": ([], "yes")})
        set_stub_symlink()
        status_check("stub", absent=["resolved-bypassed", "stub-without-resolved"])

    def bypassed():
        set_regular_resolv_conf("nameserver %s\n" % VPN)
        try:
            status_check("regular resolv.conf", present=["resolved-bypassed"])
        finally:
            set_stub_symlink()

    # The stopped-resolved check stays last.
    for check in (normal, bypassed, wireguard_check, stopped_resolved_check):
        try:
            check()
        except Exception as e:
            report(False, "[%s]" % check.__name__, "check to run", e, traceback.print_exc, "HARNESS")


# ---- main -------------------------------------------------------------------------------

def cleanup(foreign, saved_resolv, tmp):
    def step(what, action):
        try:
            action()
        except Exception as e:
            print("HARNESS cleanup (%s): %s" % (what, e), flush=True)
            failures.append("HARNESS cleanup: " + what)

    def remove_network():
        run("ip", "link", "del", "wg9", check=False)
        for link, (ns, _, server, _) in LINKS.items():
            run("resolvectl", "revert", link, check=False)
            run("ip", "link", "del", link, check=False)
            run("ip", "netns", "del", ns, check=False)
            if server in logs and os.path.exists(logs[server]):
                os.unlink(logs[server])

    def stop_processes():
        for p in processes:
            p.terminate()
        for p in processes:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()

    def restore_resolv():
        kind, value = saved_resolv
        if kind == "link":
            if os.path.lexists(RESOLV):
                os.unlink(RESOLV)
            os.symlink(value, RESOLV)
        else:
            set_regular_resolv_conf(value)

    def remove_dropin():
        if os.path.exists(DROPIN):
            os.unlink(DROPIN)
        restart_resolved()

    step("resolv.conf", restore_resolv)
    step("resolved", remove_dropin)
    step("test network", remove_network)
    step("dnsmasq", stop_processes)
    step("real interfaces", foreign.restore)
    step("flush caches", lambda: run("resolvectl", "flush-caches"))
    step("name resolution", lambda: wait_for(
        "github.com to resolve",
        lambda: run("resolvectl", "query", "github.com", check=False, timeout=8).returncode == 0))
    shutil.rmtree(tmp, ignore_errors=True)


def main():
    if os.geteuid() != 0:
        print("run as root", file=sys.stderr)
        return 2
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    print(run("dnsmasq", "--version").stdout.splitlines()[0])
    if os.path.islink(RESOLV):
        saved_resolv = ("link", os.readlink(RESOLV))
    else:
        with open(RESOLV) as f:
            saved_resolv = ("file", f.read())
    tmp = tempfile.mkdtemp()
    foreign = Foreign()
    try:
        setup_network(tmp)
        set_stub_symlink()
        write_dropin("", "")
        foreign.neutralize()
        if not os.path.exists(STUB_FILE):
            raise HarnessError("no stub-resolv.conf")
        routing_scenarios()
        status_scenarios()
    except Exception as e:
        report(False, "[setup]", "test setup", e, traceback.print_exc, "HARNESS")
    finally:
        cleanup(foreign, saved_resolv, tmp)
    print("\n%d failure(s)" % len(failures))
    for f in failures:
        print("  " + f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
