#!/usr/bin/env python3
"""System test: resolvwho against a real NetworkManager.

Run on a throwaway VM with systemd-resolved: sudo python3 tests/system/networkmanager.py
NetworkManager must already be restricted to nmtest0 by UNMANAGED (see the CI workflow),
so that it never touches the VM's real interfaces.
"""
import json
import os
import signal
import subprocess
import sys
import time
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RESOLV = "/etc/resolv.conf"
UNMANAGED = "/etc/NetworkManager/conf.d/99-resolvwho-unmanaged.conf"
DNS_CONF = "/etc/NetworkManager/conf.d/99-zz-resolvwho-dns.conf"
IFACE = "nmtest0"
CONNECTION = "resolvwho-test"
SERVER = "192.0.2.53"
MARKER = "# seed-marker"

failures = []


def run(*args, check=True, timeout=30, env=None):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                       env=env or dict(os.environ, LC_ALL="C"))
    if check and p.returncode:
        raise RuntimeError("%s: exit %d: %s" % (" ".join(args), p.returncode, (p.stderr or p.stdout).strip()))
    return p


def resolvwho(*args):
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"), PYTHONDONTWRITEBYTECODE="1", LC_ALL="C")
    p = run(sys.executable, "-m", "resolvwho", *args, check=False, env=env)
    # `status` exits 1 when it reports warnings or errors.
    if p.returncode not in (0, 1):
        raise RuntimeError("resolvwho %s: exit %d: %s" % (" ".join(args), p.returncode, p.stderr.strip()))
    return json.loads(p.stdout)


def read_resolv():
    try:
        with open(RESOLV) as f:
            return f.read()
    except OSError as e:
        return "(unreadable: %s)" % e


def diagnostics():
    print("----- diagnostics -----")
    for cmd in (["nmcli", "general"], ["nmcli", "device"], ["nmcli", "connection", "show", "--active"],
                ["NetworkManager", "--print-config"], ["ls", "-l", RESOLV],
                ["systemctl", "status", "NetworkManager", "--no-pager"],
                ["journalctl", "-u", "NetworkManager", "-n", "50", "--no-pager"]):
        try:
            p = run(*cmd, check=False)
            print("$ %s\n%s%s" % (" ".join(cmd), p.stdout, p.stderr))
        except (OSError, subprocess.SubprocessError) as e:
            print("$ %s: %s" % (" ".join(cmd), e))
    print("%s:\n%s" % (RESOLV, read_resolv()))
    try:
        print(json.dumps(resolvwho("status", "--json"), indent=2))
    except Exception as e:
        print("resolvwho status failed: %s" % e)
    print("----- end diagnostics -----", flush=True)


def report(ok, label, expected, actual):
    print("%s [%s]: expected %s, actual %s" % ("PASS" if ok else "FAIL", label, expected, actual), flush=True)
    if not ok:
        failures.append(label)
        diagnostics()


def restart_nm(dns_config):
    with open(DNS_CONF, "w") as f:
        f.write("[main]\n" + dns_config)
    os.chmod(DNS_CONF, 0o644)
    run("systemctl", "reset-failed", "NetworkManager", check=False)
    run("systemctl", "restart", "NetworkManager", timeout=60)
    run("nm-online", "--wait-for-startup", "--quiet", "--timeout=30", check=False, timeout=40)
    run("nmcli", "general", "status")


def check_unmanaged():
    """Abort if NetworkManager manages the interface that carries the default route."""
    words = run("ip", "route", "show", "default").stdout.split()
    real = words[words.index("dev") + 1]
    states = dict(line.split(":", 1) for line in
                  run("nmcli", "-t", "-f", "DEVICE,STATE", "device").stdout.splitlines() if ":" in line)
    if states.get(real) != "unmanaged":
        raise RuntimeError("NetworkManager does not leave %s unmanaged: %s" % (real, states.get(real)))


def scenario_resolved():
    if os.path.lexists(RESOLV):
        os.unlink(RESOLV)
    os.symlink("../run/systemd/resolve/stub-resolv.conf", RESOLV)
    restart_nm("dns=systemd-resolved\n")
    check_unmanaged()
    running = resolvwho("snapshot")["networkmanager"]["running"]
    report(running is True, "dns=systemd-resolved", "networkmanager.running true", running)
    ids = [x["id"] for x in resolvwho("status", "--json")["findings"]]
    report("nm-overwrites-resolv-conf" not in ids, "dns=systemd-resolved",
           "no nm-overwrites-resolv-conf", ids)


def scenario_default():
    # Unlink first: writing through the symlink would clobber resolved's file.
    os.unlink(RESOLV)
    with open(RESOLV, "w") as f:
        f.write(MARKER + "\nnameserver 198.51.100.53\n")
    os.chmod(RESOLV, 0o644)
    # rc-manager=symlink writes a regular file in place, whatever the distribution's default is.
    restart_nm("dns=default\nrc-manager=symlink\n")
    check_unmanaged()
    # `save no` keeps the connection in memory only.
    p = run("nmcli", "connection", "add", "save", "no", "type", "dummy", "con-name", CONNECTION,
            "ifname", IFACE, "ipv4.method", "manual", "ipv4.addresses", "192.0.2.10/24",
            "ipv4.dns", SERVER, "ipv4.never-default", "yes", "ipv6.method", "disabled", check=False)
    if p.returncode:
        raise RuntimeError("cannot create the dummy connection: " + p.stderr.strip())
    run("nmcli", "--wait", "20", "connection", "up", CONNECTION)
    end = time.monotonic() + 15
    while SERVER not in read_resolv() and time.monotonic() < end:
        time.sleep(0.25)
    text = read_resolv()
    wrote = (MARKER not in text and "NetworkManager" in text and SERVER in text
             and not os.path.islink(RESOLV))
    report(wrote, "dns=default", "NetworkManager writes resolv.conf with " + SERVER, repr(text))
    status = resolvwho("status", "--json")
    ids = [x["id"] for x in status["findings"]]
    report(status["owner"] == "NetworkManager", "dns=default", "writer NetworkManager", status["owner"])
    report("nm-overwrites-resolv-conf" in ids, "dns=default", "nm-overwrites-resolv-conf", ids)


def cleanup(saved):
    def restore_resolv():
        kind, value = saved
        if os.path.lexists(RESOLV):
            os.unlink(RESOLV)
        if kind == "link":
            os.symlink(value, RESOLV)
        else:
            with open(RESOLV, "w") as f:
                f.write(value)
            os.chmod(RESOLV, 0o644)

    def remove_conf():
        for path in (DNS_CONF, UNMANAGED):
            if os.path.exists(path):
                os.unlink(path)

    for step in (lambda: run("nmcli", "connection", "delete", CONNECTION, check=False),
                 lambda: run("systemctl", "stop", "NetworkManager"),
                 lambda: run("ip", "link", "del", IFACE, check=False),
                 remove_conf,
                 restore_resolv,
                 lambda: run("systemctl", "restart", "systemd-resolved")):
        try:
            step()
        except Exception as e:
            print("FAIL [cleanup]: %s" % e, flush=True)
            failures.append("cleanup")


def main():
    if os.geteuid() != 0:
        print("run as root", file=sys.stderr)
        return 2
    if not os.path.exists(UNMANAGED):
        print("refusing to run without " + UNMANAGED, file=sys.stderr)
        return 2
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    saved = ("link", os.readlink(RESOLV)) if os.path.islink(RESOLV) else ("file", read_resolv())
    try:
        for scenario in (scenario_resolved, scenario_default):
            try:
                scenario()
            except Exception as e:
                traceback.print_exc()
                report(False, scenario.__name__, "scenario to run", e)
    finally:
        cleanup(saved)
    print("\n%d failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
