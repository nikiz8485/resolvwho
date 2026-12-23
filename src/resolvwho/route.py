"""Domain -> link/server, from Facts only. Plus a tiny DNS client for --query."""
import ipaddress
import random
import socket
import struct
import time

from . import rules


def _match_len(domain, dom):
    """Number of labels matched, 0 for a catch-all, -1 for no match."""
    d = dom.lstrip("~").rstrip(".").lower()
    if d == "":
        return 0
    if domain == d or domain.endswith("." + d):
        return d.count(".") + 1
    return -1


def explain(f, domain):
    domain = domain.strip().rstrip(".").lower()
    res = {"domain": domain, "via": "unknown", "reason": "", "matched": [], "targets": [], "notes": []}
    r = rules.rc(f)
    links = rules.resolved_links(f)
    active = rules.resolved_active(f)
    owned = rules.resolved_owned(f)
    use_resolved = bool(links is not None and owned and active is not False)
    if use_resolved:
        res["via"] = "systemd-resolved"
        _resolved_route(f, links, domain, res)
    elif r and r.get("nameservers"):
        res["via"] = "resolv.conf"
        ns = r["nameservers"]
        res["reason"] = "resolv.conf direct -> nameserver %s" % ns[0]
        res["targets"] = [{"link": None, "servers": ns[:3]}]
        res["notes"].append("The libc resolver tries nameservers in order and uses at most the first 3; "
                            "it moves on only after a timeout.")
        if len(ns) > 3:
            res["notes"].append("Ignored (beyond 3): " + ", ".join(ns[3:]))
        if active:
            res["notes"].append("systemd-resolved is running but bypassed by /etc/resolv.conf; "
                                "its per-link routing does not apply.")
        if rules.STUB in ns and active is False:
            res["notes"].append("%s is the resolved stub, but resolved is not running; lookups will fail." % rules.STUB)
        if r.get("search") and "." not in domain:
            res["notes"].append("Single-label name: search domains are appended: " + ", ".join(r["search"]))
    else:
        res["reason"] = "not enough facts (no resolv.conf nameservers and no resolved status)"
    return res


def _scope_match(scope, domain):
    """How well a scope fits, like dns_scope_good_domain() in systemd: (level, hits).

    Level is the number of matching labels (0 for `~.`), -1 if the scope is only a default
    route, None if it is not used. Any domain match, including `~.`, beats a default route.
    """
    if not rules.link_servers(scope):
        return None, []
    found = [(_match_len(domain, d), d) for d in scope.get("domains") or []]
    if "." not in domain:
        # A link with a real search domain is preferred for single-label names.
        search = [d for _, d in found if not d.startswith("~") and d != "."]
        if search:
            return 1, [(1, search[0])]
    best = max((n for n, _ in found), default=-1)
    if best >= 0:
        return best, [(n, d) for n, d in found if n == best]
    if domain == "local" or domain.endswith(".local"):
        return None, []  # left to mDNS unless a domain matches explicitly
    return (-1 if scope.get("default_route") else None), []


def _resolved_route(f, links, domain, res):
    scopes = list(links)
    g = rules.global_scope(f)
    if g:
        scopes.append(g)
    fits = [(l, *_scope_match(l, domain)) for l in scopes]
    levels = [n for _, n, _ in fits if n is not None]
    best = max(levels, default=None)
    chosen = [(l, hits) for l, n, hits in fits if n is not None and n == best]
    res["targets"] = [{"link": l["name"], "servers": rules.link_servers(l)} for l, _ in chosen]
    res["matched"] = [{"link": l["name"], "domain": d, "labels": n,
                       "kind": "routing" if d.startswith("~") else "search"}
                      for l, hits in chosen for n, d in hits]
    names = ", ".join(sorted(l["name"] for l, _ in chosen))
    if best is None:
        res["reason"] = "no domain matches and no link has DefaultRoute"
        if any(rules.link_servers(l) for l in scopes):
            res["notes"].append("No DNS server is responsible for this name, so unicast lookups fail.")
        else:
            res["notes"].append("No server configured; resolved would use its FallbackDNS list if any.")
    elif best > 0:
        res["reason"] = "longest matching domain: %s on %s" % (res["matched"][0]["domain"], names)
    elif best == 0:
        res["reason"] = "only the `~.` catch-all matches: %s; links that merely have DefaultRoute are not asked" % names
    else:
        res["reason"] = "no domain matches; using links with DefaultRoute" + (
            " and the global servers" if g and any(l is g for l, _ in chosen) else "")
    if len(chosen) > 1:
        res["notes"].append("resolved queries all of these links in parallel and uses the first usable answer.")
    if any(len(t["servers"]) > 1 for t in res["targets"]):
        res["notes"].append("Per link only the current server is asked; the others are used after a failure.")
    if "." not in domain:
        res["notes"].append("Single-label name: search domains are appended, LLMNR/mDNS may answer instead.")
    if domain == "local" or domain.endswith(".local"):
        res["notes"].append(".local names are usually handled by mDNS, not unicast DNS.")


# ---- minimal DNS client ---------------------------------------------------------------

def build_query(name, txid=None, qtype=1):
    txid = random.randrange(65536) if txid is None else txid
    out = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    for label in name.rstrip(".").split("."):
        b = label.encode("idna")
        if not 0 < len(b) < 64:
            raise ValueError("bad label in %r" % name)
        out += bytes([len(b)]) + b
    return out + b"\x00" + struct.pack(">HH", qtype, 1)


def _skip_name(data, pos):
    while True:
        n = data[pos]
        if n == 0:
            return pos + 1
        if n & 0xC0 == 0xC0:
            return pos + 2
        pos += 1 + n


def parse_response(data):
    """Return {"id", "rcode", "answers": [ip, ...]}; raises ValueError on garbage."""
    try:
        txid, flags, qd, an, _, _ = struct.unpack(">HHHHHH", data[:12])
        pos = 12
        for _ in range(qd):
            pos = _skip_name(data, pos) + 4
        answers = []
        for _ in range(an):
            pos = _skip_name(data, pos)
            typ, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            rd = data[pos:pos + rdlen]
            pos += rdlen
            if typ == 1 and rdlen == 4 or typ == 28 and rdlen == 16:
                answers.append(str(ipaddress.ip_address(rd)))
        return {"id": txid, "rcode": flags & 0xF, "answers": answers}
    except (struct.error, IndexError) as e:
        raise ValueError("malformed DNS response") from e


def server_addr(s):
    """'192.0.2.1#name', '192.0.2.1:53', '[2001:db8::1]:53', 'fe80::1%eth0' -> (host, port)."""
    s = s.split("#", 1)[0]
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else 53
    if s.count(":") == 1:
        host, port = s.split(":")
        return host, int(port)
    return s, 53


def query_server(server, name, timeout=2.0):
    res = {"server": server, "ok": False}
    try:
        host, port = server_addr(server)
        fam, _, _, _, addr = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
        txid = random.randrange(65536)
        t0 = time.monotonic()
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(build_query(name, txid), addr)
            while True:
                data, _ = s.recvfrom(4096)
                p = parse_response(data)
                if p["id"] == txid:
                    break
        res.update(ok=p["rcode"] == 0, rcode=p["rcode"], answers=p["answers"],
                   ms=round((time.monotonic() - t0) * 1000))
    except (OSError, ValueError) as e:
        res["error"] = "timeout" if isinstance(e, socket.timeout) else str(e)
    return res


def run_queries(result, timeout=2.0):
    result["queries"] = [dict(query_server(s, result["domain"], timeout), link=t["link"])
                         for t in result["targets"] for s in t["servers"]]
