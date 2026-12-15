"""Text and JSON rendering."""
import json

from . import rules

LABEL = {"error": "ERROR", "warn": "WARN", "info": "INFO"}


def analysis(f):
    owner, mode = rules.owner_mode(f)
    return {"owner": owner, "mode": mode, "findings": rules.evaluate(f)}


def status_dict(f):
    a = analysis(f)
    return {"owner": a["owner"], "mode": a["mode"],
            "resolv_conf": f.get("resolv_conf"),
            "links": (f.get("resolved") or {}).get("links"),
            "findings": [x.to_dict() for x in a["findings"]],
            "notes": f.get("notes") or []}


def _yn(v):
    return "?" if v is None else ("yes" if v else "no")


def _tri(v, yes="running", no="not running"):
    return "unknown" if v is None else (yes if v else no)


def render_status(f):
    a = analysis(f)
    r = rules.rc(f)
    L = ["DNS owner"]
    if r is None:
        L.append("  /etc/resolv.conf: missing or unreadable")
    else:
        kind = "symlink -> %s" % r["target"] if r.get("is_symlink") else "regular file"
        L.append("  resolv.conf   : %s" % kind)
        L.append("  written by    : %s" % (a["owner"] or "unknown (no marker; manual edit?)"))
        L.append("  mode          : %s" % a["mode"])
        L.append("  nameservers   : %s" % (", ".join(r.get("nameservers") or []) or "-"))
        if r.get("search"):
            L.append("  search        : %s" % " ".join(r["search"]))
    nm = f.get("networkmanager") or {}
    ts = f.get("tailscale")
    L.append("  systemd-resolved: %s" % _tri(rules.resolved_active(f), "active", "inactive"))
    L.append("  NetworkManager  : %s (dns=%s, rc-manager=%s)" % (
        _tri(nm.get("running")), nm.get("dns") or "unset", nm.get("rc_manager") or "unset"))
    if ts:
        L.append("  Tailscale       : %s, MagicDNS suffix %s" % (ts.get("backend_state"), ts.get("magicdns_suffix") or "-"))
    ls = f.get("listeners")
    if ls:
        L.append("  port 53 listeners: " + ", ".join("%s(%s)" % (x["addr"], x["process"] or "?") for x in ls))
    links = rules.resolved_links(f)
    if links:
        L += ["", "Links (systemd-resolved)"]
        rows = [("LINK", "DNS SERVERS", "DOMAINS", "DEFAULT")]
        for l in links:
            rows.append((l["name"], " ".join(l["dns"]) or "-", " ".join(l["domains"]) or "-", _yn(l["default_route"])))
        w = [max(len(row[i]) for row in rows) for i in range(4)]
        L += ["  " + "  ".join(c.ljust(w[i]) for i, c in enumerate(row)).rstrip() for row in rows]
    fs = a["findings"]
    n = lambda s: sum(1 for x in fs if x.severity == s)
    L += ["", "Findings: %d error, %d warn, %d info" % (n("error"), n("warn"), n("info"))]
    for x in fs:
        L += ["", "[%s] %s: %s" % (LABEL[x.severity], x.id, x.title), "  " + x.explanation]
        if x.fix:
            L.append("  fix:")
            L += ["    " + c for c in x.fix]
    if f.get("notes"):
        L += ["", "Notes"] + ["  - " + x for x in f["notes"]]
    return "\n".join(L)


def render_route(res):
    L = ["Domain : %s" % res["domain"], "Path   : %s" % res["via"], "Why    : %s" % res["reason"]]
    for m in res["matched"]:
        L.append("Match  : %s on %s (%s domain)" % (m["domain"], m["link"], m["kind"]))
    if res["targets"]:
        L.append("Servers:")
        for t in res["targets"]:
            L.append("  %-12s %s" % (t["link"] or "-", ", ".join(t["servers"])))
    for note in res["notes"]:
        L.append("Note   : " + note)
    if "queries" in res:
        L.append("Query  : A %s" % res["domain"])
        for q in res["queries"]:
            if q.get("error"):
                L.append("  %-28s no answer (%s)" % (q["server"], q["error"]))
            else:
                L.append("  %-28s rcode=%d %s (%d ms)" % (q["server"], q["rcode"], ", ".join(q["answers"]) or "no A records", q["ms"]))
    return "\n".join(L)


def dumps(obj):
    return json.dumps(obj, indent=2, sort_keys=False)
