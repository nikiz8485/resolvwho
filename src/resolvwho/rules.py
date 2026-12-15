"""Findings. Rules see only Facts; unknown (None) facts skip the rule."""
from dataclasses import asdict, dataclass, field

SEVERITIES = {"error": 0, "warn": 1, "info": 2}
STUB = "127.0.0.53"


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    explanation: str
    fix: list = field(default_factory=list)
    facts: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


# ---- helpers shared with route/report ---------------------------------------------------

def rc(f):
    r = f.get("resolv_conf") or {}
    return r if r.get("exists") else None


def resolved_active(f):
    return (f.get("resolved") or {}).get("active")


def resolved_links(f):
    r = f.get("resolved") or {}
    return r.get("links") if r.get("status_available") else None


def resolved_owned(f):
    """True if /etc/resolv.conf is resolved's (symlink to its files, or points at the stub)."""
    r = rc(f)
    if r is None:
        return None
    t = r.get("target") or ""
    if "systemd/resolve/stub-resolv.conf" in t or "systemd/resolve/resolv.conf" in t:
        return True
    return STUB in (r.get("nameservers") or [])


def link_servers(link):
    return link.get("dns") or []


def is_catchall(link):
    return "~." in (link.get("domains") or [])


def writers(f):
    """name -> reason, for every program that plausibly writes /etc/resolv.conf."""
    r, w = rc(f), {}
    if r is None:
        return w
    if r.get("writer"):
        w[r["writer"]] = "header comment of /etc/resolv.conf"
    nm = f.get("networkmanager") or {}
    if (nm.get("running") and nm.get("dns") in (None, "default", "dnsmasq")
            and nm.get("rc_manager") != "unmanaged" and not resolved_owned(f)):
        w.setdefault("NetworkManager", "running with dns=%s and resolv.conf is not resolved's" % (nm.get("dns") or "default"))
    if (f.get("resolvconf") or {}).get("active") and nm.get("rc_manager") != "resolvconf":
        w.setdefault("resolvconf", "/run/resolvconf exists")
    return w


def owner_mode(f):
    r = rc(f)
    if r is None:
        return None, None
    w = r.get("writer") or ("systemd-resolved" if resolved_owned(f) else None)
    if STUB in (r.get("nameservers") or []) or "stub-resolv.conf" in (r.get("target") or ""):
        mode = "stub"
    elif w:
        mode = "direct"
    else:
        mode = "manual"
    return w, mode


# ---- rules ------------------------------------------------------------------------------

def r_resolved_bypassed(f):
    r = rc(f)
    if r and resolved_active(f) and resolved_owned(f) is False:
        if r.get("writer") == "WSL":
            # WSL owns resolv.conf by design; pointing it at resolved would be overwritten or break WSL DNS.
            return Finding(
                "wsl-manages-dns", "info", "WSL writes resolv.conf, systemd-resolved is not used",
                "WSL generates /etc/resolv.conf, so per-link DNS configured in systemd-resolved is not "
                "consulted. This is the WSL default and usually fine. Only if you need resolved "
                "(split DNS inside WSL), disable the generated file first.",
                ["set generateResolvConf=false under [network] in /etc/wsl.conf, run 'wsl --shutdown' "
                 "from Windows, then: sudo ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf"],
                {"resolv_conf.writer": "WSL", "resolved.active": True})
        sure = (f.get("resolved") or {}).get("active_source") != "run-dir"
        return Finding(
            "resolved-bypassed", "error" if sure else "warn",
            "systemd-resolved is running but bypassed" if sure
            else "systemd-resolved seems to be running but bypassed (could not confirm via systemctl)",
            "/etc/resolv.conf is not resolved's file and does not point at %s, so applications "
            "query the listed nameservers directly. Per-link DNS and split-DNS routing "
            "configured in resolved are never consulted." % STUB,
            ["sudo ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf"],
            {"resolv_conf.target": r.get("target"), "resolv_conf.nameservers": r.get("nameservers"),
             "resolved.active": True})


def r_stub_without_resolved(f):
    r = rc(f)
    if r and STUB in (r.get("nameservers") or []) and resolved_active(f) is False:
        return Finding(
            "stub-without-resolved", "error", "resolv.conf points to the resolved stub but resolved is not running",
            "Nothing listens on %s, so every lookup that uses /etc/resolv.conf fails or times out." % STUB,
            ["sudo systemctl enable --now systemd-resolved",
             "# or replace /etc/resolv.conf with a file that lists real nameservers"],
            {"resolv_conf.nameservers": r.get("nameservers"), "resolved.active": False})


def r_nm_overwrites(f):
    r, nm = rc(f), f.get("networkmanager") or {}
    if (r and nm.get("running") and resolved_active(f) and resolved_owned(f) is False
            and nm.get("dns") in (None, "default") and nm.get("rc_manager") != "unmanaged"):
        return Finding(
            "nm-overwrites-resolv-conf", "error", "NetworkManager will overwrite resolv.conf",
            "NetworkManager has dns=%s while systemd-resolved is active and /etc/resolv.conf is "
            "not resolved's. NM rewrites resolv.conf on every connection change, undoing manual "
            "or Tailscale/VPN settings." % (nm.get("dns") or "default (unset)"),
            ["printf '[main]\\ndns=systemd-resolved\\n' | sudo tee /etc/NetworkManager/conf.d/10-dns.conf",
             "sudo ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf",
             "sudo systemctl reload NetworkManager"],
            {"networkmanager.dns": nm.get("dns"), "networkmanager.rc_manager": nm.get("rc_manager"),
             "resolved.active": True, "resolv_conf.target": r.get("target")})


def r_multiple_writers(f):
    w = writers(f)
    if len(w) > 1:
        return Finding(
            "multiple-writers", "warn", "More than one program writes resolv.conf: " + ", ".join(sorted(w)),
            "Whichever runs last wins, so DNS settings change after reconnects or reboots. "
            "Evidence: " + "; ".join("%s (%s)" % (k, v) for k, v in sorted(w.items())) + ".",
            ["# choose one owner and disable the others, e.g. NetworkManager: rc-manager=unmanaged or dns=none"],
            {"writers": w})


def _vpn_up(f):
    return [i["name"] for i in f.get("interfaces") or [] if i.get("vpn") and i.get("operstate") != "down"]


def r_vpn_dns_unused(f):
    links = resolved_links(f)
    if links is None or not resolved_active(f):
        return None
    by = {l["name"]: l for l in links}
    bad = [n for n in _vpn_up(f) if not (by.get(n, {}).get("dns") or by.get(n, {}).get("domains"))]
    if bad:
        return Finding(
            "vpn-dns-unused", "warn", "VPN interface up but resolved has no DNS for it: " + ", ".join(bad),
            "resolved knows no DNS servers or domains for these links, so names inside the VPN "
            "are resolved by other links (or not at all). The VPN client may not push DNS to resolved "
            "(for Tailscale: `tailscale set --accept-dns=false` or a bypassed resolv.conf).",
            ["resolvectl status " + bad[0],
             "sudo resolvectl dns %s <vpn-dns-ip>; sudo resolvectl domain %s '~vpn.example'" % (bad[0], bad[0])],
            {"interfaces": bad})


def _vpn_resolved(f):
    links = resolved_links(f) or []
    names = set(_vpn_up(f))
    return [l for l in links if l["name"] in names]


def r_vpn_no_routing_domain(f):
    links = resolved_links(f)
    if links is None or not resolved_active(f):
        return None
    out = []
    for v in _vpn_resolved(f):
        if not link_servers(v) or is_catchall(v) or v.get("domains"):
            continue
        others = [l["name"] for l in links if l is not v and l.get("default_route")]
        if others:
            out.append((v, others))
    if out:
        names = [v["name"] for v, _ in out]
        never = [v["name"] for v, _ in out if v.get("default_route") is False]
        return Finding(
            "vpn-dns-no-routing-domain", "warn",
            "VPN link has DNS servers but no routing domain: " + ", ".join(names),
            "Internal names of the VPN match no domain, so they go to the default-route link(s) %s "
            "instead%s." % (", ".join(sorted({o for _, os_ in out for o in os_})),
                            "; these VPN servers are never queried (DefaultRoute=no)" if never else
                            ", racing the VPN servers in parallel"),
            ["sudo resolvectl domain %s '~vpn.example'   # replace with the VPN's internal domain" % names[0]],
            {"links": names, "default_route_links": sorted({o for _, os_ in out for o in os_})})


def r_vpn_catchall(f):
    links = resolved_links(f)
    if links is None or not resolved_active(f):
        return None
    ca = [v["name"] for v in _vpn_resolved(f) if is_catchall(v) and link_servers(v)]
    if ca:
        return Finding(
            "vpn-all-dns", "info", "All DNS is routed through VPN link: " + ", ".join(ca),
            "These links carry `~.`, so every lookup that matches no more specific domain goes to the VPN's servers.",
            [], {"links": ca})


def r_leak(f):
    links = resolved_links(f)
    if links is None or not resolved_active(f):
        return None
    vpn = [v for v in _vpn_resolved(f) if is_catchall(v) and link_servers(v)]
    if not vpn:
        return None
    vpn_up = set(_vpn_up(f))
    phys = [l["name"] for l in links
            if l.get("default_route") and link_servers(l) and l["name"] not in vpn_up]
    if phys:
        return Finding(
            "possible-dns-leak", "warn", "Possible DNS leak next to VPN catch-all",
            "%s has `~.` but non-VPN link(s) %s also have DefaultRoute=yes. resolved sends "
            "unmatched queries to all default-route links in parallel, so queries can still leave "
            "through the physical link." % (", ".join(v["name"] for v in vpn), ", ".join(phys)),
            ["sudo resolvectl default-route %s no" % phys[0]],
            {"vpn_links": [v["name"] for v in vpn], "default_route_links": phys})


def r_resolv_limits(f):
    r = rc(f)
    if not r:
        return []
    out = []
    ns, sl = r.get("nameservers"), r.get("search")
    if ns is not None and len(ns) > 3:
        out.append(Finding(
            "too-many-nameservers", "warn", "More than 3 nameservers in resolv.conf (%d)" % len(ns),
            "glibc uses only the first three (MAXNS); the rest are ignored.",
            ["# remove entries from /etc/resolv.conf (or its owner's config)"], {"nameservers": ns}))
    if sl and (len(sl) > 6 or len(" ".join(sl)) > 256):
        out.append(Finding(
            "search-list-limits", "info", "Search list exceeds classic resolver limits",
            "%d domains, %d characters. Older glibc and some other resolvers accept at most 6 domains / 256 characters "
            "and silently truncate." % (len(sl), len(" ".join(sl))),
            ["# shorten the search line"], {"search": sl}))
    return out


def r_wsl(f):
    r, w = rc(f), f.get("wsl") or {}
    if (r and w.get("is_wsl") and w.get("generate_resolv_conf") is not False
            and not r.get("is_symlink") and r.get("writer") != "WSL"):
        return Finding(
            "wsl-overwrite", "warn", "WSL regenerates resolv.conf on restart",
            "generateResolvConf is not disabled in /etc/wsl.conf, but resolv.conf no longer carries "
            "WSL's header, so it was edited by hand and will be replaced at the next WSL start.",
            ["printf '[network]\\ngenerateResolvConf = false\\n' | sudo tee -a /etc/wsl.conf",
             "# then run `wsl --shutdown` from Windows"],
            {"wsl.generate_resolv_conf": w.get("generate_resolv_conf"), "resolv_conf.writer": r.get("writer")})


def r_stale_nm(f):
    r, nm = rc(f), f.get("networkmanager") or {}
    if r and r.get("writer") == "NetworkManager" and nm.get("running") is False:
        return Finding(
            "stale-nm-header", "warn", "resolv.conf says NetworkManager wrote it, but NetworkManager is not running",
            "The file is stale: nothing updates it when networks change.",
            ["sudo systemctl enable --now NetworkManager   # or replace resolv.conf with a file you manage"],
            {"resolv_conf.writer": "NetworkManager", "networkmanager.running": False})


RULES = [r_resolved_bypassed, r_stub_without_resolved, r_nm_overwrites, r_multiple_writers,
         r_vpn_dns_unused, r_vpn_no_routing_domain, r_vpn_catchall, r_leak, r_resolv_limits,
         r_wsl, r_stale_nm]


def evaluate(f):
    out = []
    for rule in RULES:
        res = rule(f)
        if res is None:
            continue
        out.extend(res if isinstance(res, list) else [res])
    return sorted(out, key=lambda x: SEVERITIES[x.severity])
