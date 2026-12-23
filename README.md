# resolvwho

Explain who owns DNS on a Linux host, what conflicts, and where a given domain will be sent.

## Problem

On Linux several programs compete for DNS configuration: `/etc/resolv.conf` can be written by
NetworkManager, systemd-resolved, resolvconf/openresolv, dhclient, Tailscale, wg-quick, OpenVPN
scripts, WSL, or edited by hand. Typical symptoms are VPN or MagicDNS names that stop resolving,
split-DNS queries that leak to the ISP, and settings that are overwritten after a reconnect or
reboot. Existing material is guides (Tailscale, Red Hat, GNOME); there is no tool that reports
who currently owns DNS, which pieces conflict, and which server a particular name will reach.
`resolvwho` does that. It is read-only and applies no changes.

## Install

```
pipx install git+https://github.com/nikiz8485/resolvwho
```

Python 3.10 or newer, standard library only. Without installing: `PYTHONPATH=src python3 -m resolvwho`.

## Usage

```
resolvwho [status] [--json] [--fail-on error|warn] [--facts FILE]
resolvwho route DOMAIN [--json] [--query] [--facts FILE]
resolvwho snapshot [--redact] [-o FILE]
resolvwho --version
```

- `status` (default): who writes resolv.conf, its mode (`stub`, `direct` or `manual`), a table of
  resolved links, and findings sorted by severity. Exit code 0 if there is no error or warning
  finding, 1 otherwise (`--fail-on error` ignores warnings), 2 on usage or internal errors.
- `route DOMAIN`: which link and server(s) systemd-resolved would pick: the longest matching routing
  or search domain (`~.` counts as a match), otherwise all links with DefaultRoute plus the global
  servers, queried in parallel. If resolved is not in the path, the plain resolv.conf nameserver.
  `--query` additionally sends a real UDP A query (2 s timeout) to each candidate server and prints who answered.
- `snapshot`: print the collected facts as JSON for bug reports. `--redact` replaces IPs and
  domain labels with consistent placeholders (loopback addresses are kept, `.arpa` zones are kept).
  Any command accepts `--facts FILE` to use a snapshot instead of the live system.

resolvwho never needs root. When a fact is unavailable without root (for example process names
from `ss -lunp`), it is listed under "Notes" and rules that depend on it are skipped.

## Example output

Fixture `nm-overwrites` (NetworkManager rewrites resolv.conf while resolved is running):

```
$ resolvwho --facts tests/fixtures/nm-overwrites/facts.json
DNS owner
  resolv.conf   : regular file
  written by    : NetworkManager
  mode          : direct
  nameservers   : 192.0.2.1
  search        : example.test
  systemd-resolved: active
  NetworkManager  : running (dns=unset, rc-manager=unset)
  Tailscale       : Running, MagicDNS suffix tailnet.example.test

Links (systemd-resolved)
  LINK        DNS SERVERS      DOMAINS                DEFAULT
  eth0        192.0.2.1        example.test           yes
  tailscale0  100.100.100.100  ~tailnet.example.test  no

Findings: 2 error, 0 warn, 0 info

[ERROR] resolved-bypassed: systemd-resolved is running but bypassed
  /etc/resolv.conf is not resolved's file and does not point at 127.0.0.53, so applications query the listed nameservers directly. Per-link DNS and split-DNS routing configured in resolved are never consulted.
  fix:
    sudo ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf

[ERROR] nm-overwrites-resolv-conf: NetworkManager will overwrite resolv.conf
  NetworkManager has dns=default (unset) while systemd-resolved is active and /etc/resolv.conf is not resolved's. NM rewrites resolv.conf on every connection change, undoing manual or Tailscale/VPN settings.
  fix:
    printf '[main]\ndns=systemd-resolved\n' | sudo tee /etc/NetworkManager/conf.d/10-dns.conf
    sudo ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
    sudo systemctl reload NetworkManager
```

Real output from the CI job on Ubuntu 24.04 (systemd 255): `wg0` stands in for a VPN link with
`~.`, `phys0` for a physical link that also has DefaultRoute=yes. Both are test links with a DNS
server behind them; the query log of `phys0`'s server confirms that it is not asked:

```
$ resolvwho
DNS owner
  resolv.conf   : symlink -> ../run/systemd/resolve/stub-resolv.conf
  written by    : systemd-resolved
  mode          : stub
  nameservers   : 127.0.0.53
  search        : .
  systemd-resolved: active
  NetworkManager  : not running (dns=unset, rc-manager=unset)
  port 53 listeners: 127.0.0.54(systemd-resolve), 127.0.0.53%lo(systemd-resolve), 127.0.0.100(dns-resolver)

Links (systemd-resolved)
  LINK     DNS SERVERS    DOMAINS  DEFAULT
  eth0     -              -        no
  ens1     -              -        no
  docker0  -              -        no
  wg0      192.0.2.53     ~.       yes
  phys0    198.51.100.53  -        yes
  glob0    -              -        no

Findings: 0 error, 0 warn, 1 info

[INFO] vpn-all-dns: DNS is routed through VPN link: wg0
  These links carry `~.`, so resolved prefers them for every lookup without a more specific domain; links that merely have DefaultRoute=yes are not asked.

$ resolvwho route www.example.org
Domain : www.example.org
Path   : systemd-resolved
Why    : only the `~.` catch-all matches: wg0; links that merely have DefaultRoute are not asked
Match  : ~. on wg0 (routing domain)
Servers:
  wg0          192.0.2.53
```

Fixture `tailscale-split` (healthy split DNS):

```
$ resolvwho route host.tailnet.example.test --facts tests/fixtures/tailscale-split/facts.json
Domain : host.tailnet.example.test
Path   : systemd-resolved
Why    : longest matching domain: ~tailnet.example.test on tailscale0
Match  : ~tailnet.example.test on tailscale0 (routing domain)
Servers:
  tailscale0   100.100.100.100

$ resolvwho route www.example.org --facts tests/fixtures/tailscale-split/facts.json
Domain : www.example.org
Path   : systemd-resolved
Why    : no domain matches; using links with DefaultRoute
Servers:
  eth0         192.0.2.1
```

Live run on a WSL2 host (systemd enabled, run inside a sandbox where `systemctl` and
`resolvectl` could not reach the system bus, so resolved was detected from `/run/systemd/resolve`
only). Produced with `resolvwho snapshot --redact` followed by `resolvwho --facts`, so the
nameserver address is a placeholder:

```
$ resolvwho   # redacted snapshot
DNS owner
  resolv.conf   : symlink -> /mnt/wsl/resolv.conf
  written by    : WSL
  mode          : direct
  nameservers   : 192.0.2.2
  systemd-resolved: active
  NetworkManager  : not running (dns=unset, rc-manager=unset)

Findings: 0 error, 0 warn, 1 info

[INFO] wsl-manages-dns: WSL writes resolv.conf, systemd-resolved is not used
  WSL generates /etc/resolv.conf, so per-link DNS configured in systemd-resolved is not consulted. This is the WSL default and usually fine. Only if you need resolved (split DNS inside WSL), disable the generated file first.
  fix:
    set generateResolvConf=false under [network] in /etc/wsl.conf, run 'wsl --shutdown' from Windows, then: sudo ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf

Notes
  - resolvectl status unavailable; per-link DNS facts unknown
```

On WSL, resolved running in the background while WSL writes resolv.conf is the default, so it is
reported as info, not as an error.

## Findings

| id | severity | meaning |
| --- | --- | --- |
| `resolved-bypassed` | error (warn if resolved was only seen via /run) | resolved is active, resolv.conf is neither its file nor points to 127.0.0.53 |
| `wsl-manages-dns` | info | as above, but WSL writes resolv.conf (the WSL default) |
| `stub-without-resolved` | error | resolv.conf points to 127.0.0.53 but resolved is not running |
| `nm-overwrites-resolv-conf` | error | NetworkManager `dns=default`/unset with resolved active and resolv.conf not resolved's |
| `multiple-writers` | warn | more than one program plausibly writes resolv.conf (named in the finding) |
| `vpn-dns-unused` | warn | a VPN interface is up but resolved has no DNS servers or domains for it |
| `vpn-dns-no-routing-domain` | warn | VPN link has DNS servers but no routing domain and no `~.` while another link is default route |
| `vpn-all-dns` | info | a VPN link has `~.`, so all unmatched DNS goes through it; lists domains that still go elsewhere |
| `possible-dns-leak` | warn | VPN link with `~.` while a non-VPN link or the global configuration also has `~.` |
| `too-many-nameservers` | warn | more than 3 nameservers (glibc uses the first 3) |
| `search-list-limits` | info | more than 6 search domains or more than 256 characters (older resolvers truncate) |
| `wsl-overwrite` | warn | WSL generates resolv.conf, but the file was edited by hand |
| `stale-nm-header` | warn | header says NetworkManager wrote the file, but NetworkManager is not running |

Every finding carries an explanation, concrete fix commands (not executed) and the facts that
triggered it. A rule whose input facts are unknown is skipped rather than guessed.

## How it works

1. `probe.py` builds one JSON-serialisable Facts dict from files under a configurable root
   (default `/`) and from command outputs through a single injectable runner (arg-list
   subprocess, 3 s timeout, `None` if missing or failing): `systemctl is-active systemd-resolved`,
   `resolvectl status`, `nmcli -t -f RUNNING general`, `ss -lunp`, `tailscale status --json`.
2. `rules.py` turns Facts into findings; `route.py` turns Facts and a domain into a routing
   explanation; `report.py` renders text or JSON. None of them touch the system.
3. The `resolvectl status` parser handles both the older layout (`DefaultRoute setting: yes`,
   systemd 249) and the newer one (`Protocols: +DefaultRoute`, systemd 255), including wrapped lines.
4. Tests use fixture system trees plus canned command output in `tests/fixtures/`;
   `python3 tests/helpers.py` regenerates each fixture's `facts.json`.

```
python3 -m unittest discover -s tests -v
```

`tests/system/` runs in CI on Ubuntu 22.04 and 24.04 virtual machines and changes the host's DNS, so
do not run it on your own machine. It puts real DNS servers behind test links, sends lookups through
systemd-resolved (249 and 255) and compares which servers logged the query with what `resolvwho route`
predicted. A second job checks a real NetworkManager.

## Limits

- Linux only; reads only what is visible without root.
- NetworkManager, systemd-resolved and Tailscale output varies between versions; unrecognised
  layouts show up as unknown facts, not as guesses.
- `route` explains systemd-resolved's documented selection logic. resolved may behave differently
  (caching, DNSSEC and DoT fallbacks, mDNS/LLMNR scopes, search-domain expansion for single labels).
- Not tested on a real system: Tailscale (fixtures only), Fedora, a VPN with a live tunnel, and
  single-label names.
- No fixes are applied automatically; fix commands are suggestions to review.
- IPv6 link-local scopes and DNS-over-TLS details are only partly modelled.
- `--query` sends plain UDP A queries and does not follow truncation to TCP.
- The `ss` listener check and writer detection rely on headers and files that programs may omit.

## License

MIT
