# Changelog

## [0.2.0] - 2026-12-23

- Fixed: a `~.` catch-all wins over links that merely have DefaultRoute=yes. `route` listed those links as queried in parallel, and `possible-dns-leak` reported a leak that does not exist. The finding now fires only when something outside the VPN also has `~.`.
- Fixed: global `DNS=` servers are queried together with the default-route links, not only as a fallback, and global `Domains=` are matched like link domains.
- `route` models single-label names, `.local` names and names no server is responsible for.
- `vpn-all-dns` lists the domains that still leave through other links.
- CI compares the predictions with the query logs of real DNS servers behind systemd-resolved 249 and 255, and checks a real NetworkManager and a WireGuard interface.

## [0.1.0] - 2026-12-15

- Initial release: `status`, `route`, `snapshot` commands.
- Facts probe for resolv.conf, systemd-resolved, NetworkManager, resolvconf, VPN interfaces, Tailscale and WSL.
- Twelve findings covering resolved bypass, NetworkManager overwrites, multiple writers, VPN DNS routing and leaks.
