# Compatibility

| Release | Netlink carp family | Notes | Verified |
|---|---|---|---|
| 14.5 | `carp` (attributes 1–9) | CARP only | CI live and pair tests in VNET jails, 14.5-RELEASE amd64 ([node](../tests/results/14.5/amd64/live.json), [pair](../tests/results/14.5/amd64/pair.json); events by polling) |
| 15.1 | `carp` (attributes 1–12) | adds `VERSION`, VRRPv3 fields | live and pair tests on 15.1-RELEASE-p8 amd64 ([node](../tests/results/15.1/amd64/live.json), [pair](../tests/results/15.1/amd64/pair.json)), CI |

Earlier releases lack the carp netlink family and are not supported; there
is no ioctl fallback.

- Interface types: Ethernet, VLAN and bridge (`carp_is_supported_if`).
  Others report no groups, and `Ensure` fails with `ErrUnsupported`.
- VRRPv3 groups (15.x) are reported with `Protocol: vrrpv3`, priority and
  interval; `Ensure` refuses to change them.
- Scope: the calling process's VNET. In a VNET jail only the jail's
  groups are visible.
- Events need devd(8) for prompt delivery; without it they arrive within
  the poll interval. In a VNET jail devd's socket must be reachable (for
  example a jail whose root shares the host's `/var/run`).
