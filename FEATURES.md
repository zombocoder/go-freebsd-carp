# go-freebsd-carp Features

Requirements from the P0 specification (CARP-xx), what covers them, and
the milestone.

| Requirement | Covered by | Status |
|---|---|---|
| CARP-01 probe without loading modules | `Client.Available`, `carpctl probe` | M1 done |
| CARP-02 list groups, state, VIPs; index and current name | `List`, `Get`, `Status`, `GroupKey` | M1 done (compared with ifconfig(8)) |
| CARP-03 create/update group: vhid, advbase, advskew, secret | `Ensure`, `Config`, `Secret` | M1 done |
| CARP-04 attach/remove owned IPv4/IPv6 VIPs; several addresses and groups | `Ensure`, `Remove` | M1 done |
| CARP-05 validation: family/scope, vhid, bounds, key, conflicts, interface | `validate`, plan checks | M1 done |
| CARP-06 idempotent reconciliation; explicit secret changes | `Ensure`, `EnsureOptions.AllowSecretChange` | M1 done (privileged key read-back, compared in constant time) |
| CARP-07 state transition events, poll fallback, resync | — | M2 |
| CARP-08 settings and statistics, scope | — | M2 |
| CARP-09 demotion by owned delta | — | M2 |
| CARP-10 maintenance helper | — | M2 |

## Milestones

- **M1 (done):** netlink transport (`internal/netlink`), carp and address
  codecs (`internal/abi`), probe, list/get, ensure/remove with read-back
  and compensation, secret handling, `carpctl`, live tests in VNET jails
  compared with ifconfig(8) on 15.1 (14.5 in CI).
- **M2:** events (devd and poll), statistics, demotion, maintenance
  helper, two-node tests in VNET jails.
