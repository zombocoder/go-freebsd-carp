# Architecture

```
carpctl ──► carp.Client ──► backend ──► internal/abi ──► internal/netlink ──► kernel
                  │            (native: netlink sockets; tests: in-memory carp(4))
                  └─ validate, plan, apply, read back, compensate
```

## Transport: `internal/netlink`

A minimal netlink(4) client written so it can move to its own module
later (go-freebsd-route may share it).

- `ParseMessages` / `ParseAttrs` check every length against the buffer;
  `Builder` writes aligned attributes and nests. Both are fuzzed.
- `Conn` (FreeBSD) is an `AF_NETLINK` `SOCK_RAW` socket, non-blocking and
  close-on-exec, wrapped in an `*os.File` so reads honour context
  deadlines. It sets `NETLINK_EXT_ACK` and `NETLINK_CAP_ACK`. One request
  at a time; replies are matched by sequence number, so a late reply to an
  abandoned request is dropped. A dump ends at `NLMSG_DONE`, anything else
  at the acknowledgement. Truncated datagrams and replies over 64 MiB are
  errors.
- FreeBSD puts a **positive** errno in `NLMSG_ERROR` and `NLMSG_DONE`
  (Linux a negative one); both are accepted.
- `ResolveFamily` looks a generic family up by name; `ErrNoFamily` for
  carp means the module is not loaded.

## Codecs: `internal/abi`

- carp generic family: `CARP_NL_CMD_GET` (dump per interface; vhid 0 is
  every group) and `CARP_NL_CMD_SET`. Attributes from
  `sys/netinet/ip_carp_nl.h`. The `VERSION` attribute (15.x) is never
  sent, so one request works on 14.5 and 15.1 and always means CARP.
- Addresses: `RTM_NEWADDR`, `RTM_DELADDR`, `RTM_GETADDR` with `IFA_LOCAL`,
  the nested `IFA_FREEBSD`/`IFAF_VHID`, and for IPv6 an `IFA_CACHEINFO`
  with infinite lifetimes: without it the kernel gives the address a
  valid lifetime of 0 and expires it within a second.

## Kernel behaviour the client relies on

From `ip_carp.c` and `netlink/route/iface.c` (14.5 and 15.1):

| Behaviour | Consequence |
|---|---|
| `GET` needs an interface; there is no global dump | `List` asks every interface; `EOPNOTSUPP` (type not supported) and `ENOENT` (no CARP) mean "no groups" |
| `GET` returns the key only to privileged callers | `Status.Secret` is `unknown` for others; key comparison needs privileges |
| `SET` creates the group if missing; `advskew` is always written; `advbase` 0 and an empty key mean "keep" | `Ensure` always sends both; a key cannot be removed, so this is refused |
| a non-zero `STATE` forces a transition | never sent |
| no delete command; a group dies with its last address | `Remove` of the last addresses needs `RemoveGroup`; `Ensure` requires at least one address; a group created before a failure is reported (`not-rolled-back`) |
| `RTM_NEWADDR` of an existing address replaces it (`SIOCAIFADDR`) | addresses are checked first and never taken over |

## Applying changes

`Ensure` validates, reads groups and addresses, and plans: create or
update the group, then add each missing address. Each step is read back.
A lost reply whose change took effect counts as applied; an unreadable
result is `indeterminate`. After a failure, addresses this call added are
removed, newest first; group parameters cannot be restored and the step
reports the previous values. `Remove` restores the addresses it removed
when a later removal fails. Changes through one `Client` are serialized;
other processes may change the system at any time.
