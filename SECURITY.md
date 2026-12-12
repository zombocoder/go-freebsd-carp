# Security Policy

## Supported versions

Security fixes are made on the `main` branch and released as a new version
of the latest release (currently 0.x).

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them
privately through GitHub:
[Report a vulnerability](https://github.com/zombocoder/go-freebsd-carp/security/advisories/new).

Please include what you can of the following:

- the affected function and the commit you tested;
- the FreeBSD version (`freebsd-version -ku`) and the architecture;
- a minimal program or the steps that reproduce the problem;
- the expected impact, for example a secret that appears in output, logs
  or errors, a change made without being asked for (an address taken
  over, a key replaced, a state forced), or a kernel reply that crashes
  or exhausts the parser.

You should get a first response within a week. When a fix is available,
the advisory is published with credit to the reporter unless you prefer
otherwise.

## Scope

The library, its netlink transport and codecs, and `carpctl`. See
[docs/security.md](docs/security.md) for the threat model.
