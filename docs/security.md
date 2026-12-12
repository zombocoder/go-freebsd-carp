# Security

## What is protected

- **The CARP key.** It authenticates advertisements (HMAC-SHA1); it is not
  encryption. `Secret` never prints, marshals, logs or appears in errors;
  `Destroy` overwrites it (best effort: Go may copy memory). Keys read
  from the kernel are cleared after comparison, which is constant time.
  `carpctl` reads secrets from a file only its owner can access, or from
  standard input — never from arguments, which other users can see.
- **Addresses the operator did not name.** `Ensure` refuses any address
  already present elsewhere; `Remove` removes only listed addresses.
- **The pair's state.** No request forces MASTER or BACKUP; a key change
  (which breaks the pair until both sides match) needs
  `AllowSecretChange`.

## Trust boundaries

- The kernel is trusted, but its replies are parsed defensively: every
  length is checked and the parsers are fuzzed.
- Configuration files are input: unknown fields are errors and every value
  is validated before anything is sent.
- Privilege is the kernel's: reads need none (the key is then not
  returned), changes need `PRIV_NETINET_CARP`.

## Not covered

Fencing, peer health and split-brain prevention are the application's
responsibility. CARP traffic is not encrypted.
