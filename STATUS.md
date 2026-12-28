# SigmaOS-uuidgen — Status

| Field | Value |
|-------|-------|
| Component | uuidgen |
| Upstream reference | util-linux uuidgen(1) / libuuid (2.41.x) |
| Maturity | Beta |
| License | GPL-3.0-or-later |

## Implemented

- All generation modes: random v4, time v1 (uuidd bulk protocol with
  adaptive cache + `get_clock`/`clock.txt` fallback), v6, v7, md5 v3,
  sha1 v5
- Namespace resolution: `@dns`/`@url`/`@oid`/`@x500`/`@x.500` aliases,
  strict 36-char UUID parse (case-insensitive hex)
- `-x` hex name decoding, `-C` count, full exclusivity matrix,
  permuting getopt_long with unique-prefix abbreviation and
  ambiguity diagnostics
- util-linux-identical stdout/stderr/exit codes for every deterministic
  path; `--help`/`--version` byte-identical

## Verification

- 12 lib + 20 CLI tests green
- clippy `-D warnings` + fmt clean
- Differential harness vs `/usr/bin/uuidgen`: ~90 invocations —
  deterministic cases byte-identical (stdout+stderr+rc); random cases
  verified for format/version/variant/count

## Known limits

- Random UUID bytes cannot be byte-compared by design; format is
  verified (version nibble, variant bits, 36-char layout)
- `get_clock` state file is `/var/lib/libuuid/clock.txt` (same path as
  libuuid); unprivileged hosts fall back to random clock_seq exactly
  like the reference
