# SigmaOS-uuidgen

Create a new UUID: random v4, time v1 (uuidd bulk protocol + clock.txt state machine), v6, v7, md5/sha1 name-based with namespace aliases, -x hex names, -C count, util-linux-faithful getopt/exclusivity diagnostics (util-linux uuidgen/libuuid port)

## Overview

`SigmaOS-uuidgen` — Create a new UUID: random v4, time v1 (uuidd bulk protocol + clock.txt state machine), v6, v7, md5/sha1 name-based with namespace aliases, -x hex names, -C count, util-linux-faithful getopt/exclusivity diagnostics (util-linux uuidgen/libuuid port). It follows the fleet-wide
engineering principles: single responsibility, fail-fast errors, secure
defaults, AAA-tested code, and SigmaOS identity only.

## Component Contract

See `COMPONENT.toml` for the machine-readable contract (`provides`,
`depends_on`, maturity). See `AGENTS.md` for agent/contributor rules.

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector and registry
