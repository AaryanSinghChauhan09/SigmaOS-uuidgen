# SigmaOS-uuidgen

uuidgen — create a new UUID (util-linux port)

**Status:** beta · GPL-3.0-or-later

## Component Contract

- **Provides:** `uuidgen`
- **Depends on:** none declared

## Overview

`uuidgen` — create a new UUID. Faithful Rust port of util-linux
`uuidgen(1)` + libuuid generation semantics (util-linux 2.41.x).

## Features

- `-r/--random` (v4), `-t/--time` (v1), `-6/--time-v6`, `-7/--time-v7`
- `-m/--md5`, `-s/--sha1` name-based UUIDs (v3/v5) with
  `-n/--namespace` (`@dns`, `@url`, `@oid`, `@x500`/`@x.500`, or raw UUID)
  and `-N/--name`
- `-x/--hex` name decoding, `-C/--count` bulk generation
- Full `ul_excl_t` mutual-exclusion matrix, getopt_long abbreviation,
  and util-linux-faithful diagnostics
- uuidd daemon bulk protocol (`/run/uuidd/request`) with libuuid's
  adaptive cache (64→262144), `get_clock` fallback via
  `/var/lib/libuuid/clock.txt` state machine
- Self-contained MD5/SHA-1 (no external crypto deps)

## Build & test

```sh
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Differential verification

Byte-identical vs `/usr/bin/uuidgen` (util-linux 2.41.3) for all
deterministic paths: md5/sha1 name UUIDs, namespace aliases/parse
errors, exclusivity matrix, count parsing, getopt diagnostics, help,
version. Random outputs verified for UUID shape, version and variant
nibbles, and line counts.

## See Also

- [Repository](https://github.com/AaryanSinghChauhan09/SigmaOS-uuidgen)
- [README](../README.md) · [AGENTS](../AGENTS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [SigmaOS Fleet Registry](https://github.com/AaryanSinghChauhan09/SigmaOS)
- [SigmaOS Documentation](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki)
