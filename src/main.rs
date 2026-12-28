// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
//! uuidgen — create a new UUID (util-linux uuidgen 2.41.x port).

use sigmaos_uuidgen as ug;
use std::collections::HashSet;
use std::ffi::OsString;
use std::io::Write;
use std::process::exit;

static PROG: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static ARGV0: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn prog() -> &'static str {
    PROG.get().map(String::as_str).unwrap_or("uuidgen")
}
fn argv0() -> &'static str {
    ARGV0.get().map(String::as_str).unwrap_or("uuidgen")
}

fn set_names(argv0: &OsString) {
    let raw = argv0.to_string_lossy().into_owned();
    ARGV0.get_or_init(|| raw.clone());
    let base = raw.rsplit('/').next().unwrap_or(&raw).to_string();
    PROG.get_or_init(|| base);
}

fn out(s: &str) {
    let mut h = std::io::stdout().lock();
    let _ = h.write_all(s.as_bytes());
}
fn warnx(s: &str) {
    eprintln!("{}: {}", prog(), s);
}
fn tryhelp() {
    eprintln!("Try '{} --help' for more information.", prog());
}
fn errtryhelp(code: i32) -> ! {
    tryhelp();
    exit(code);
}
/// strtou32_or_err — validates during getopt like the C switch does.
fn check_count(arg: &str) {
    if let Err(range) = ug::parse_count(arg) {
        if range {
            eprintln!(
                "{}: invalid count argument: '{}': Numerical result out of range",
                prog(),
                arg
            );
        } else {
            eprintln!("{}: invalid count argument: '{}'", prog(), arg);
        }
        exit(1);
    }
}

// ------------------------------------------------------------------
// getopt_long replica (permutes; "C:rtVhn:N:msx67")
// ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Random,    // 'r'
    Time,      // 't'
    V6,        // '6'
    V7,        // '7'
    Md5,       // 'm'
    Sha1,      // 's'
    Hex,       // 'x'
    Namespace, // 'n' arg
    Name,      // 'N' arg
    Count,     // 'C' arg
    Help,      // 'h'
    Version,   // 'V'
}

struct Opt {
    kind: Kind,
    arg: Option<String>,
}

struct LongOpt {
    name: &'static str,
    has_arg: bool, // required_argument
    kind: Kind,
}

const LONGOPTS: &[LongOpt] = &[
    LongOpt {
        name: "random",
        has_arg: false,
        kind: Kind::Random,
    },
    LongOpt {
        name: "time",
        has_arg: false,
        kind: Kind::Time,
    },
    LongOpt {
        name: "version",
        has_arg: false,
        kind: Kind::Version,
    },
    LongOpt {
        name: "help",
        has_arg: false,
        kind: Kind::Help,
    },
    LongOpt {
        name: "namespace",
        has_arg: true,
        kind: Kind::Namespace,
    },
    LongOpt {
        name: "name",
        has_arg: true,
        kind: Kind::Name,
    },
    LongOpt {
        name: "md5",
        has_arg: false,
        kind: Kind::Md5,
    },
    LongOpt {
        name: "count",
        has_arg: true,
        kind: Kind::Count,
    },
    LongOpt {
        name: "sha1",
        has_arg: false,
        kind: Kind::Sha1,
    },
    LongOpt {
        name: "time-v6",
        has_arg: false,
        kind: Kind::V6,
    },
    LongOpt {
        name: "time-v7",
        has_arg: false,
        kind: Kind::V7,
    },
    LongOpt {
        name: "hex",
        has_arg: false,
        kind: Kind::Hex,
    },
];

fn short_kind(c: char) -> Option<Kind> {
    Some(match c {
        'r' => Kind::Random,
        't' => Kind::Time,
        '6' => Kind::V6,
        '7' => Kind::V7,
        'm' => Kind::Md5,
        's' => Kind::Sha1,
        'x' => Kind::Hex,
        'n' => Kind::Namespace,
        'N' => Kind::Name,
        'C' => Kind::Count,
        'h' => Kind::Help,
        'V' => Kind::Version,
        _ => return None,
    })
}

fn short_takes_arg(c: char) -> bool {
    matches!(c, 'n' | 'N' | 'C')
}

// Real table: groups of option chars; names resolved for messages.
const EXCL_GROUPS: &[&[u8]] = &[b"67mrst", b"Cms", b"Nrt", b"nrt"];

/// Map option char -> long name (for exclusivity messages).
fn long_name(c: u8) -> &'static str {
    match c {
        b'6' => "time-v6",
        b'7' => "time-v7",
        b'm' => "md5",
        b'r' => "random",
        b's' => "sha1",
        b't' => "time",
        b'C' => "count",
        b'N' => "name",
        b'n' => "namespace",
        _ => "?",
    }
}

/// err_exclusive_options equivalent: returns Err(message) on conflict.
/// `seen` = bitmask of option chars already processed (by char value).
fn check_excl(c: u8, seen: &mut HashSet<u8>) -> Result<(), String> {
    // err_exclusive_options checks EVERY group containing c.
    for group in EXCL_GROUPS {
        if !group.contains(&c) {
            continue;
        }
        for &m in *group {
            if m != c && seen.contains(&m) {
                let names: Vec<String> = group
                    .iter()
                    .map(|&x| format!("--{}", long_name(x)))
                    .collect();
                return Err(format!("mutually exclusive arguments: {}", names.join(" ")));
            }
        }
    }
    seen.insert(c);
    Ok(())
}

/// Permuting getopt_long. Returns (options, rest_operands).
/// On error prints diagnostic and exits like GNU getopt+errtryhelp.
fn parse_args(args: &[OsString]) -> Vec<Opt> {
    let arg0 = args
        .first()
        .cloned()
        .unwrap_or_else(|| OsString::from("uuidgen"));
    set_names(&arg0);
    let mut operands: Vec<OsString> = Vec::new();
    let mut opts: Vec<(Kind, Option<String>)> = Vec::new();
    let mut seen: HashSet<u8> = HashSet::new();

    let mut i = 1usize;
    let n = args.len();
    // Permuting: options may appear after operands.
    while i < n {
        let a = args[i].to_string_lossy().into_owned();
        if a == "--" {
            operands.extend_from_slice(&args[i + 1..]);
            break;
        }
        if a.starts_with("--") && a.len() > 2 {
            let body = &a[2..];
            let (name, attached) = match body.find('=') {
                Some(p) => (&body[..p], Some(body[p + 1..].to_string())),
                None => (body, None),
            };
            // unique-prefix abbreviation match
            let matches: Vec<&LongOpt> = LONGOPTS
                .iter()
                .filter(|o| o.name.starts_with(name))
                .collect();
            let exact = matches.iter().find(|o| o.name == name).copied();
            let lo = if let Some(e) = exact {
                Some(e)
            } else if matches.len() == 1 {
                Some(matches[0])
            } else if matches.len() > 1 {
                let poss: Vec<String> = matches.iter().map(|o| format!("'--{}'", o.name)).collect();
                eprintln!(
                    "{}: option '--{}' is ambiguous; possibilities: {}",
                    argv0(),
                    name,
                    poss.join(" ")
                );
                tryhelp();
                exit(1);
            } else {
                None
            };
            match lo {
                Some(o) => {
                    // exclusivity keyed on the canonical short char
                    let c = kind_char(o.kind);
                    if let Err(msg) = check_excl(c, &mut seen) {
                        eprintln!("{}: {}", prog(), msg);
                        exit(1);
                    }
                    if o.has_arg {
                        let val = match attached {
                            Some(v) => v,
                            None => {
                                i += 1;
                                if i >= n {
                                    eprintln!(
                                        "{}: option '--{}' requires an argument",
                                        argv0(),
                                        o.name
                                    );
                                    tryhelp();
                                    exit(1);
                                }
                                args[i].to_string_lossy().into_owned()
                            }
                        };
                        if o.kind == Kind::Count {
                            check_count(&val);
                        }
                        opts.push((o.kind, Some(val)));
                    } else {
                        if attached.is_some() {
                            eprintln!(
                                "{}: option '--{}' doesn't allow an argument",
                                argv0(),
                                o.name
                            );
                            tryhelp();
                            exit(1);
                        }
                        opts.push((o.kind, None));
                    }
                }
                None => {
                    eprintln!("{}: unrecognized option '--{}'", argv0(), name);
                    tryhelp();
                    exit(1);
                }
            }
        } else if a.starts_with('-') && a.len() > 1 {
            // short option cluster; args may be attached or separate
            let chars: Vec<char> = a[1..].chars().collect();
            let mut j = 0usize;
            while j < chars.len() {
                let c = chars[j];
                match short_kind(c) {
                    Some(k) => {
                        let cc = c as u8;
                        if let Err(msg) = check_excl(cc, &mut seen) {
                            eprintln!("{}: {}", prog(), msg);
                            exit(1);
                        }
                        if short_takes_arg(c) {
                            // rest of cluster or next argv
                            let rest: String = chars[j + 1..].iter().collect();
                            let val = if !rest.is_empty() {
                                rest
                            } else {
                                i += 1;
                                if i >= n {
                                    eprintln!(
                                        "{}: option requires an argument -- '{}'",
                                        argv0(),
                                        c
                                    );
                                    tryhelp();
                                    exit(1);
                                }
                                args[i].to_string_lossy().into_owned()
                            };
                            if k == Kind::Count {
                                check_count(&val);
                            }
                            opts.push((k, Some(val)));
                            j = chars.len();
                        } else {
                            opts.push((k, None));
                            j += 1;
                        }
                    }
                    None => {
                        eprintln!("{}: invalid option -- '{}'", argv0(), c);
                        tryhelp();
                        exit(1);
                    }
                }
            }
        } else {
            operands.push(args[i].clone());
        }
        i += 1;
    }
    opts.into_iter()
        .map(|(k, a)| Opt { kind: k, arg: a })
        .collect()
}

fn kind_char(k: Kind) -> u8 {
    match k {
        Kind::V6 => b'6',
        Kind::V7 => b'7',
        Kind::Md5 => b'm',
        Kind::Random => b'r',
        Kind::Sha1 => b's',
        Kind::Time => b't',
        Kind::Count => b'C',
        Kind::Name => b'N',
        Kind::Namespace => b'n',
        Kind::Hex | Kind::Help | Kind::Version => 0,
    }
}

// ------------------------------------------------------------------
// usage / version (util-linux formats)
// ------------------------------------------------------------------

fn usage() -> ! {
    let s = "\nUsage:\n uuidgen [options]\n\nCreate a new UUID value.\n\nOptions:\n -r, --random          generate random-based uuid\n -t, --time            generate time-based uuid\n -n, --namespace <ns>  generate hash-based uuid in this namespace\n                        available namespaces: @dns @url @oid @x500\n -N, --name <name>     generate hash-based uuid from this name\n -m, --md5             generate md5 hash\n -C, --count <num>     generate more uuids in loop\n -s, --sha1            generate sha1 hash\n -6, --time-v6         generate time-based v6 uuid\n -7, --time-v7         generate time-based v7 uuid\n -x, --hex             interpret name as hex string\n\n -h, --help          display this help\n -V, --version       display version\n\nFor more details see uuidgen(1).\n";
    out(s);
    exit(0);
}

fn version() -> ! {
    out("uuidgen from util-linux 2.41.3\n");
    exit(0);
}

// ------------------------------------------------------------------
// main
// ------------------------------------------------------------------

fn main() {
    let args: Vec<OsString> = std::env::args_os().collect();
    let opts = parse_args(&args);

    let mut do_type = 0u8;
    let mut is_hex = false;
    let mut namespace: Option<String> = None;
    let mut name: Option<String> = None;
    let mut count: u32 = 1;

    for o in opts {
        match o.kind {
            Kind::Time => do_type = b't',
            Kind::Random => do_type = b'r',
            Kind::Namespace => namespace = o.arg,
            Kind::Name => name = o.arg,
            Kind::Md5 => do_type = b'm',
            Kind::Count => {
                let v = o.arg.unwrap_or_default();
                match ug::parse_count(&v) {
                    Ok(n) => count = n,
                    Err(range) => {
                        if range {
                            eprintln!(
                                "{}: invalid count argument: '{}': Numerical result out of range",
                                prog(),
                                v
                            );
                        } else {
                            eprintln!("{}: invalid count argument: '{}'", prog(), v);
                        }
                        exit(1);
                    }
                }
            }
            Kind::Sha1 => do_type = b's',
            Kind::Hex => is_hex = true,
            Kind::V6 => do_type = b'6',
            Kind::V7 => do_type = b'7',
            Kind::Help => usage(),
            Kind::Version => version(),
        }
    }

    // post-parse checks (exact order from uuidgen.c)
    if let Some(ns) = &namespace {
        if name.is_none() {
            warnx("--namespace requires --name argument");
            errtryhelp(1);
        }
        if do_type != b'm' && do_type != b's' {
            warnx("--namespace requires --md5 or --sha1");
            errtryhelp(1);
        }
        let _ = ns;
    } else {
        if name.is_some() {
            warnx("--name requires --namespace argument");
            errtryhelp(1);
        }
        if do_type == b'm' || do_type == b's' {
            warnx("--md5 or --sha1 requires --namespace argument");
            errtryhelp(1);
        }
    }

    // unhex name when -x
    let mut name_bytes: Vec<u8> = Vec::new();
    if let Some(n) = &name {
        let nb = n.clone().into_bytes();
        if is_hex {
            match ug::unhex(n) {
                Some(v) => name_bytes = v,
                None => {
                    warnx("not a valid hex string");
                    errtryhelp(1);
                }
            }
        } else {
            name_bytes = nb;
        }
    }

    let ns_str = namespace.clone().unwrap_or_default();
    let mut uu = [0u8; 16];
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    for _ in 0..count {
        match do_type {
            b't' => ug::uuid_generate_time(&mut uu),
            b'6' => ug::uuid_generate_time_v6(&mut uu),
            b'7' => ug::uuid_generate_time_v7(&mut uu),
            b'r' => {
                let _ = ug::uuid_generate_random(&mut uu);
            }
            b'm' | b's' => {
                // resolve namespace inside loop (as C does)
                let ns: ug::Uuid = if ns_str.starts_with('@') && ns_str.len() > 1 {
                    match ug::uuid_get_template(&ns_str[1..]) {
                        Some(t) => *t,
                        None => {
                            warnx(&format!("unknown namespace alias: '{}'", ns_str));
                            errtryhelp(1);
                        }
                    }
                } else {
                    match ug::uuid_parse(&ns_str) {
                        Some(u) => u,
                        None => {
                            warnx(&format!("invalid uuid for namespace: '{}'", ns_str));
                            errtryhelp(1);
                        }
                    }
                };
                if do_type == b'm' {
                    ug::uuid_generate_md5(&mut uu, &ns, &name_bytes);
                } else {
                    ug::uuid_generate_sha1(&mut uu, &ns, &name_bytes);
                }
            }
            _ => ug::uuid_generate(&mut uu),
        }
        let s = ug::uuid_unparse(&uu);
        let _ = writeln!(out, "{}", s);
    }
    let _ = out.flush();
}
