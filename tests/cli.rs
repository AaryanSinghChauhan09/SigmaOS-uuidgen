// SPDX-License-Identifier: GPL-3.0-or-later
//! CLI integration tests for sigmaos-uuidgen.

use std::process::Command;

fn uuidgen(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_sigmaos-uuidgen"))
        .args(args)
        .output()
        .unwrap()
}

fn stderr(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}
fn stdout(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn version_string() {
    let o = uuidgen(&["--version"]);
    assert!(o.status.success());
    assert_eq!(stdout(&o), "uuidgen from util-linux 2.41.3\n");
}

#[test]
fn help_exits_zero() {
    let o = uuidgen(&["--help"]);
    assert!(o.status.success());
    let out = stdout(&o);
    assert!(out.contains("uuidgen [options]"));
    assert!(out.contains("--time-v7"));
}

#[test]
fn unknown_long_option() {
    let o = uuidgen(&["--bogus"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("unrecognized option '--bogus'"));
    assert!(stderr(&o).contains("Try 'sigmaos-uuidgen --help'"));
}

#[test]
fn invalid_short_option() {
    let o = uuidgen(&["-Z"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("invalid option -- 'Z'"));
}

#[test]
fn ambiguous_long_option() {
    let o = uuidgen(&["--ti"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("option '--ti' is ambiguous"));
    assert!(stderr(&o).contains("'--time' '--time-v6' '--time-v7'"));
}

#[test]
fn exclusive_type_options() {
    let o = uuidgen(&["-r", "-t"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("mutually exclusive arguments:"));
    assert!(stderr(&o).contains("--time-v6 --time-v7 --md5 --random --sha1 --time"));
}

#[test]
fn exclusive_count_md5() {
    let o = uuidgen(&["-C", "3", "-m"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("--count --md5 --sha1"));
}

#[test]
fn namespace_requires_name() {
    let o = uuidgen(&["-n", "@dns"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("--namespace requires --name argument"));
}

#[test]
fn namespace_requires_hash() {
    let o = uuidgen(&["-n", "@dns", "-N", "x"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("--namespace requires --md5 or --sha1"));
}

#[test]
fn name_requires_namespace() {
    let o = uuidgen(&["-N", "foo"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("--name requires --namespace argument"));
}

#[test]
fn md5_requires_namespace() {
    let o = uuidgen(&["-m"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("--md5 or --sha1 requires --namespace argument"));
}

#[test]
fn invalid_namespace_alias() {
    let o = uuidgen(&["-n", "@foo", "-N", "x", "-m"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("unknown namespace alias: '@foo'"));
}

#[test]
fn invalid_namespace_uuid() {
    let o = uuidgen(&["-n", "notauuid", "-N", "x", "-m"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("invalid uuid for namespace: 'notauuid'"));
}

#[test]
fn invalid_count() {
    let o = uuidgen(&["-C", "x", "-r"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("invalid count argument: 'x'"));
}

#[test]
fn count_out_of_range() {
    let o = uuidgen(&["-C", "4294967296", "-r"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("Numerical result out of range"));
}

#[test]
fn count_zero_prints_nothing() {
    let o = uuidgen(&["-C", "0", "-r"]);
    assert!(o.status.success());
    assert_eq!(stdout(&o), "");
}

#[test]
fn invalid_hex_name() {
    let o = uuidgen(&["-x", "-m", "-n", "@dns", "-N", "abc"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("not a valid hex string"));
}

#[test]
fn md5_deterministic() {
    let o1 = uuidgen(&["-m", "-n", "@dns", "-N", "example.com"]);
    let o2 = uuidgen(&["-m", "-n", "@dns", "-N", "example.com"]);
    assert!(o1.status.success());
    assert_eq!(stdout(&o1), stdout(&o2));
    let line = stdout(&o1);
    assert!(line.trim().chars().nth(14) == Some('3')); // version nibble pos
    assert!(line.len() >= 15);
}

#[test]
fn random_uuid_format() {
    for args in [&["-r"][..], &["-t"][..], &["-6"][..], &["-7"][..], &[][..]] {
        let o = uuidgen(args);
        assert!(o.status.success());
        let line = stdout(&o);
        let u = line.trim();
        assert_eq!(u.len(), 36);
        let ver = u.chars().nth(14).unwrap();
        let expected = match args.first().copied() {
            Some("-r") | None => '4',
            Some("-t") => '1',
            Some("-6") => '6',
            Some("-7") => '7',
            _ => '4',
        };
        // default may be v4 (getrandom path)
        assert!(ver == expected || (args.is_empty() && ver == '4'));
        let var = u.chars().nth(19).unwrap();
        assert!("89ab".contains(var));
    }
}

#[test]
fn count_lines() {
    let o = uuidgen(&["-r", "-C", "5"]);
    assert!(o.status.success());
    assert_eq!(stdout(&o).lines().count(), 5);
}
