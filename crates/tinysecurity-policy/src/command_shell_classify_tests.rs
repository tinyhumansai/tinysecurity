use super::*;
// Tests for the command classifier, executor list and env guard.

use classify::{FLOOR_CLASS, classify_lexed, classify_segment};
use env_guard::has_dangerous_env_prefix;
use executor::is_command_executor;
use lex::{Word, lex};
use tinysecurity_bus::{CommandClass, ShellDialect};

fn literal(text: &str) -> Word {
    Word {
        text: text.to_owned(),
        ..Word::default()
    }
}

fn expanded(text: &str) -> Word {
    Word {
        dynamic: true,
        ..literal(text)
    }
}

fn class(base: &str, args: &[&str]) -> CommandClass {
    let args: Vec<Word> = args.iter().map(|a| literal(a)).collect();
    let joined = format!(
        "{base} {}",
        args.iter()
            .map(|a| a.text.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    );
    classify_segment(base, &args, &joined)
}

fn source(command: &str) -> CommandClass {
    classify_lexed(&lex(command, ShellDialect::Posix))
}

#[test]
fn class_ordering_is_low_to_high() {
    assert!(CommandClass::Read < CommandClass::Write);
    assert!(CommandClass::Write < CommandClass::Network);
    assert!(CommandClass::Network < CommandClass::Install);
    assert!(CommandClass::Install < CommandClass::Destructive);
}

#[test]
fn read_only_bases_are_read() {
    for base in ["ls", "cat", "grep", "pwd", "get-childitem", "dir"] {
        assert_eq!(class(base, &[]), CommandClass::Read, "{base}");
    }
}

#[test]
fn unknown_base_fails_closed_to_write() {
    assert_eq!(class("frobnicate", &["--now"]), CommandClass::Write);
    assert_eq!(class("tee", &["out"]), CommandClass::Write);
}

#[test]
fn network_and_destructive_bases() {
    assert_eq!(class("curl", &["x"]), CommandClass::Network);
    assert_eq!(class("ssh", &["host"]), CommandClass::Network);
    assert_eq!(class("sudo", &["ls"]), CommandClass::Destructive);
    assert_eq!(class("diskpart", &[]), CommandClass::Destructive);
}

#[test]
fn catastrophic_patterns_win_over_the_base() {
    assert_eq!(class("rm", &["-rf", "/"]), CommandClass::Destructive);
    assert_eq!(class("rm", &["-fr", "/"]), CommandClass::Destructive);
    assert_eq!(
        classify_segment("bash", &[], ":(){:|:&};:"),
        CommandClass::Destructive
    );
}

#[test]
fn vcs_and_package_tools_are_verb_sensitive() {
    assert_eq!(class("git", &["status"]), CommandClass::Read);
    assert_eq!(class("git", &["push"]), CommandClass::Write);
    assert_eq!(class("git", &[]), CommandClass::Write);
    assert_eq!(class("npm", &["ls"]), CommandClass::Read);
    assert_eq!(class("pnpm", &["run", "build"]), CommandClass::Write);
    assert_eq!(class("cargo", &["metadata"]), CommandClass::Read);
    assert_eq!(class("cargo", &["build"]), CommandClass::Write);
}

#[test]
fn installs_are_their_own_bucket() {
    assert_eq!(class("apt-get", &["install", "x"]), CommandClass::Install);
    assert_eq!(class("cargo", &["install", "x"]), CommandClass::Install);
    assert_eq!(class("npm", &["i", "-g", "x"]), CommandClass::Install);
    assert_eq!(class("npm", &["install", "x"]), CommandClass::Write);
    assert_eq!(
        class("yarn", &["global", "add", "x"]),
        CommandClass::Install
    );
    assert_eq!(class("pacman", &["-syu"]), CommandClass::Install);
    assert_eq!(class("pacman", &["-ss", "x"]), CommandClass::Write);
    assert_eq!(class("brew", &["list"]), CommandClass::Write);
}

#[test]
fn find_is_read_unless_it_executes_or_writes() {
    assert_eq!(class("find", &[".", "-name", "x"]), CommandClass::Read);
    for flag in ["-exec", "-delete", "-fprint", "-fprintf", "-fls"] {
        assert_eq!(class("find", &[".", flag]), CommandClass::Write, "{flag}");
    }
}

#[test]
fn executors_classify_as_write() {
    for base in [
        "python3",
        "bash",
        "node",
        "powershell",
        "xargs",
        "php",
        "lua",
    ] {
        assert_eq!(class(base, &["-c", "x"]), CommandClass::Write, "{base}");
    }
}

#[test]
fn command_executor_list() {
    for base in [
        "python",
        "python3",
        "pythonw",
        "pythonw3",
        "/usr/bin/perl",
        "BASH",
        "env",
        "node.exe",
        "mshta",
        "xargs",
        "php",
        "lua",
    ] {
        assert!(is_command_executor(base), "{base}");
    }
    for base in ["ls", "pythonista", "git", "pythonx"] {
        assert!(!is_command_executor(base), "{base}");
    }
}

#[test]
fn dangerous_env_prefixes() {
    assert!(has_dangerous_env_prefix("GIT_PAGER=evil git log"));
    assert!(has_dangerous_env_prefix("FOO=1 ld_preload=x ls"));
    assert!(has_dangerous_env_prefix("  PATH=/tmp ls"));
    assert!(!has_dangerous_env_prefix("FOO=1 ls"));
    assert!(!has_dangerous_env_prefix("ls PATH=x"));
    assert!(!has_dangerous_env_prefix("=x ls"));
    assert!(!has_dangerous_env_prefix(""));
}

#[test]
fn expanded_arguments_match_every_class_raising_predicate() {
    for (base, args) in [
        ("find", vec![literal("."), expanded("-ex$@ec")]),
        ("find", vec![literal("."), expanded("-delet$@e")]),
        ("find", vec![literal("."), expanded("-fprin$@t")]),
        ("git", vec![literal("diff"), expanded("--ext-dif$@f")]),
        ("git", vec![literal("reflog"), expanded("exp$@ire")]),
        ("git", vec![literal("log"), expanded("--outp$@ut=f")]),
        ("git", vec![literal("remote"), expanded("$x")]),
        ("git", vec![expanded("$v"), literal("--output=f")]),
        ("npm", vec![literal("audit"), expanded("f$@ix")]),
        ("rg", vec![expanded("--pr$@e=x")]),
        ("tree", vec![expanded("-$@o")]),
        ("hostname", vec![expanded("--fil$@e=f")]),
        ("printf", vec![literal("-v"), literal("x")]),
        ("printf", vec![literal("-va[x]"), literal("%s")]),
        ("printf", vec![expanded("$fmt")]),
    ] {
        assert!(
            classify_segment(base, &args, base) >= CommandClass::Write,
            "{base} {args:?}"
        );
    }
    for (base, args) in [
        ("apt", vec![expanded("$verb")]),
        ("pacman", vec![expanded("-S$x")]),
        ("pip", vec![expanded("$verb")]),
    ] {
        assert_eq!(
            classify_segment(base, &args, base),
            CommandClass::Install,
            "{base}"
        );
    }
}

#[test]
fn class_lowering_predicates_need_a_literal() {
    assert_eq!(class("git", &["remote", "-v"]), CommandClass::Read);
    assert_eq!(
        classify_segment("git", &[expanded("$verb")], "git"),
        CommandClass::Write
    );
    assert_eq!(
        classify_segment("npm", &[expanded("l$@s")], "npm"),
        CommandClass::Install
    );
    assert_eq!(
        classify_segment("cargo", &[expanded("$verb")], "cargo"),
        CommandClass::Install
    );
    assert_eq!(
        classify_segment("cargo", &[literal("tree"), expanded("$x")], "cargo"),
        CommandClass::Read
    );
    assert_eq!(class("printf", &["%s", "x"]), CommandClass::Read);
    assert_eq!(class("printf", &[]), CommandClass::Read);
}

#[test]
fn expanded_program_or_launcher_operand_takes_the_floor() {
    for command in [
        "$cmd x",
        "\"$(which ls)\" x",
        "env -u $@ cat touch F",
        "env $x",
        "exec -a $@ cat touch F",
        "xargs -I $@ cat touch F",
        "timeout $d cat",
        "nohup $x",
        "env -S \"$x\"",
        "env -S$x",
        "A=1 $cmd",
    ] {
        assert_eq!(source(command), FLOOR_CLASS, "{command}");
    }
    assert_eq!(source("env -u HOME ls"), CommandClass::Read);
    assert_eq!(source("A=$x ls $y"), CommandClass::Read);
    assert_eq!(source("env"), CommandClass::Write);
    assert_eq!(source("env -S"), CommandClass::Write);
    assert_eq!(source("env FOO=1 -i"), CommandClass::Write);
    assert_eq!(
        source("env --split-string='curl x' y"),
        CommandClass::Network
    );
}

#[test]
fn unmodeled_text_redirects_and_tee_set_the_lexed_class() {
    assert_eq!(source("echo 'open"), FLOOR_CLASS);
    assert_eq!(source("f() { ls; }"), FLOOR_CLASS);
    assert_eq!(source("ls > out"), CommandClass::Write);
    assert_eq!(source("ls | /usr/bin/tee x"), CommandClass::Write);
    assert_eq!(source("ls 2>&1"), CommandClass::Write);
    assert_eq!(source("echo $(curl x)"), CommandClass::Network);
    assert_eq!(source(""), CommandClass::Read);
    assert_eq!(source("PATH=/x ls"), CommandClass::Write);
}

#[test]
fn reserved_words_never_become_the_command() {
    for (command, expected) in [
        ("if true; then sudo id; fi", CommandClass::Destructive),
        ("{ sudo id; }", CommandClass::Destructive),
        ("! curl x", CommandClass::Network),
        ("while :; do curl x; done", CommandClass::Network),
        ("until false; do ls; done", CommandClass::Read),
        (
            "if ls; then ls; elif ls; then ls; else ls; fi",
            CommandClass::Read,
        ),
        ("{ ls; }", CommandClass::Read),
        ("'if' x", CommandClass::Write),
        ("fi", CommandClass::Read),
    ] {
        assert_eq!(source(command), expected, "{command}");
    }
}

#[test]
fn tee_as_an_argument_stays_read() {
    assert_eq!(source("echo tee"), CommandClass::Read);
    assert!(classify::runs_tee(&lex(
        "env A=1 /usr/bin/tee x",
        ShellDialect::Posix
    )));
    assert!(!classify::runs_tee(&lex("echo tee", ShellDialect::Posix)));
}

#[test]
fn deeply_nested_env_split_strings_take_the_floor() {
    let command = format!("{}ls", "env -S ".repeat(5000));
    assert_eq!(source(&command), FLOOR_CLASS);
}
