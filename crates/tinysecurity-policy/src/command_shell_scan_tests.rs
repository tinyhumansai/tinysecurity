use super::*;
// Tests for the command-word helpers and the native quoting encoder.

use scan::{command_basename, has_leading_env_assignment, normalized_command_name};

#[test]
fn basename_handles_both_separators() {
    assert_eq!(command_basename("/usr/bin/git"), "git");
    assert_eq!(command_basename(r"C:\Windows\System32\cmd.exe"), "cmd.exe");
    assert_eq!(command_basename("git"), "git");
    assert_eq!(command_basename(""), "");
    assert_eq!(command_basename("/bin/"), "");
}

#[test]
fn normalized_name_lowercases_and_strips_exe() {
    assert_eq!(normalized_command_name("/usr/bin/GIT"), "git");
    assert_eq!(
        normalized_command_name(r"C:\x\PowerShell.EXE"),
        "powershell"
    );
    assert_eq!(normalized_command_name("python3"), "python3");
    assert_eq!(normalized_command_name("a.exe.exe"), "a.exe");
}

#[test]
fn leading_env_assignment_shape() {
    assert!(has_leading_env_assignment("FOO=bar cmd"));
    assert!(has_leading_env_assignment("  _x1=1 cmd"));
    assert!(has_leading_env_assignment("LD_PRELOAD=/x ls"));
    assert!(has_leading_env_assignment("A= cmd"));
    assert!(!has_leading_env_assignment("cmd FOO=bar"));
    assert!(!has_leading_env_assignment("=bar cmd"));
    assert!(!has_leading_env_assignment("1A=b cmd"));
    assert!(!has_leading_env_assignment("foo[bar]=1 cmd"));
    assert!(!has_leading_env_assignment("git log"));
    assert!(!has_leading_env_assignment(""));
}

#[test]
fn native_shell_literals_round_trip_through_the_lexical_representation() {
    use lex::lex;
    use scan::native_command;
    use tinysecurity_bus::ShellDialect;
    let words = |encoded: &str| {
        let lexed = lex(encoded, ShellDialect::PowerShell);
        (!lexed.unmodeled).then(|| {
            lexed.segments[0]
                .words
                .iter()
                .map(|word| word.text.clone())
                .collect::<Vec<String>>()
        })
    };
    for (dialect, source, expected) in [
        (
            ShellDialect::PowerShell,
            "echo 'it''s (data)'",
            "it's (data)",
        ),
        (ShellDialect::PowerShell, "echo \"(data)\"", "(data)"),
        (ShellDialect::PowerShell, "echo `(data`)", "(data)"),
        (ShellDialect::PowerShell, "echo \"a`\"b\"", "a\"b"),
        (
            ShellDialect::PowerShell,
            "echo 'C:\\ordinary'",
            "C:\\ordinary",
        ),
        (ShellDialect::Cmd, "echo 'literal'", "'literal'"),
        (ShellDialect::Cmd, "echo ^(data^)", "(data)"),
        (ShellDialect::Cmd, "echo \"a^b\"", "a^b"),
    ] {
        let encoded = native_command(source, dialect);
        assert_eq!(words(&encoded), Some(vec!["echo".into(), expected.into()]));
    }
    assert_eq!(
        words(&native_command("echo trailing^", ShellDialect::Cmd)),
        None
    );
    assert_eq!(
        native_command("echo ordinary", ShellDialect::Posix),
        "echo ordinary"
    );
}
