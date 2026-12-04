//! Base-command classification: the read/write/network/install/destructive
//! bucket lists and verb-sensitive VCS / package-manager handling, applied
//! to the segments of a [`Lexed`] command.

use super::executor::is_command_executor;
use super::lex::{Lexed, Word, lex};
use super::scan::normalized_command_name;

use tinysecurity_bus::{CommandClass, ShellDialect};

/// The class of a command whose program or arguments cannot be known before
/// the shell runs it. It asks at every acting tier.
pub(crate) const FLOOR_CLASS: CommandClass = CommandClass::Destructive;

/// Provably read-only command bases (cross-platform union). A base **not** in
/// this set — and not a recognized network/destructive/executor command, nor a
/// read-only verb of git/npm/cargo — falls through to [`CommandClass::Write`]
/// (the classifier is fail-closed). Conservative on purpose: anything that can
/// write a file under a common flag is intentionally omitted (`sort -o`, `tee`).
const READ_ONLY_BASES: &[&str] = &[
    // POSIX inspection / read-only coreutils
    "ls",
    "cat",
    "pwd",
    "echo",
    "printf",
    "wc",
    "head",
    "tail",
    "date",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "which",
    "whoami",
    "id",
    "hostname",
    "uname",
    "printenv",
    "stat",
    "file",
    "du",
    "df",
    "tree",
    "realpath",
    "readlink",
    "dirname",
    "basename",
    "cmp",
    "true",
    "false",
    "sleep",
    "seq",
    "tty",
    "groups",
    "locale",
    "ps",
    "top",
    "free",
    "uptime",
    "lsblk",
    "lscpu",
    "cut",
    // NOTE: OS-native launchers (`open`, `xdg-open`, `start`) are deliberately
    // NOT in the read-only set. `classify_command` only sees the base command,
    // not its args, and these launchers can open arbitrary `https://` URLs and
    // custom URI handlers — i.e. trigger outbound network / system actions — so
    // treating them as `Read` (no approval) is too broad. App launching now
    // goes through the dedicated `launch_app` tool, which is scoped to named
    // applications only and carries no shell-arg ambiguity.
    // Windows cmd / PowerShell read verbs + common aliases
    "dir",
    "type",
    "where",
    "whereis",
    "get-childitem",
    "gci",
    "get-content",
    "gc",
    "get-location",
    "gl",
    "select-string",
    "sls",
    "measure-object",
    "get-item",
    "gi",
    "test-path",
    "resolve-path",
    "get-command",
    "gcm",
    "get-process",
];

/// Commands that reach the network. Always-ask in every acting tier.
const NETWORK_BASES: &[&str] = &[
    "curl",
    "wget",
    "ssh",
    "scp",
    "sftp",
    "rsync",
    "nc",
    "ncat",
    "netcat",
    "telnet",
    "ftp",
    "tftp",
    "socat",
    // Windows / PowerShell
    "invoke-webrequest",
    "iwr",
    "invoke-restmethod",
    "irm",
    "start-bitstransfer",
    "bitsadmin",
];

/// Catastrophic / irreversible / privilege / system-control bases. Always-ask
/// in every acting tier (Full included). Coarse on the broad Windows verbs
/// (`reg`/`net`/`sc`) — over-prompting there is the safe default.
const DESTRUCTIVE_BASES: &[&str] = &[
    // POSIX privilege / disk / system-control
    "sudo",
    "su",
    "doas",
    "dd",
    "mkfs",
    "fdisk",
    "sfdisk",
    "parted",
    "wipefs",
    "shred",
    "shutdown",
    "reboot",
    "halt",
    "poweroff",
    "init",
    "telinit",
    "mount",
    "umount",
    "swapoff",
    "iptables",
    "ip6tables",
    "nft",
    "ufw",
    "firewall-cmd",
    "useradd",
    "userdel",
    "usermod",
    "groupadd",
    "groupdel",
    "passwd",
    "chpasswd",
    "visudo",
    "modprobe",
    "insmod",
    "rmmod",
    // Windows / PowerShell
    "format",
    "diskpart",
    "bcdedit",
    "takeown",
    "cipher",
    "vssadmin",
    "reg",
    "regedit",
    "runas",
    "sc",
    "net",
    "set-executionpolicy",
    "stop-computer",
    "restart-computer",
    "clear-disk",
    "format-volume",
    "remove-partition",
    "disable-computerrestore",
];

/// Git subcommands that only read repository state. Anything else — including
/// `commit`/`push`/`branch`/`config`/unknown/bare `git` — is fail-closed to
/// `Write`.
const GIT_READ_VERBS: &[&str] = &[
    "status",
    "log",
    "diff",
    "show",
    "remote",
    "describe",
    "blame",
    "ls-files",
    "ls-tree",
    "rev-parse",
    "cat-file",
    "shortlog",
    "reflog",
    "rev-list",
    "name-rev",
    "var",
    "check-ignore",
    "check-attr",
    "verify-commit",
    "count-objects",
    "fsck",
    "whatchanged",
    "grep",
    "version",
    "help",
];

const DANGEROUS_ENV_NAMES: &[&str] = &[
    "BASH_ENV",
    "BAT_PAGER",
    "BROWSER",
    "DYLD_FORCE_FLAT_NAMESPACE",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "EDITOR",
    "ENV",
    "GIT_EDITOR",
    "GIT_EXTERNAL_DIFF",
    "GIT_EXTERNAL_FILTER",
    "GIT_PAGER",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "IFS",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "LESS",
    "LESSCLOSE",
    "LESSOPEN",
    "MANOPT",
    "MANPAGER",
    "PAGER",
    "PATH",
    "PROMPT_COMMAND",
    "PS1",
    "PS2",
    "PS3",
    "PS4",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "SHELL",
    "VISUAL",
];

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

fn launcher_value_options(name: &str) -> Option<&'static [&'static str]> {
    Some(match name {
        "env" => &["-u", "--unset", "-C", "--chdir"],
        "timeout" => &["-s", "--signal", "-k", "--kill-after"],
        "nice" => &["-n", "--adjustment"],
        "stdbuf" => &["-i", "-o", "-e"],
        "xargs" => &["-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a"],
        "time" => &["-f", "-o"],
        "exec" => &["-a"],
        "nohup" | "command" => &[],
        _ => return None,
    })
}

const OPENING_RESERVED_WORDS: &[&str] = &[
    "!", "{", "if", "then", "else", "elif", "do", "while", "until",
];
const CLOSING_RESERVED_WORDS: &[&str] = &["}", "fi", "done", "esac"];

/// The words of a segment after the reserved words that open or close a
/// compound command; empty when the segment is only such words.
pub(crate) fn command_words(words: &[Word]) -> &[Word] {
    let reserved = |word: &Word, list: &[&str]| {
        !word.quoted && !word.dynamic && list.contains(&word.text.as_str())
    };
    let mut rest = words;
    while let Some((first, tail)) = rest.split_first()
        && reserved(first, OPENING_RESERVED_WORDS)
    {
        rest = tail;
    }
    if rest
        .first()
        .is_some_and(|word| reserved(word, CLOSING_RESERVED_WORDS))
    {
        return &[];
    }
    rest
}

/// The program a segment runs cannot be known until the shell expands a word.
struct Unresolved;

fn effective_command(words: &[Word]) -> Result<(String, &[Word]), Unresolved> {
    let (mut name, mut args, mut rest) = (String::new(), &words[..0], words);
    while let Some((first, tail)) = rest.split_first() {
        if is_assignment(&first.raw) {
            rest = tail;
            continue;
        }
        if first.dynamic {
            return Err(Unresolved);
        }
        name = normalized_command_name(&first.text);
        args = tail;
        let Some(options) = launcher_value_options(&name) else {
            break;
        };
        let mut operand = 0;
        while let Some(word) = tail.get(operand) {
            if word.dynamic {
                return Err(Unresolved);
            }
            if options.contains(&word.text.as_str()) {
                if tail.get(operand + 1).is_some_and(|value| value.dynamic) {
                    return Err(Unresolved);
                }
                operand += 2;
            } else if word.text.starts_with('-') || is_assignment(&word.raw) {
                operand += 1;
            } else {
                break;
            }
        }
        if name == "timeout" {
            if tail.get(operand).is_some_and(|duration| duration.dynamic) {
                return Err(Unresolved);
            }
            operand += 1;
        }
        rest = tail.get(operand..).unwrap_or_default();
    }
    Ok((name, args))
}

fn env_split_string(words: &[Word]) -> Result<Option<String>, Unresolved> {
    let Some(position) = words.iter().position(|word| !is_assignment(&word.raw)) else {
        return Ok(None);
    };
    let launcher = &words[position];
    if launcher.dynamic || normalized_command_name(&launcher.text) != "env" {
        return Ok(None);
    }
    let mut rest = words[position + 1..].iter();
    while let Some(word) = rest.next() {
        if word.dynamic {
            return Err(Unresolved);
        }
        let text = word.text.as_str();
        let split = if text == "-S" || text == "--split-string" {
            match rest.next() {
                Some(value) if value.dynamic => return Err(Unresolved),
                value => value.map(|value| value.text.clone()),
            }
        } else if let Some(value) = text.strip_prefix("--split-string=") {
            Some(value.to_owned())
        } else if let Some(value) = text.strip_prefix("-S") {
            Some(value.to_owned())
        } else if launcher_value_options("env").is_some_and(|options| options.contains(&text)) {
            rest.next();
            continue;
        } else if text.starts_with('-') || is_assignment(&word.raw) {
            continue;
        } else {
            return Ok(None);
        };
        let tail = rest.map(|word| word.raw.as_str()).collect::<Vec<_>>();
        return Ok(split.map(|command| format!("{command} {}", tail.join(" "))));
    }
    Ok(None)
}

/// Classify every segment of a lexed command. Unmodeled text takes the floor
/// class; an output redirect or `tee` lifts the result to at least `Write`.
pub(crate) fn classify_lexed(lexed: &Lexed) -> CommandClass {
    classify_nested(lexed, 0)
}

/// Whether some segment launches `tee`.
pub(crate) fn runs_tee(lexed: &Lexed) -> bool {
    lexed.segments.iter().any(|segment| {
        effective_command(command_words(&segment.words)).is_ok_and(|(base, _)| base == "tee")
    })
}

const MAX_SPLIT_DEPTH: usize = 16;

fn classify_nested(lexed: &Lexed, depth: usize) -> CommandClass {
    if lexed.unmodeled {
        return FLOOR_CLASS;
    }
    let mut class = lexed
        .segments
        .iter()
        .map(|segment| classify_words(&segment.words, depth))
        .max()
        .unwrap_or(CommandClass::Read);
    if lexed.writes() {
        class = class.max(CommandClass::Write);
    }
    class
}

/// Classify the command actually launched by one segment, including env
/// assignments, env split-string and standard command launchers.
fn classify_words(words: &[Word], depth: usize) -> CommandClass {
    let command = command_words(words);
    if command.is_empty() && !words.is_empty() {
        return CommandClass::Read;
    }
    let words = command;
    match env_split_string(words) {
        Ok(Some(command)) => {
            if depth >= MAX_SPLIT_DEPTH {
                return FLOOR_CLASS;
            }
            return classify_nested(&lex(&command, ShellDialect::Posix), depth + 1)
                .max(CommandClass::Write);
        }
        Ok(None) => {}
        Err(Unresolved) => return FLOOR_CLASS,
    }
    let Ok((base, args)) = effective_command(words) else {
        return FLOOR_CLASS;
    };
    let args = args
        .iter()
        .map(|word| Word {
            text: word.text.to_ascii_lowercase(),
            ..word.clone()
        })
        .collect::<Vec<_>>();
    let joined = words
        .iter()
        .map(|word| word.text.as_str())
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let mut class = classify_segment(&base, &args, &joined);
    if words.iter().any(|word| {
        is_assignment(&word.raw)
            && word.raw.split_once('=').is_some_and(|(name, _)| {
                let upper = name.to_ascii_uppercase();
                DANGEROUS_ENV_NAMES.contains(&upper.as_str()) || upper.starts_with("GIT_CONFIG")
            })
    }) {
        class = class.max(CommandClass::Write);
    }
    class
}

/// True when any argument matches `predicate` or could expand into a match.
fn raises(args: &[Word], predicate: impl Fn(&str) -> bool) -> bool {
    args.iter().any(|arg| arg.dynamic || predicate(&arg.text))
}

fn literal_is(word: Option<&Word>, expected: &str) -> bool {
    word.is_some_and(|word| !word.dynamic && word.text == expected)
}

/// npm/pnpm/yarn read-only subcommands. `install`/`run`/`test`/`exec` (which
/// run arbitrary scripts) and unknown verbs are fail-closed to `Write`.
const NODE_PKG_READ_VERBS: &[&str] = &[
    "ls", "list", "view", "info", "outdated", "ping", "whoami", "help", "why", "audit", "doctor",
];

/// cargo read-only subcommands. `build`/`run`/`test`/`check` compile and may
/// run build scripts, so they are fail-closed to `Write`.
const CARGO_READ_VERBS: &[&str] = &["tree", "metadata", "search", "info", "version", "help"];

/// Detect a pacman *install/upgrade* from its bundled operation flag.
///
/// pacman packs its operation and modifiers into a single flag (`-Syu`, `-Ss`),
/// and `args` reach us already lowercased — so the `-S` (sync) operation is
/// indistinguishable from a literal `-s` by case alone. We therefore key off
/// the *modifier* letters instead of a blanket `starts_with("-s")`, which would
/// over-match every read-only `-S` query: a `-S`-family flag mutates the host
/// only when it carries none of pacman's read-only query modifiers — search
/// (`s`), info (`i`), list (`l`), groups (`g`) or print (`p`). So `-S pkg`,
/// `-Sy`, `-Syu` are installs while `-Ss`/`-Si`/`-Sl`/`-Sg`/`-Sp` are reads.
fn is_pacman_install(args: &[Word]) -> bool {
    raises(args, |a| {
        a.strip_prefix("-s")
            .is_some_and(|modifiers| !modifiers.contains(['s', 'i', 'l', 'g', 'p']))
    })
}

/// Detect a package-manager *install* invocation. These mutate the host /
/// global environment, so they are the always-ask `Install` bucket (even in
/// Full) — the same gate the dedicated `install_tool` enforces, applied to the
/// shell escape hatch. Project-local installs (`npm install` without `-g`,
/// `cargo add`) are ordinary `Write`s and are deliberately NOT matched here.
/// `args` are already lowercased by the caller; an expanded word counts as
/// any needle.
fn is_install_command(base: &str, args: &[Word]) -> bool {
    let has = |needle: &str| raises(args, |a| a == needle);
    let first_is = |verb: &str| args.first().is_some_and(|a| a.dynamic || a.text == verb);
    match base {
        // System package managers.
        "pacman" => is_pacman_install(args),
        "apk" => has("add"),
        "apt" | "apt-get" | "dnf" | "yum" | "zypper" | "brew" | "snap" | "flatpak" | "winget"
        | "choco" | "scoop" => has("install"),
        // Language package managers — host/global-modifying installs only.
        "pip" | "pip3" | "pipx" | "gem" | "go" | "cargo" => first_is("install"),
        "npm" | "pnpm" => {
            (has("install") || has("i") || has("add")) && (has("-g") || has("--global"))
        }
        "yarn" => has("global"),
        _ => false,
    }
}

/// Classify a single already-split shell segment. `base` is the normalized
/// (lowercased, `.exe`-stripped, basename-only) program name; `args` are the
/// lowercased remaining words; `joined` is the lowercased segment used for
/// pattern matching. A predicate that raises the class treats an expanded
/// argument as a match; one that lowers it needs a literal. Fail-closed: an
/// unrecognized base resolves to `Write`.
#[must_use]
pub(crate) fn classify_segment(base: &str, args: &[Word], joined: &str) -> CommandClass {
    // Catastrophic patterns first — they win regardless of the base command.
    if joined.contains("rm -rf /") || joined.contains("rm -fr /") || joined.contains(":(){:|:&};:")
    {
        return CommandClass::Destructive;
    }
    if DESTRUCTIVE_BASES.contains(&base) {
        return CommandClass::Destructive;
    }
    if NETWORK_BASES.contains(&base) {
        return CommandClass::Network;
    }
    // Package installs mutate the host → always-ask Install bucket (closes the
    // shell escape hatch around `install_tool`).
    if is_install_command(base, args) {
        return CommandClass::Install;
    }
    // Interpreters / code executors run arbitrary code. Fail-closed to Write
    // (not Destructive) so Full can still run code while Supervised prompts.
    if is_command_executor(base) {
        return CommandClass::Write;
    }
    // `find` is read-only unless it executes commands, deletes, or writes
    // files. -fprintf / -fprint / -fprint0 / -fls write their output to a
    // named file rather than stdout, so they are Write alongside -delete.
    if base == "find" {
        if raises(args, |a| {
            matches!(
                a,
                "-exec"
                    | "-execdir"
                    | "-ok"
                    | "-okdir"
                    | "-delete"
                    | "-fprintf"
                    | "-fprint"
                    | "-fprint0"
                    | "-fls"
            )
        }) {
            return CommandClass::Write;
        }
        return CommandClass::Read;
    }
    if base == "git" {
        let sub = args.get(1);
        if literal_is(args.first(), "remote")
            && sub.is_some_and(|s| {
                s.dynamic || !matches!(s.text.as_str(), "-v" | "--verbose" | "show" | "get-url")
            })
            || literal_is(args.first(), "reflog")
                && sub.is_some_and(|s| s.dynamic || matches!(s.text.as_str(), "expire" | "delete"))
            || raises(args, |a| {
                a == "--config-env" || a.starts_with("--config-env=") || a == "--ext-diff"
            })
            || args
                .first()
                .is_some_and(|a| a.dynamic || matches!(a.text.as_str(), "diff" | "log"))
                && raises(args, |a| a == "--output" || a.starts_with("--output="))
        {
            return CommandClass::Write;
        }
    }
    if matches!(base, "npm" | "pnpm" | "yarn")
        && literal_is(args.first(), "audit")
        && raises(args, |a| a == "fix")
    {
        return CommandClass::Write;
    }
    if base == "rg" && raises(args, |a| a == "--pre" || a.starts_with("--pre="))
        || base == "tree" && raises(args, |a| a == "-o")
        || base == "hostname" && raises(args, |a| !a.starts_with('-') || a.starts_with("--file"))
        || base == "printf"
            && args
                .first()
                .is_some_and(|a| a.dynamic || a.text.starts_with("-v"))
    {
        return CommandClass::Write;
    }
    // Verb-sensitive VCS / package tools.
    if base == "git" {
        return verb_class(args, GIT_READ_VERBS);
    }
    if matches!(base, "npm" | "pnpm" | "yarn") {
        return verb_class(args, NODE_PKG_READ_VERBS);
    }
    if base == "cargo" {
        return verb_class(args, CARGO_READ_VERBS);
    }
    if READ_ONLY_BASES.contains(&base) {
        return CommandClass::Read;
    }
    // Fail closed: unknown or known-mutating base → Write.
    CommandClass::Write
}

/// `Read` when the first subcommand word is literally in `read_verbs`, else
/// fail-closed `Write`.
fn verb_class(args: &[Word], read_verbs: &[&str]) -> CommandClass {
    match args.first() {
        Some(verb) if !verb.dynamic && read_verbs.contains(&verb.text.as_str()) => {
            CommandClass::Read
        }
        _ => CommandClass::Write,
    }
}
