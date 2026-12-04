//! Command-word helpers around the shell lexer.
//!
//! These normalise a command word, recognise a leading environment
//! assignment and encode native PowerShell/cmd quoting into the POSIX form
//! the lexer reads. Every function is pure and none of them expands or
//! evaluates anything.

use std::borrow::Cow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteState {
    None,
    Single,
    Double,
}

/// The last path component of a command word, splitting on both `/` and `\`.
#[must_use]
pub(crate) fn command_basename(command: &str) -> &str {
    command.split(['/', '\\']).next_back().unwrap_or(command)
}

/// The lowercased basename of a command word with a trailing `.exe` removed.
#[must_use]
pub(crate) fn normalized_command_name(command: &str) -> String {
    let command = command_basename(command).to_ascii_lowercase();
    command
        .strip_suffix(".exe")
        .unwrap_or(command.as_str())
        .to_string()
}

/// Returns true if `s` starts with at least one inline env-var
/// assignment of the shape `NAME=...`, where `NAME` begins with an ASCII
/// letter or underscore. Matches any name, so `GIT_SSH=…`, `SSH_ASKPASS=…`, `LD_PRELOAD=…` and
/// `IFS=…` all count; deciding which of them are dangerous is the caller's job.
#[must_use]
pub(crate) fn has_leading_env_assignment(s: &str) -> bool {
    let Some(word) = s.split_whitespace().next() else {
        return false;
    };
    let Some((name, _value)) = word.split_once('=') else {
        return false;
    };
    if name.is_empty() {
        return false;
    }
    // Identifier shape: first char letter or `_`, the rest alphanumeric
    // or `_`. Anything else (e.g. `foo[bar]=`) is not a shell assignment.
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    true
}

/// Translate native literal quoting to the POSIX lexical representation used by
/// the lexer. This never expands variables or evaluates executable expressions.
pub(crate) fn native_command(
    command: &str,
    dialect: tinysecurity_bus::ShellDialect,
) -> Cow<'_, str> {
    use tinysecurity_bus::ShellDialect;
    if dialect == ShellDialect::Posix {
        return Cow::Borrowed(command);
    }
    let mut out = String::with_capacity(command.len());
    let mut quote = QuoteState::None;
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        let escape = match dialect {
            ShellDialect::PowerShell => c == '`' && quote != QuoteState::Single,
            ShellDialect::Cmd => c == '^' && quote == QuoteState::None,
            ShellDialect::Posix => false,
        };
        if escape {
            if let Some(next) = chars.next() {
                // Encode a literal escaped native character without accidentally
                // turning it into a POSIX operator, quote or escape.
                if quote == QuoteState::None || matches!(next, '$' | '`' | '"' | '\\') {
                    out.push('\\');
                }
                out.push(next);
            } else {
                out.push('\\');
            }
            continue;
        }
        match (quote, c) {
            (QuoteState::None, '\'') if dialect == ShellDialect::PowerShell => {
                quote = QuoteState::Single;
            }
            (QuoteState::Single, '\'') => {
                if chars.next_if_eq(&'\'').is_some() {
                    out.push_str("'\\''");
                    continue;
                }
                quote = QuoteState::None;
            }
            (QuoteState::None, '"') => quote = QuoteState::Double,
            (QuoteState::Double, '"') => quote = QuoteState::None,
            (_, '\\') if quote != QuoteState::Single => out.push('\\'),
            (QuoteState::None, '\'') => out.push('\\'),
            _ => {}
        }
        out.push(c);
    }
    Cow::Owned(out)
}
