//! Immutable command classification and both host execution-policy flows.
use crate::command_shell::{
    classify::{classify_lexed, command_words, runs_tee},
    env_guard::has_dangerous_env_prefix,
    executor::is_command_executor,
    lex::{Lexed, Word, lex},
    scan::{command_basename, has_leading_env_assignment, native_command, normalized_command_name},
};
use crate::{protected_path, resolve_ancestor};
use std::path::{Path, PathBuf};
use tinysecurity_bus::{
    CommandAutonomy, CommandClass, CommandDecision, CommandDenial, CommandExecutionMode,
    CommandGate, CommandPolicy, CommandRequest, CommandRisk, Error, Result,
};
/// Immutable settings; action accounting lives in the registry, not this diagnostic scope.
#[derive(Debug)]
pub struct CommandScope {
    policy: CommandPolicy,
}
impl CommandScope {
    pub(crate) fn new(policy: CommandPolicy) -> Result<Self> {
        if !policy.action_dir.is_absolute()
            || policy.home_dir.as_ref().is_some_and(|p| !p.is_absolute())
            || policy.allowed_commands.len() > 1024
            || policy
                .allowed_commands
                .iter()
                .any(|s| s.is_empty() || s.len() > 256 || s.chars().any(char::is_whitespace))
        {
            return Err(Error::InvalidArguments);
        }
        Ok(Self { policy })
    }
    pub(crate) fn policy(&self) -> &CommandPolicy {
        &self.policy
    }
    /// Classify without reserving an action or authorizing execution.
    /// # Errors
    /// Rejects oversized command input.
    pub fn classify(&self, request: &CommandRequest) -> Result<CommandDecision> {
        let lexed = self.lex_request(request)?;
        Ok(self.decide(request, &lexed))
    }
    pub(crate) fn evaluate(&self, request: &CommandRequest) -> Result<CommandDecision> {
        let lexed = self.lex_request(request)?;
        let mut result = self.decide(request, &lexed);
        if result.denial.is_some() || !self.policy.enabled {
            return Ok(result);
        }
        let hidden = lexed.hidden || self.has_native_execution(&lexed);
        let denial = if self.policy.execution_mode == CommandExecutionMode::Allowlisted {
            // Legacy admission is deliberately independent of the harness class
            // gate. Only the configured risk restrictions raise its allow result.
            result.gate = CommandGate::Allow;
            if !self.allowlisted(&lexed) {
                Some(if self.policy.autonomy == CommandAutonomy::ReadOnly {
                    CommandDenial::ReadOnly
                } else {
                    CommandDenial::Command
                })
            } else if result.risk == CommandRisk::High && self.policy.block_high_risk_commands {
                Some(CommandDenial::HighRisk)
            } else {
                if self.policy.autonomy == CommandAutonomy::Supervised
                    && (result.risk == CommandRisk::High
                        || (result.risk == CommandRisk::Medium
                            && self.policy.require_approval_for_medium_risk))
                {
                    result.gate = CommandGate::Prompt;
                }
                None
            }
        } else if result.gate == CommandGate::Block {
            Some(CommandDenial::ReadOnly)
        } else if self.policy.autonomy != CommandAutonomy::Full && hidden {
            Some(CommandDenial::Command)
        } else {
            None
        };
        if let Some(denial) = denial {
            result.gate = CommandGate::Block;
            result.denial = Some(denial);
        }
        Ok(result)
    }
    fn lex_request(&self, request: &CommandRequest) -> Result<Lexed> {
        if request.command.len() > 1_048_576 {
            return Err(Error::InvalidArguments);
        }
        Ok(self.lex(&request.command))
    }
    fn lex(&self, command: &str) -> Lexed {
        let dialect = self.policy.shell_dialect;
        lex(&native_command(command, dialect), dialect)
    }
    fn decide(&self, request: &CommandRequest, lexed: &Lexed) -> CommandDecision {
        let mut class = classify_lexed(lexed);
        if let Some(declared) = request.declared_class {
            class = class.max(declared);
        }
        let mut result = CommandDecision {
            class,
            risk: Self::risk(lexed),
            gate: self.gate(class),
            denial: None,
        };
        if !self.literals_allowed(lexed) {
            result.gate = CommandGate::Block;
            result.denial = Some(CommandDenial::Protected);
        }
        result
    }
    fn gate(&self, class: CommandClass) -> CommandGate {
        if !self.policy.enabled || class == CommandClass::Read {
            return CommandGate::Allow;
        }
        match self.policy.autonomy {
            CommandAutonomy::ReadOnly => CommandGate::Block,
            CommandAutonomy::Supervised => CommandGate::Prompt,
            CommandAutonomy::Full => {
                if class == CommandClass::Write {
                    CommandGate::Allow
                } else {
                    CommandGate::Prompt
                }
            }
        }
    }
    fn has_native_execution(&self, lexed: &Lexed) -> bool {
        use tinysecurity_bus::ShellDialect;
        match self.policy.shell_dialect {
            ShellDialect::Posix => false,
            ShellDialect::PowerShell => lexed.groups.paren || lexed.groups.brace,
            ShellDialect::Cmd => lexed.groups.paren,
        }
    }
    fn literals_allowed(&self, lexed: &Lexed) -> bool {
        // Raw source literals protect interpreter strings. Decoded shell words
        // protect quoted/escaped argument paths, including native paths with spaces.
        let raw_allowed = lexed
            .shell_text
            .split(|c: char| {
                c.is_whitespace()
                    || matches!(c, '\'' | '"' | '(' | ')' | '[' | ']' | ',' | ';' | '=')
            })
            .all(|word| self.literal_allowed(word));
        raw_allowed
            && lexed
                .segments
                .iter()
                .flat_map(|segment| segment.words.iter().chain(&segment.targets))
                .all(|word| self.literal_allowed(&word.text))
    }
    fn literal_allowed(&self, word: &str) -> bool {
        let word = word.trim_matches(|c| matches!(c, ':' | '<' | '>' | '&' | '|'));
        if word.is_empty() {
            return true;
        }
        let file_url_path = word
            .strip_prefix("file://")
            .and_then(|_| url::Url::parse(word).ok())
            .and_then(|url| url.to_file_path().ok());
        if word.contains("://") && file_url_path.is_none() {
            return true;
        }
        let word = file_url_path.as_ref().map_or_else(
            || word.to_owned(),
            |path| path.to_string_lossy().into_owned(),
        );
        let word = ["${HOME}", "$HOME", "%USERPROFILE%"]
            .iter()
            .find_map(|prefix| word.strip_prefix(prefix).map(|rest| format!("~{rest}")))
            .unwrap_or(word);
        if protected_path(Path::new(&word)) {
            return false;
        }
        let candidate = word
            .strip_prefix("~/")
            .and_then(|tail| self.policy.home_dir.as_ref().map(|home| home.join(tail)))
            .unwrap_or_else(|| PathBuf::from(&word));
        let candidate = if candidate.is_absolute() {
            candidate
        } else {
            self.policy.action_dir.join(candidate)
        };
        !protected_path(&candidate)
            && !resolve_ancestor(&candidate).is_ok_and(|p| protected_path(&p))
    }
    fn risk(lexed: &Lexed) -> CommandRisk {
        let mut saw_medium = lexed.unmodeled;

        for segment in &lexed.segments {
            let mut words = command_words(&segment.words)
                .iter()
                .chain(&segment.targets)
                .skip_while(|word| has_leading_env_assignment(&word.raw));
            let Some(base_raw) = words.next() else {
                continue;
            };
            let base = normalized_command_name(&base_raw.text);
            let args: Vec<String> = words.map(|word| word.text.to_ascii_lowercase()).collect();
            let joined_segment = std::iter::once(base_raw.text.to_ascii_lowercase())
                .chain(args.iter().cloned())
                .collect::<Vec<_>>()
                .join(" ");

            if matches!(
                base.as_str(),
                "mkfs"
                    | "dd"
                    | "shutdown"
                    | "reboot"
                    | "halt"
                    | "poweroff"
                    | "sudo"
                    | "su"
                    | "mount"
                    | "umount"
                    | "iptables"
                    | "ufw"
                    | "firewall-cmd"
                    | "useradd"
                    | "userdel"
                    | "usermod"
                    | "passwd"
            ) {
                return CommandRisk::High;
            }

            if joined_segment.contains("rm -rf /")
                || joined_segment.contains("rm -fr /")
                || joined_segment.contains(":(){:|:&};:")
            {
                return CommandRisk::High;
            }

            let medium = match base.as_str() {
                "git" => args.first().is_some_and(|verb| {
                    matches!(
                        verb.as_str(),
                        "commit"
                            | "push"
                            | "reset"
                            | "clean"
                            | "rebase"
                            | "merge"
                            | "cherry-pick"
                            | "revert"
                            | "branch"
                            | "checkout"
                            | "switch"
                            | "tag"
                    )
                }),
                "npm" | "pnpm" | "yarn" => args.first().is_some_and(|verb| {
                    matches!(
                        verb.as_str(),
                        "install" | "add" | "remove" | "uninstall" | "update" | "publish"
                    )
                }),
                "cargo" => args.first().is_some_and(|verb| {
                    matches!(
                        verb.as_str(),
                        "add" | "remove" | "install" | "clean" | "publish"
                    )
                }),
                "touch" | "mkdir" | "mv" | "cp" | "ln" | "rm" | "chmod" | "chown" | "curl"
                | "wget" | "nc" | "ncat" | "netcat" | "scp" | "ssh" | "ftp" | "telnet" => true,
                _ => false,
            };

            let medium = medium || is_command_executor(base.as_str());

            saw_medium |= medium;
        }

        if saw_medium {
            CommandRisk::Medium
        } else {
            CommandRisk::Low
        }
    }

    /// Legacy supervised allowlist query; never authorizes execution or consumes a budget.
    #[must_use]
    pub fn is_command_allowed(&self, command: &str) -> bool {
        self.allowlisted(&self.lex(command))
    }

    fn allowlisted(&self, lexed: &Lexed) -> bool {
        if !self.policy.enabled {
            return true;
        }
        match self.policy.autonomy {
            CommandAutonomy::ReadOnly => return false,
            CommandAutonomy::Full => return true,
            CommandAutonomy::Supervised => {}
        }
        if self.has_native_execution(lexed)
            || lexed.hidden
            || lexed.unmodeled
            || lexed.writes()
            || runs_tee(lexed)
        {
            return false;
        }
        for segment in &lexed.segments {
            let source = segment
                .words
                .iter()
                .map(|word| word.raw.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            if has_leading_env_assignment(&source) || has_dangerous_env_prefix(&source) {
                return false;
            }
            let Some(first) = segment.words.first() else {
                continue;
            };
            if first.dynamic {
                return false;
            }
            let base_cmd = command_basename(&first.text);
            if base_cmd.is_empty() {
                continue;
            }
            if !self
                .policy
                .allowed_commands
                .iter()
                .any(|allowed| allowed == base_cmd)
            {
                return false;
            }
            let args: Vec<Word> = segment.words[1..]
                .iter()
                .map(|word| Word {
                    text: word.text.to_ascii_lowercase(),
                    ..word.clone()
                })
                .collect();
            if !Self::is_args_safe(base_cmd, &args) {
                return false;
            }
        }
        lexed
            .segments
            .iter()
            .any(|segment| !segment.words.is_empty())
    }

    fn is_args_safe(base: &str, args: &[Word]) -> bool {
        let base = base.to_ascii_lowercase();
        if is_command_executor(base.as_str()) {
            return false;
        }

        match base.as_str() {
            "find" => !args.iter().any(|arg| {
                arg.dynamic || matches!(arg.text.as_str(), "-exec" | "-ok" | "-execdir" | "-okdir")
            }),
            "git" => !args.iter().any(|word| {
                let arg = word.text.as_str();
                word.dynamic
                    || arg == "config"
                    || arg.starts_with("config.")
                    || arg == "alias"
                    || arg.starts_with("alias.")
                    || arg == "-c"
            }),
            "date" => args.is_empty(),
            _ => true,
        }
    }
}

#[cfg(test)]
#[path = "command_scope_tests.rs"]
mod tests;
