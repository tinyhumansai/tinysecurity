# command_shell

Reads a shell command string and decides which command class it belongs to.
`CommandScope` (in `command_scope.rs`) is the only caller: its `classify`,
`evaluate`, risk, protected-literal and legacy allowlist checks all read one
lex result per request.

## Modules

| Module | Role |
| --- | --- |
| `lex.rs` | The single lexer. Produces `Lexed`: segments of words, redirect operators and targets, flags, and the text with quoted heredoc bodies removed. |
| `classify.rs` | Maps a `Lexed` to a `CommandClass`: base-command buckets, verb-sensitive tools, launcher walk (`env`, `exec`, `xargs`, `timeout`, …), env split-string. |
| `scan.rs` | Command-word helpers (basename, normalized name, leading assignment) and the PowerShell/cmd quoting encoder that turns native text into the POSIX form the lexer reads. |
| `executor.rs` | Bases that run arbitrary code. |
| `env_guard.rs` | Assignment names that redirect execution of an allowed command. |

## Invariants

1. **One lexer.** Every check reads the same `Lexed`. No check re-scans the
   raw string with its own quoting rules; if the lexer cannot model the text
   it sets `unmodeled` and the class is the floor class.
2. **Hidden execution is structural.** The lexer sets `hidden` for every
   construct that evaluates code the segments do not show on their own:
   command and process substitution, backticks, `${…}`, `$[…]`, `$((…))`
   and a background `&`. `evaluate` refuses `hidden` below `full`.
   Commands inside substitutions are still lexed into segments, so `full`
   classifies them too.
3. **Dynamic words and the floor.** A word is dynamic when the shell may
   change it before running it: a `$` expansion, a backtick, `$'…'`, an
   unquoted glob, or a real brace expansion (a comma or `..` inside braces;
   `{}` and `HEAD@{1}` stay literal). A predicate that raises the class
   treats a dynamic argument as matching; a predicate that lowers it (a
   read-only verb, `git remote -v`, a pacman query flag) needs a literal.
   A dynamic command word, or a dynamic word met while walking a launcher's
   options, leaves the program unknown and takes the floor class.

The floor class is `Destructive`: it asks at every acting tier.

## Unmodeled text

Unbalanced or unterminated text (except a top-level heredoc without its
closing delimiter, which is modeled and consumes its body through the end of
the input), a heredoc delimiter that expands or spans lines, a continued line
in an unquoted heredoc body, an unquoted `(` inside a word (functions,
arrays, `((`), `case` patterns, `${ cmd; }` forms, and nesting deeper than
the lexer's fixed limit.
