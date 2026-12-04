use super::*;
// Tests for the shell lexer every command check reads.

use lex::{Lexed, lex};
use tinysecurity_bus::ShellDialect;

fn posix(command: &str) -> Lexed {
    lex(command, ShellDialect::Posix)
}

fn segs(command: &str) -> Vec<Vec<String>> {
    let lexed = posix(command);
    assert!(!lexed.unmodeled, "{command:?}");
    lexed
        .segments
        .iter()
        .map(|segment| segment.words.iter().map(|w| w.text.clone()).collect())
        .collect()
}

fn modeled_text(command: &str) -> String {
    let lexed = posix(command);
    assert!(!lexed.unmodeled, "{command:?}");
    lexed.shell_text
}

fn dynamic(command: &str) -> Vec<bool> {
    posix(command)
        .segments
        .last()
        .map_or_else(Vec::new, |segment| segment.words.clone())
        .iter()
        .map(|w| w.dynamic)
        .collect()
}

#[test]
fn splits_on_every_control_operator() {
    assert_eq!(segs("a; b"), [["a"], ["b"]]);
    assert_eq!(segs("a\nb"), [["a"], ["b"]]);
    assert_eq!(segs("a | b"), [["a"], ["b"]]);
    assert_eq!(segs("a |& b"), [["a"], ["b"]]);
    assert_eq!(segs("a && b"), [["a"], ["b"]]);
    assert_eq!(segs("a || b"), [["a"], ["b"]]);
    assert_eq!(segs("a & b"), [["a"], ["b"]]);
    assert_eq!(segs("a;;b"), [["a"], ["b"]]);
    assert_eq!(segs("  ;  ;\n"), Vec::<Vec<String>>::new());
    assert_eq!(segs(""), Vec::<Vec<String>>::new());
}

#[test]
fn quotes_and_escapes_hide_operators() {
    assert_eq!(
        segs(r#"sqlite3 db "SELECT 1; SELECT 2;""#),
        [["sqlite3", "db", "SELECT 1; SELECT 2;"]]
    );
    assert_eq!(segs("echo 'a | b && c'"), [["echo", "a | b && c"]]);
    assert_eq!(segs(r"echo a\; b"), [["echo", "a;", "b"]]);
    assert_eq!(segs(r#"echo "a\"; b""#), [["echo", "a\"; b"]]);
    assert_eq!(segs(r"echo 'a\'; b"), [vec!["echo", "a\\"], vec!["b"]]);
    assert_eq!(segs(r"echo \>& b"), [vec!["echo", ">"], vec!["b"]]);
    assert_eq!(segs("c''url x"), [["curl", "x"]]);
}

#[test]
fn background_operator_is_hidden_but_descriptor_duplication_is_not() {
    for command in ["sleep 9 &", "a & b", "cmd 2>&1 &", r"echo \>& touch F"] {
        assert!(posix(command).hidden, "{command}");
    }
    for command in [
        "cmd 2>&1",
        "cmd >&2",
        "cmd &>out.log",
        "cmd &>>out.log",
        "a && b",
        "echo 'a & b'",
        r#"echo "a & b""#,
        r"echo a\&b",
    ] {
        assert!(!posix(command).hidden, "{command}");
    }
}

#[test]
fn redirects_are_operators_with_targets() {
    let lexed = posix("cat 0</etc/shadow 2>>log >|out <>rw <&3 >&- x");
    assert_eq!(lexed.redirects, ["<", ">>", ">|", "<>", "<&", ">&"]);
    let segment = &lexed.segments[0];
    assert_eq!(segment.words.len(), 2);
    let targets: Vec<_> = segment.targets.iter().map(|w| w.text.as_str()).collect();
    assert_eq!(targets, ["/etc/shadow", "log", "out", "rw", "3", "-"]);
    assert!(lexed.writes());
    let named = posix("{fd}>/tmp/x {a1}<in {1x}>y sudo id");
    let words: Vec<_> = named.segments[0]
        .words
        .iter()
        .map(|w| w.text.as_str())
        .collect();
    assert_eq!(words, ["{1x}", "sudo", "id"]);
    assert_eq!(named.redirects, [">", "<", ">"]);
    assert!(!posix("cat < in").writes());
    assert!(posix("echo hi>out").writes());
    assert!(!posix("echo '>' \\>").writes());
    let here = posix("cat <<< 'plain'\necho $(whoami)");
    assert_eq!(here.redirects, ["<<<"]);
    assert!(here.hidden);
    assert!(here.segments.iter().any(|s| s.words[0].text == "whoami"));
}

#[test]
fn redirect_without_a_target_is_unmodeled() {
    for command in [
        "echo >",
        "echo > ;",
        "echo >\nx",
        "echo > > f",
        "cat <",
        "a >|",
    ] {
        assert!(posix(command).unmodeled, "{command}");
    }
}

#[test]
fn code_evaluating_expansions_are_hidden() {
    for command in [
        "echo $(id)",
        "echo `id`",
        "echo \"`id`\"",
        "diff <(a) <(b)",
        "tee >(cat)",
        "echo ${HOME}",
        "echo $[1+1]",
        "echo $((1+1))",
        "echo \"$(id)\"",
        "echo ${x:-$(id)}",
        "cat <<EOF\n$(y)\nEOF",
        "cat <<EOF\n`y`\nEOF",
    ] {
        let lexed = posix(command);
        assert!(lexed.hidden && !lexed.unmodeled, "{command}");
    }
    for command in [
        "echo '$(id)' '`id`' '${x}'",
        "echo $HOME \"$PATH\" $1 $@ $?",
        "cat <<'EOF'\nChicken & Spinach `x` $(y)\nEOF",
        "echo a > out.txt",
        "echo \\$HOME",
        "echo $ x",
    ] {
        let lexed = posix(command);
        assert!(!lexed.hidden && !lexed.unmodeled, "{command}");
    }
}

#[test]
fn commands_inside_substitutions_become_segments() {
    let lexed = posix("echo $(curl x; sudo id) `rm f` <(wget y) \"$(nc z)\"");
    let bases: Vec<_> = lexed
        .segments
        .iter()
        .map(|s| s.words[0].text.as_str())
        .collect();
    for base in ["curl", "sudo", "rm", "wget", "nc", "echo"] {
        assert!(bases.contains(&base), "{base}: {bases:?}");
    }
    let nested = posix("echo $(echo $(touch deep))");
    assert!(nested.segments.iter().any(|s| s.words[0].text == "touch"));
    let quoted = posix("echo `echo \\`touch q\\``");
    assert!(quoted.segments.iter().any(|s| s.words[0].text == "touch"));
    let subshell = posix("(cd x && curl y) > out");
    assert_eq!(subshell.segments.len(), 3);
}

#[test]
fn balanced_expansions_never_open_a_heredoc() {
    assert_eq!(segs("echo $[1<<\"2\"]\ntouch F")[1], ["touch", "F"]);
    assert_eq!(segs("echo $((1<<2))\ntouch F")[1], ["touch", "F"]);
    assert_eq!(segs("echo ${x:-<<'A'}\ntouch F")[1], ["touch", "F"]);
    assert_eq!(segs("echo $[ \"a[\\$\"\"(touch F)]\" ]").len(), 1);
    assert_eq!(segs("echo ${x:-'}'}\ntouch F")[1], ["touch", "F"]);
    assert_eq!(segs("echo ${x:-\\}}\ntouch F")[1], ["touch", "F"]);
    assert_eq!(
        segs("echo $((`id` + $(id)))\ntouch F").last(),
        Some(&vec!["touch".to_owned(), "F".to_owned()])
    );
}

#[test]
fn comments_end_at_the_newline() {
    assert_eq!(
        segs("echo hi # it's\ntouch F"),
        [["echo", "hi"], ["touch", "F"]]
    );
    assert_eq!(
        segs("echo ok;# <<'EOF'\ntouch F"),
        [["echo", "ok"], ["touch", "F"]]
    );
    assert_eq!(segs("echo a#b"), [["echo", "a#b"]]);
    assert_eq!(segs("echo $(id # c\n) x")[1], ["echo", "$(id # c\n)", "x"]);
}

#[test]
fn line_continuations_join_words() {
    assert_eq!(segs("find . -ex\\\nec x"), [["find", ".", "-exec", "x"]]);
    assert_eq!(segs("echo \"a\\\nb\""), [["echo", "ab"]]);
    assert_eq!(segs("echo \\\n x"), [["echo", "x"]]);
}

#[test]
fn dynamic_words_are_marked() {
    assert_eq!(dynamic("echo -ex$@ec x"), [false, true, false]);
    assert_eq!(
        dynamic("echo $HOME \"$x\" ${y} $1 $'a' $\"b\""),
        [false, true, true, true, true, true, true]
    );
    assert_eq!(
        dynamic("ls *.md a?c [ab] x[1]"),
        [false, true, true, true, true]
    );
    assert_eq!(
        dynamic("e -exe{c,c} {1..3} {} HEAD@{1} {a}"),
        [false, true, true, false, false, false]
    );
    assert_eq!(
        dynamic("e [ -f x ] '*' \\? \"$\" a$"),
        [
            false, false, false, false, false, false, false, false, false
        ]
    );
    assert_eq!(
        dynamic("e `id` $(id) $((1)) $[1]"),
        [false, true, true, true, true]
    );
}

#[test]
fn ansi_and_locale_quotes_stay_one_word() {
    assert_eq!(segs("echo $'a\\'b' x").len(), 1);
    assert_eq!(segs("echo $'a\\'b' x")[0].len(), 3);
    assert_eq!(segs("echo $\"a b\" x")[0].len(), 3);
    assert!(posix("echo $'open").unmodeled);
}

#[test]
fn unmodeled_text_keeps_the_whole_input() {
    for command in [
        "echo 'open",
        "echo \"open",
        "echo $(open",
        "echo `open",
        "echo ${open",
        "echo $[open",
        "echo trailing\\",
        "f() { x; }",
        "a=(1 2)",
        "(( x = 1 ))",
        "echo )",
        "x (y)",
        "case a in a) b;; esac",
        "echo ${ id; }",
        "echo ${| id; }",
        "echo $(echo 'x)",
        "echo ${x:-'open}",
    ] {
        let lexed = posix(command);
        assert!(lexed.unmodeled, "{command}");
        assert_eq!(lexed.shell_text, command);
    }
}

#[test]
fn deep_nesting_is_unmodeled() {
    let deep = format!("{}x{}", "$(".repeat(100), ")".repeat(100));
    assert!(posix(&deep).unmodeled);
    let brackets = format!("echo {}1{}", "$[".repeat(100), "]".repeat(100));
    assert!(posix(&brackets).unmodeled);
    let fine = format!("{}x{}", "$(".repeat(10), ")".repeat(10));
    assert!(!posix(&fine).unmodeled);
}

const MEAL_PLAN: &str = "cat > out/meal_plan.md << 'EOF'\n\
                         # Dinners\n\
                         - Chicken & Spinach\n\
                         - `backtick` and $(subshell)\n\
                         EOF";

#[test]
fn quoted_heredoc_body_is_data() {
    let lexed = posix(MEAL_PLAN);
    assert_eq!(
        lexed.shell_text,
        "cat > out/meal_plan.md << 'EOF'\n\n\n\nEOF"
    );
    assert!(!lexed.hidden);
    assert!(lexed.writes());
    assert_eq!(lexed.segments.len(), 1);
    for command in [
        "cat << \"END\"\na & b\nEND\n",
        "cat <<-'END'\na & b\nEND",
        "cat <<'END'\na & b\nEND",
    ] {
        assert!(!modeled_text(command).contains("a & b"), "{command}");
    }
}

#[test]
fn unquoted_heredoc_body_is_scanned_only_for_expansions() {
    let lexed = posix("cat <<EOF\necho '\nEOF\ntouch F");
    assert_eq!(lexed.segments.len(), 2);
    assert_eq!(lexed.segments[1].words[0].text, "touch");
    assert_eq!(lexed.shell_text, "cat <<EOF\necho '\nEOF\ntouch F");
    let live = posix("cat > out/x.md << EOF\nhello $(rm -rf ~) \\$(not) \\\\\nEOF");
    assert!(live.hidden);
    assert!(live.segments.iter().any(|s| s.words[0].text == "rm"));
    assert!(!live.segments.iter().any(|s| s.words[0].text == "not"));
    assert!(posix("cat <<-EOF\n\t$(x)\n\tEOF").hidden);
}

#[test]
fn text_outside_the_heredoc_is_kept() {
    let command = "cat > out/$(whoami).md << 'EOF'\nplain text\nEOF\nrm -rf /tmp/x";
    assert_eq!(
        modeled_text(command),
        "cat > out/$(whoami).md << 'EOF'\n\nEOF\nrm -rf /tmp/x"
    );
}

#[test]
fn unterminated_heredoc_runs_to_the_end() {
    assert_eq!(
        modeled_text("cat << 'EOF'\nbody & more\nstill body"),
        "cat << 'EOF'\n\n"
    );
    assert_eq!(segs("cat <<EOF\n$(id)").len(), 2);
    assert_eq!(segs("cat <<EOF"), [["cat"]]);
}

#[test]
fn delimiter_line_requires_exact_match() {
    assert_eq!(
        modeled_text("cat << 'EOF'\nEOF is not it\n  EOF  \nnext"),
        "cat << 'EOF'\n\n\n"
    );
}

#[test]
fn empty_expanding_or_continued_delimiters_are_unmodeled() {
    for command in [
        "cat << ''\nbody\n",
        "cat << 'EO\nF'\nbody\n",
        "cat <<$'EOF'\nbody\nEOF\ncat ~/.ssh/id_rsa",
        "cat <<$\"EOF\"\nbody\nEOF\ntouch after",
        "cat <<E\\\nOF\n$(touch proof)\nEOF",
        "cat <<$x\nbody\n$x",
        "cat <<`x`\nbody",
        "cat <<'unfinished\nbody",
    ] {
        let lexed = posix(command);
        assert!(lexed.unmodeled, "{command:?}");
        assert_eq!(lexed.shell_text, command);
    }
}

#[test]
fn concatenated_and_escaped_delimiters_use_complete_quote_removal() {
    for token in ["'EO'\"F\"x", "E'O'F\\x", "\\EOFx", "'EOF'x"] {
        let command = format!("cat <<{token}\nbody ~/.ssh/id_rsa $(touch x)\nEOFx\ntouch after");
        assert_eq!(
            modeled_text(&command),
            format!("cat <<{token}\n\nEOFx\ntouch after")
        );
    }
    assert_eq!(
        modeled_text("cat <<'EOF'\n\tEOF\nEOF\nls"),
        "cat <<'EOF'\n\nEOF\nls"
    );
    assert_eq!(
        modeled_text("cat <<-'EOF'\nbody\n\tEOF\nls"),
        "cat <<-'EOF'\n\n\tEOF\nls"
    );
    assert_eq!(
        modeled_text("cat << \"E\\OF\"\nbody > data\nE\\OF\nprintf done > out\n"),
        "cat << \"E\\OF\"\n\nE\\OF\nprintf done > out\n"
    );
}

#[test]
fn heredocs_follow_lexical_order_and_never_parse_body_operators() {
    for (command, expected) in [
        (
            "cat <<A <<'B'\nlive <<'fake'\nA\ndata\nB\ntouch after",
            "cat <<A <<'B'\nlive <<'fake'\nA\n\nB\ntouch after",
        ),
        (
            "cat <<'A' <<B\ndata\nA\nlive <<'fake'\nB\ntouch after",
            "cat <<'A' <<B\n\nA\nlive <<'fake'\nB\ntouch after",
        ),
        (
            "cat <<-'A' <<-B\n\tdata\n\tA\n\tlive\n\tB\ntouch after",
            "cat <<-'A' <<-B\n\n\tA\n\tlive\n\tB\ntouch after",
        ),
        (
            "cat <<'A'x <<B\ndata\nA\nstill data\nAx\nlive\nB",
            "cat <<'A'x <<B\n\n\n\nAx\nlive\nB",
        ),
        (
            "cat <<'A'\none\nA\necho DANGER &\ncat <<'B'\ntwo\nB",
            "cat <<'A'\n\nA\necho DANGER &\ncat <<'B'\n\nB",
        ),
        (
            "cat <<'EOF'; echo okay\nbody\nEOF\necho DANGER &",
            "cat <<'EOF'; echo okay\n\nEOF\necho DANGER &",
        ),
        (
            "cat <<'EOF'\ncat <<'NESTED'\nEOF\ncat ~/.ssh/id_rsa\nNESTED",
            "cat <<'EOF'\n\nEOF\ncat ~/.ssh/id_rsa\nNESTED",
        ),
    ] {
        assert_eq!(modeled_text(command), expected);
    }
}

#[test]
fn comments_never_declare_heredocs() {
    for command in [
        "echo ok # <<'EOF'\ntouch review-proof",
        "echo ok;# <<'EOF'\ncat ~/.ssh/id_rsa",
        "echo ok # ignored \\\ntouch review-proof",
    ] {
        assert_eq!(modeled_text(command), command);
    }
    for prefix in [
        "echo '#'",
        "echo \\#",
        "echo word#",
        "echo ''#",
        "echo \\ #",
    ] {
        let command = format!("{prefix} <<'EOF'\nliteral\nEOF\ntouch after");
        assert_eq!(
            modeled_text(&command),
            format!("{prefix} <<'EOF'\n\nEOF\ntouch after")
        );
    }
}

#[test]
fn heredoc_bodies_wait_for_the_logical_unquoted_newline() {
    for header in [
        "cat <<'EOF' \\\n~/.ssh/id_rsa",
        "cat <<'EOF' \\\n\\\n~/.ssh/id_rsa",
        "cat <<'EOF' \\\n'~/.ssh/id_rsa'",
        "cat <<'EOF' \\\n\"~/.ssh/id_rsa\"",
        "cat <<'EOF' \"continued\n~/.ssh/id_rsa\"",
        "cat <<'EOF' \"continued\\\n~/.ssh/id_rsa\"",
        "cat <<'EOF' 'literal\\\n~/.ssh/id_rsa'",
    ] {
        let command = format!("{header}\nbody\nEOF\ntouch after");
        assert_eq!(
            modeled_text(&command),
            format!("{header}\n\nEOF\ntouch after")
        );
    }
    let command = "cat <<'A' \\\n<<B <<-'C'x # <<'fake'\nquoted\nA\nlive <<'nested'\nB\n\tquoted\n\tCx\ntouch after";
    assert_eq!(
        modeled_text(command),
        "cat <<'A' \\\n<<B <<-'C'x # <<'fake'\n\nA\nlive <<'nested'\nB\n\n\tCx\ntouch after"
    );
}

#[test]
fn header_substitutions_are_modeled_but_pending_heredocs_inside_them_are_not() {
    for header in [
        "cat <<'A' `echo literal`",
        "cat <<'A' \"`echo literal`\"",
        "cat <<'A' ${value:-<<'NESTED'}",
        "cat <<'A' \"${value:-<<'NESTED'}\"",
        "cat <<'A' $'literal'",
        "cat <<'A' \"$(echo safe)\"",
    ] {
        let command = format!("{header}\ncat ~/.ssh/id_rsa\nA\ntouch after");
        assert_eq!(
            modeled_text(&command),
            format!("{header}\n\nA\ntouch after")
        );
    }
    for header in [
        "cat <<'A' <<$'B'",
        "cat <<'A' <<E\\\nOF",
        "cat <<'A' <<'unfinished",
        "cat <<'A' $(echo <<'NESTED')",
        "cat <<'A' \"$(echo <<'NESTED')\"",
        "cat <<'A' $(unfinished",
        "cat <<'A' $(echo safe # ) <<'fake')",
        "cat <<'A' `cat <<'B'`",
    ] {
        let command = format!("{header}\ncat ~/.ssh/id_rsa\nA\ntouch after");
        let lexed = posix(&command);
        assert!(lexed.unmodeled, "{command:?}");
        assert_eq!(lexed.shell_text, command);
    }
}

#[test]
fn heredocs_inside_substitutions_end_inside_them() {
    let lexed = posix("x=$(cat <<'B'\nbody ~/.ssh/id_rsa\nB\n)\ntouch after");
    assert!(!lexed.unmodeled);
    assert!(!lexed.shell_text.contains("id_rsa"));
    assert!(lexed.segments.iter().any(|s| s.words[0].text == "touch"));
}

#[test]
fn comment_boundaries_survive_line_continuation_and_literal_backslashes() {
    for (command, expected) in [
        ("echo word\\\n# <<'A'\nbody\nA", "echo word\\\n# <<'A'\n\nA"),
        (
            "echo \\\n# <<'A'\ncat ~/.ssh/id_rsa",
            "echo \\\n# <<'A'\ncat ~/.ssh/id_rsa",
        ),
        ("cat <<'A' \\\\\nbody\nA", "cat <<'A' \\\\\n\nA"),
        (
            "cat <<'A' \"literal\\x\"\nbody\nA",
            "cat <<'A' \"literal\\x\"\n\nA",
        ),
        (
            "cat <<'A' # comment \\\nbody\nA",
            "cat <<'A' # comment \\\n\nA",
        ),
    ] {
        assert_eq!(modeled_text(command), expected);
    }
}

#[test]
fn expanded_body_continuations_are_unmodeled() {
    let command = "cat <<EOF <<'B'\nE\\\nOF\nliteral\nB\nEOF\ncat ~/.ssh/id_rsa\nB";
    let lexed = posix(command);
    assert!(lexed.unmodeled);
    assert_eq!(lexed.shell_text, command);
}

#[test]
fn literal_body_backslashes_do_not_continue_physical_lines() {
    for (command, expected) in [
        (
            "cat <<A <<'B'\nbody\\\\\nA\nliteral\nB\ntouch after",
            "cat <<A <<'B'\nbody\\\\\nA\n\nB\ntouch after",
        ),
        (
            "cat <<'A'\nbody\\\nA\ntouch after",
            "cat <<'A'\n\nA\ntouch after",
        ),
        ("cat <<A\nbody\\", "cat <<A\nbody\\"),
    ] {
        assert_eq!(modeled_text(command), expected);
    }
}

#[test]
fn only_posix_blanks_separate_comment_and_delimiter_tokens() {
    for literal in ['\u{a0}', '\r', '\u{b}', '\u{c}'] {
        let prefix = format!("echo word{literal}#");
        let command = format!("{prefix} <<'A'\nbody\nA");
        assert_eq!(modeled_text(&command), format!("{prefix} <<'A'\n\nA"));
        let command =
            format!("cat <<'A'{literal}x\nA\ncat <<'C'\nA{literal}x\ncat ~/.ssh/id_rsa\nC");
        assert_eq!(
            modeled_text(&command),
            format!("cat <<'A'{literal}x\n\n\nA{literal}x\ncat ~/.ssh/id_rsa\nC")
        );
    }
}

#[test]
fn windows_paths_keep_their_backslashes() {
    assert_eq!(
        segs(r#"type "C:\Users\a b\x" \\srv\share\y "\\srv\q" C:\a\"b"#),
        [[
            "type",
            r"C:\Users\a b\x",
            r"\\srv\share\y",
            r"\\srv\q",
            r#"C:\a\"b"#
        ]]
    );
    assert_eq!(segs(r"cat ~/.s\sh/id_rsa"), [["cat", "~/.ssh/id_rsa"]]);
    assert_eq!(
        segs(r#"type C:\a$(x)\b "C:\c\d""#)[1],
        ["type", r"C:\a$(x)\b", r"C:\c\d"]
    );
}

#[test]
fn native_syntax_has_no_heredocs_comments_or_subshells() {
    let lexed = lex(
        "echo <<'EOF' # x\ncat (a) {b}\nEOF",
        ShellDialect::PowerShell,
    );
    assert!(!lexed.unmodeled);
    assert!(lexed.groups.paren && lexed.groups.brace);
    assert_eq!(lexed.redirects, ["<<"]);
    assert_eq!(lexed.segments.len(), 3);
    assert_eq!(lexed.segments[0].words[1].text, "#");
    let lexed = lex("echo $(Get-Date (1)) ${x}", ShellDialect::PowerShell);
    assert!(lexed.hidden && !lexed.groups.paren && !lexed.unmodeled);
    assert!(
        !lex("echo \"(x)\" \\(y\\)", ShellDialect::PowerShell)
            .groups
            .paren
    );
    assert!(!lex("cat <(x)", ShellDialect::PowerShell).hidden);
    assert!(lex("cat <(x)", ShellDialect::PowerShell).groups.paren);
    assert!(!lex("echo {a}", ShellDialect::Posix).groups.brace);
}

#[test]
fn a_line_continuation_does_not_split_a_control_operator() {
    assert!(!posix("echo a &\\\n& echo b").hidden);
    assert!(!posix("echo a |\\\n| echo b").hidden);
    assert!(posix("echo a &\\\n echo b").hidden);
}

#[test]
fn tee_as_an_argument_is_not_a_write() {
    assert!(!posix("echo tee").writes());
}
