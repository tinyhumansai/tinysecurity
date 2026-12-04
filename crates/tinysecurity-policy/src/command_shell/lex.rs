//! The single shell lexer every command check reads.
//!
//! [`lex`] turns a command string into segments of words split on control
//! operators, the redirect operators with their targets, and flags for
//! constructs that evaluate code. Heredoc bodies are consumed as data, and
//! commands inside substitutions become segments of their own. Text this
//! lexer cannot model sets [`Lexed::unmodeled`]; nothing re-reads it another
//! way. Nothing is expanded or executed.

const MAX_NESTING: usize = 64;

use tinysecurity_bus::ShellDialect;

/// One shell word.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Word {
    /// The word after quote removal; expansions keep their source spelling.
    pub(crate) text: String,
    /// The word as written.
    pub(crate) raw: String,
    /// The shell may change this word before running it: parameter,
    /// command or arithmetic expansion, `$'…'`, a glob or a brace expansion.
    pub(crate) dynamic: bool,
    /// Some part of the word was quoted or escaped.
    pub(crate) quoted: bool,
}

/// One simple command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Segment {
    /// Command words in order, without redirects.
    pub(crate) words: Vec<Word>,
    /// Redirect targets and here-strings.
    pub(crate) targets: Vec<Word>,
}

/// The lexed form of a whole command string.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Lexed {
    /// Every simple command, including those inside substitutions.
    pub(crate) segments: Vec<Segment>,
    /// Every redirect operator, as written.
    pub(crate) redirects: Vec<&'static str>,
    /// A construct evaluates code the segments do not show on their own:
    /// command, process or arithmetic substitution, parameter expansion,
    /// backticks, or a background `&`.
    pub(crate) hidden: bool,
    /// The text uses syntax this lexer does not model.
    pub(crate) unmodeled: bool,
    /// Unquoted grouping characters inside native-syntax words.
    pub(crate) groups: Groups,
    /// The input with quoted heredoc bodies removed, or the whole input when
    /// it is unmodeled.
    pub(crate) shell_text: String,
}

/// Unquoted grouping characters seen inside native-syntax words, where
/// PowerShell and cmd evaluate them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Groups {
    /// An unquoted `(`.
    pub(crate) paren: bool,
    /// An unquoted `{`.
    pub(crate) brace: bool,
}

impl Lexed {
    /// Some redirect writes a file or duplicates a descriptor.
    pub(crate) fn writes(&self) -> bool {
        self.redirects.iter().any(|op| op.contains(['>', '&']))
    }
}

/// Lex `command`. PowerShell and cmd text must already be encoded by
/// `scan::native_command`; it is read without heredocs, comments or subshells.
pub(crate) fn lex(command: &str, dialect: ShellDialect) -> Lexed {
    let mut lexer = Lexer::new(command, dialect == ShellDialect::Posix, 0);
    let complete = lexer.list(None).is_ok();
    let mut result = std::mem::take(&mut lexer.out);
    if complete {
        let mut keep = vec![true; lexer.chars.len()];
        for &(start, end) in &lexer.blank {
            keep[start..end].fill(false);
        }
        result.shell_text = lexer
            .chars
            .iter()
            .zip(keep)
            .filter_map(|(c, keep)| keep.then_some(*c))
            .collect();
    } else {
        result.unmodeled = true;
        command.clone_into(&mut result.shell_text);
    }
    result
}

/// A redirect's leading descriptor: digits, or a `{name}` variable.
fn is_descriptor(raw: &str) -> bool {
    let name = raw
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .filter(|name| name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'));
    match name {
        Some(name) => name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
        None => raw.chars().all(|c| c.is_ascii_digit()),
    }
}

struct Unmodeled;

type Step<T = ()> = Result<T, Unmodeled>;

struct Heredoc {
    delimiter: String,
    strip_tabs: bool,
    quoted: bool,
    depth: usize,
}

struct Lexer {
    chars: Vec<char>,
    pos: usize,
    posix: bool,
    depth: usize,
    pending: Vec<Heredoc>,
    blank: Vec<(usize, usize)>,
    out: Lexed,
}

impl Lexer {
    fn new(text: &str, posix: bool, depth: usize) -> Self {
        Self {
            chars: text.chars().collect(),
            pos: 0,
            posix,
            depth,
            pending: Vec::new(),
            blank: Vec::new(),
            out: Lexed::default(),
        }
    }

    fn posix(&self) -> bool {
        self.posix
    }

    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    fn advance(&mut self, count: usize) {
        self.pos = (self.pos + count).min(self.chars.len());
    }

    fn skip_continuations(&mut self) {
        while self.peek(0) == Some('\\') && self.peek(1) == Some('\n') {
            self.advance(2);
        }
    }

    fn slice(&self, start: usize) -> String {
        self.chars[start..self.pos].iter().collect()
    }

    fn enter(&mut self) -> Step {
        self.depth += 1;
        if self.depth > MAX_NESTING {
            return Err(Unmodeled);
        }
        Ok(())
    }

    fn merge(&mut self, inner: Lexed) {
        self.out.segments.extend(inner.segments);
        self.out.redirects.extend(inner.redirects);
        self.out.hidden |= inner.hidden;
        self.out.groups.paren |= inner.groups.paren;
        self.out.groups.brace |= inner.groups.brace;
    }

    fn finish(&mut self, segment: &mut Segment) {
        let segment = std::mem::take(segment);
        if !segment.words.is_empty() || !segment.targets.is_empty() {
            self.out.segments.push(segment);
        }
    }

    fn skip_blanks(&mut self) {
        loop {
            match (self.peek(0), self.peek(1)) {
                (Some(' ' | '\t'), _) => self.advance(1),
                (Some('\\'), Some('\n')) => self.advance(2),
                _ => return,
            }
        }
    }

    fn list(&mut self, close: Option<char>) -> Step {
        self.enter()?;
        let mut segment = Segment::default();
        loop {
            self.skip_blanks();
            let Some(c) = self.peek(0) else {
                if close.is_some() {
                    return Err(Unmodeled);
                }
                self.finish(&mut segment);
                break;
            };
            match c {
                '#' if self.posix() => {
                    while self.peek(0).is_some_and(|c| c != '\n') {
                        self.advance(1);
                    }
                }
                '\n' => {
                    self.advance(1);
                    self.finish(&mut segment);
                    self.heredoc_bodies()?;
                }
                ';' => {
                    self.advance(1);
                    self.finish(&mut segment);
                }
                '|' => {
                    self.advance(1);
                    self.skip_continuations();
                    if matches!(self.peek(0), Some('|' | '&')) {
                        self.advance(1);
                    }
                    self.finish(&mut segment);
                }
                '&' if self.peek(1) == Some('>') => self.redirect(&mut segment)?,
                '&' => {
                    self.advance(1);
                    self.skip_continuations();
                    if self.peek(0) == Some('&') {
                        self.advance(1);
                    } else {
                        self.out.hidden = true;
                    }
                    self.finish(&mut segment);
                }
                ')' if close == Some(')') => {
                    self.advance(1);
                    self.finish(&mut segment);
                    break;
                }
                '(' if self.posix()
                    && segment.words.is_empty()
                    && segment.targets.is_empty()
                    && self.peek(1) != Some('(') =>
                {
                    self.advance(1);
                    self.list(Some(')'))?;
                }
                '(' | ')' if self.posix() => return Err(Unmodeled),
                '<' | '>' if !(self.posix() && self.peek(1) == Some('(')) => {
                    self.redirect(&mut segment)?;
                }
                _ => {
                    let word = self.word()?;
                    if !(is_descriptor(&word.raw) && matches!(self.peek(0), Some('<' | '>'))) {
                        segment.words.push(word);
                    }
                }
            }
        }
        if close.is_some() && self.pending.iter().any(|h| h.depth == self.depth) {
            return Err(Unmodeled);
        }
        self.depth -= 1;
        Ok(())
    }

    fn redirect(&mut self, segment: &mut Segment) -> Step {
        let next = (self.peek(1), self.peek(2));
        let op = match (self.peek(0), next) {
            (Some('&'), (_, Some('>'))) => "&>>",
            (Some('&'), _) => "&>",
            (Some('<'), (Some('<'), Some('<'))) => "<<<",
            (Some('<'), (Some('<'), Some('-'))) if self.posix() => "<<-",
            (Some('<'), (Some('<'), _)) => "<<",
            (Some('<'), (Some('&'), _)) => "<&",
            (Some('<'), (Some('>'), _)) => "<>",
            (Some('<'), _) => "<",
            (_, (Some('>'), _)) => ">>",
            (_, (Some('&'), _)) => ">&",
            (_, (Some('|'), _)) => ">|",
            _ => ">",
        };
        self.advance(op.len());
        self.out.redirects.push(op);
        self.skip_blanks();
        let process = self.posix() && self.peek(1) == Some('(');
        match self.peek(0) {
            None | Some('\n' | ';' | '&' | '|') => return Err(Unmodeled),
            Some('(' | ')') if self.posix() => return Err(Unmodeled),
            Some('<' | '>') if !process => return Err(Unmodeled),
            _ => {}
        }
        let word = self.word()?;
        if self.posix() && matches!(op, "<<" | "<<-") {
            if word.raw.contains(['$', '`'])
                || word.raw.contains("\\\n")
                || word.text.is_empty()
                || word.text.contains('\n')
            {
                return Err(Unmodeled);
            }
            self.pending.push(Heredoc {
                delimiter: word.text,
                strip_tabs: op == "<<-",
                quoted: word.quoted,
                depth: self.depth,
            });
        } else {
            segment.targets.push(word);
        }
        Ok(())
    }

    fn heredoc_bodies(&mut self) -> Step {
        if self.pending.iter().any(|h| h.depth != self.depth) {
            return Err(Unmodeled);
        }
        for heredoc in std::mem::take(&mut self.pending) {
            let start = self.pos;
            let mut end = self.chars.len();
            while self.pos < self.chars.len() {
                let line_start = self.pos;
                let line_end = self.chars[line_start..]
                    .iter()
                    .position(|c| *c == '\n')
                    .map_or(self.chars.len(), |offset| line_start + offset);
                let line: String = self.chars[line_start..line_end].iter().collect();
                self.pos = (line_end + 1).min(self.chars.len());
                let candidate = if heredoc.strip_tabs {
                    line.trim_start_matches('\t')
                } else {
                    line.as_str()
                };
                if candidate == heredoc.delimiter {
                    end = line_start;
                    break;
                }
                if heredoc.quoted {
                    self.blank.push((line_start, line_end));
                } else if line_end < self.chars.len()
                    && line.chars().rev().take_while(|c| *c == '\\').count() % 2 == 1
                {
                    return Err(Unmodeled);
                }
            }
            if !heredoc.quoted {
                let body: String = self.chars[start..end].iter().collect();
                let mut inner = Lexer::new(&body, self.posix, self.depth);
                inner.expansions()?;
                self.merge(inner.out);
            }
        }
        Ok(())
    }

    fn expansions(&mut self) -> Step {
        while let Some(c) = self.peek(0) {
            match c {
                '\\' => self.advance(2),
                '$' => {
                    self.dollar(true)?;
                }
                '`' => self.backtick()?,
                _ => self.advance(1),
            }
        }
        Ok(())
    }

    fn word(&mut self) -> Step<Word> {
        let start = self.pos;
        let lead: Vec<char> = self.chars[start..]
            .iter()
            .copied()
            .skip_while(|c| matches!(c, '\'' | '"'))
            .take(2)
            .collect();
        let windows = self.posix() && (lead.get(1) == Some(&':') || lead == ['\\', '\\']);
        let mut word = Word::default();
        let (mut braces, mut brace_list, mut bracket) = (0usize, false, false);
        while let Some(c) = self.peek(0) {
            let at = self.pos;
            match c {
                '<' | '>' if self.posix() && self.peek(1) == Some('(') => {
                    self.out.hidden = true;
                    word.dynamic = true;
                    self.advance(2);
                    self.list(Some(')'))?;
                    word.text.push_str(&self.slice(at));
                }
                ' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' => break,
                '(' if self.posix() => return Err(Unmodeled),
                ')' if self.posix() => break,
                '\\' => match self.peek(1) {
                    None => return Err(Unmodeled),
                    Some('\n') => self.advance(2),
                    Some(next) => {
                        word.quoted = true;
                        if windows {
                            word.text.push('\\');
                        }
                        word.text.push(next);
                        self.advance(2);
                    }
                },
                '\'' => {
                    word.quoted = true;
                    self.advance(1);
                    loop {
                        match self.peek(0) {
                            None => return Err(Unmodeled),
                            Some('\'') => break,
                            Some(c) => word.text.push(c),
                        }
                        self.advance(1);
                    }
                    self.advance(1);
                }
                '"' => {
                    word.quoted = true;
                    self.double_quoted(&mut word, windows)?;
                }
                '$' => {
                    word.dynamic |= self.dollar(false)?;
                    word.text.push_str(&self.slice(at));
                }
                '`' => {
                    self.backtick()?;
                    word.dynamic = true;
                    word.text.push_str(&self.slice(at));
                }
                _ => {
                    match c {
                        '*' | '?' => word.dynamic = true,
                        '[' => bracket = true,
                        ']' => word.dynamic |= bracket,
                        '(' => self.out.groups.paren = true,
                        '{' => {
                            self.out.groups.brace |= !self.posix();
                            braces += 1;
                        }
                        '}' if braces > 0 => {
                            braces -= 1;
                            word.dynamic |= brace_list;
                        }
                        ',' => brace_list |= braces > 0,
                        '.' => brace_list |= braces > 0 && self.peek(1) == Some('.'),
                        _ => {}
                    }
                    word.text.push(c);
                    self.advance(1);
                }
            }
        }
        if self.pos == start {
            return Err(Unmodeled);
        }
        word.raw = self.slice(start);
        Ok(word)
    }

    fn double_quoted(&mut self, word: &mut Word, windows: bool) -> Step {
        self.advance(1);
        loop {
            let at = self.pos;
            match self.peek(0) {
                None => return Err(Unmodeled),
                Some('"') => {
                    self.advance(1);
                    return Ok(());
                }
                Some('\\') => match self.peek(1) {
                    Some('\n') => self.advance(2),
                    Some(next @ ('$' | '`' | '"' | '\\')) => {
                        if windows {
                            word.text.push('\\');
                        }
                        word.text.push(next);
                        self.advance(2);
                    }
                    _ => {
                        word.text.push('\\');
                        self.advance(1);
                    }
                },
                Some('$') => {
                    word.dynamic |= self.dollar(true)?;
                    word.text.push_str(&self.slice(at));
                }
                Some('`') => {
                    self.backtick()?;
                    word.dynamic = true;
                    word.text.push_str(&self.slice(at));
                }
                Some(c) => {
                    word.text.push(c);
                    self.advance(1);
                }
            }
        }
    }

    /// Consume a `$` construct; true when it expands to something.
    fn dollar(&mut self, quoted: bool) -> Step<bool> {
        match self.peek(1) {
            Some('(') => {
                self.out.hidden = true;
                if self.posix() && self.peek(2) != Some('(') {
                    self.advance(2);
                    self.list(Some(')'))?;
                } else {
                    self.advance(1);
                    self.balanced('(', ')')?;
                }
            }
            Some('{') => {
                if matches!(self.peek(2), Some(' ' | '\t' | '\n' | '|')) {
                    return Err(Unmodeled);
                }
                self.out.hidden = true;
                self.advance(1);
                self.balanced('{', '}')?;
            }
            Some('[') => {
                self.out.hidden = true;
                self.advance(1);
                self.balanced('[', ']')?;
            }
            Some('\'') if !quoted => {
                self.advance(2);
                loop {
                    match self.peek(0) {
                        None => return Err(Unmodeled),
                        Some('\\') => self.advance(2),
                        Some('\'') => break,
                        Some(_) => self.advance(1),
                    }
                }
                self.advance(1);
            }
            Some('"') if !quoted => {
                self.advance(1);
                self.double_quoted(&mut Word::default(), false)?;
            }
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                self.advance(2);
                while self
                    .peek(0)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    self.advance(1);
                }
            }
            Some(c) if c.is_ascii_digit() || "@*#?$!-".contains(c) => self.advance(2),
            _ => {
                self.advance(1);
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn balanced(&mut self, open: char, close: char) -> Step {
        self.enter()?;
        let mut level = 0usize;
        loop {
            match self.peek(0) {
                None => return Err(Unmodeled),
                Some('\\') => self.advance(2),
                Some('\'') => {
                    self.advance(1);
                    while self.peek(0).is_some_and(|c| c != '\'') {
                        self.advance(1);
                    }
                    if self.peek(0).is_none() {
                        return Err(Unmodeled);
                    }
                    self.advance(1);
                }
                Some('"') => self.double_quoted(&mut Word::default(), false)?,
                Some('$') => {
                    self.dollar(false)?;
                }
                Some('`') => self.backtick()?,
                Some(c) => {
                    self.advance(1);
                    if c == open {
                        level += 1;
                    } else if c == close {
                        level -= 1;
                        if level == 0 {
                            break;
                        }
                    }
                }
            }
        }
        self.depth -= 1;
        Ok(())
    }

    fn backtick(&mut self) -> Step {
        self.out.hidden = true;
        self.advance(1);
        let mut inner = String::new();
        loop {
            match (self.peek(0), self.peek(1)) {
                (None, _) => return Err(Unmodeled),
                (Some('`'), _) => break,
                (Some('\\'), Some(next @ ('`' | '\\' | '$'))) => {
                    inner.push(next);
                    self.advance(2);
                }
                (Some(c), _) => {
                    inner.push(c);
                    self.advance(1);
                }
            }
        }
        self.advance(1);
        let mut lexer = Lexer::new(&inner, self.posix, self.depth);
        lexer.list(None)?;
        if !lexer.pending.is_empty() {
            return Err(Unmodeled);
        }
        self.merge(lexer.out);
        Ok(())
    }
}
