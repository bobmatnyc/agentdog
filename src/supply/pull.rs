//! A pull parser for JSON that keeps nothing it is not asked for.
//!
//! Why: issue #10, part S1. A lock file of up to 8 MiB must be read without building
//! the whole document, and a duplicate key must be seen, not merged.
//! What: `Lexer` reads one token or value at a time from validated UTF-8: strings up to
//! a byte cap (a longer one is read to its end and dropped), integers, `true`, and
//! `skip`, which checks and drops a value nested at most `MAX_DEPTH` deep. Any syntax
//! error is `Stop::Invalid`; `on_time` and every 1,024th skipped value check the
//! deadline (`Stop::Time`).
//! Test: through `supply::lock`: `unreadable_documents_are_one_reason`,
//! `limits_are_named_gaps`.
// See #10

use std::time::Instant;

/// Deepest JSON nesting accepted, as `serde_json`'s recursion limit.
pub const MAX_DEPTH: usize = 128;

/// Why the parse stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Invalid,
    Time,
}

pub type R<T> = Result<T, Stop>;

/// A pull parser over validated UTF-8. `pos` is always on a character boundary.
pub struct Lexer<'a> {
    s: &'a str,
    b: &'a [u8],
    pos: usize,
    deadline: Instant,
    steps: u32,
}

impl<'a> Lexer<'a> {
    pub fn new(s: &'a str, deadline: Instant) -> Lexer<'a> {
        Lexer {
            s,
            b: s.as_bytes(),
            pos: 0,
            deadline,
            steps: 0,
        }
    }

    fn ws(&mut self) {
        while matches!(self.b.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    /// The next byte after white space.
    pub fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.b.get(self.pos).copied()
    }

    pub fn eat(&mut self, c: u8) -> R<()> {
        if self.peek() != Some(c) {
            return Err(Stop::Invalid);
        }
        self.pos += 1;
        Ok(())
    }

    pub fn on_time(&self) -> R<()> {
        if Instant::now() >= self.deadline {
            return Err(Stop::Time);
        }
        Ok(())
    }

    /// Consumes the opening byte; true when a member or element follows.
    pub fn open(&mut self, open: u8, close: u8) -> R<bool> {
        self.eat(open)?;
        if self.peek() == Some(close) {
            self.pos += 1;
            return Ok(false);
        }
        Ok(true)
    }

    /// After a member or element: true on `,`, false on the closing byte.
    pub fn more(&mut self, close: u8) -> R<bool> {
        match self.peek() {
            Some(b',') => {
                self.pos += 1;
                Ok(true)
            }
            Some(c) if c == close => {
                self.pos += 1;
                Ok(false)
            }
            _ => Err(Stop::Invalid),
        }
    }

    fn literal(&mut self, lit: &[u8]) -> R<()> {
        self.ws();
        if self.b.get(self.pos..self.pos + lit.len()) != Some(lit) {
            return Err(Stop::Invalid);
        }
        self.pos += lit.len();
        Ok(())
    }

    /// `true` is true; any other value is checked, skipped and false.
    pub fn flag(&mut self) -> R<bool> {
        if self.peek() == Some(b't') {
            self.literal(b"true")?;
            return Ok(true);
        }
        self.skip(4)?;
        Ok(false)
    }

    /// A JSON number; `Some` only for a non-negative integer that fits `u64`.
    pub fn number(&mut self) -> R<Option<u64>> {
        self.ws();
        let b = self.b;
        let start = self.pos;
        let mut p = start;
        let digits = |p: &mut usize| {
            let from = *p;
            while b.get(*p).is_some_and(u8::is_ascii_digit) {
                *p += 1;
            }
            *p - from
        };
        let negative = b.get(p) == Some(&b'-');
        if negative {
            p += 1;
        }
        match b.get(p) {
            Some(b'0') => p += 1,
            Some(b'1'..=b'9') => {
                digits(&mut p);
            }
            _ => return Err(Stop::Invalid),
        }
        let int_end = p;
        let mut integer = !negative;
        if b.get(p) == Some(&b'.') {
            p += 1;
            if digits(&mut p) == 0 {
                return Err(Stop::Invalid);
            }
            integer = false;
        }
        if matches!(b.get(p), Some(b'e' | b'E')) {
            p += 1;
            if matches!(b.get(p), Some(b'+' | b'-')) {
                p += 1;
            }
            if digits(&mut p) == 0 {
                return Err(Stop::Invalid);
            }
            integer = false;
        }
        self.pos = p;
        let text = self.s.get(start..int_end).unwrap_or("");
        Ok(if integer { text.parse().ok() } else { None })
    }

    /// Four hex digits of a `\u` escape.
    fn hex4(&mut self) -> R<u32> {
        let h = self.s.get(self.pos..self.pos + 4).ok_or(Stop::Invalid)?;
        if !h.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(Stop::Invalid);
        }
        self.pos += 4;
        u32::from_str_radix(h, 16).map_err(|_| Stop::Invalid)
    }

    /// The character of a `\u` escape, joining a surrogate pair; a lone surrogate is
    /// invalid.
    fn unicode(&mut self) -> R<char> {
        let hi = self.hex4()?;
        let code = if (0xD800..0xDC00).contains(&hi) {
            if self.b.get(self.pos..self.pos + 2) != Some(b"\\u".as_slice()) {
                return Err(Stop::Invalid);
            }
            self.pos += 2;
            let lo = self.hex4()?;
            if !(0xDC00..0xE000).contains(&lo) {
                return Err(Stop::Invalid);
            }
            0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
        } else {
            hi
        };
        char::from_u32(code).ok_or(Stop::Invalid)
    }

    /// A string; `Some` when it decodes to at most `cap` bytes. A longer one is read to
    /// its end and nothing of it is kept.
    pub fn string(&mut self, cap: usize) -> R<Option<String>> {
        self.eat(b'"')?;
        let mut out = String::new();
        let mut over = false;
        loop {
            let c = *self.b.get(self.pos).ok_or(Stop::Invalid)?;
            let ch = match c {
                b'"' => {
                    self.pos += 1;
                    break;
                }
                b'\\' => {
                    let e = *self.b.get(self.pos + 1).ok_or(Stop::Invalid)?;
                    self.pos += 2;
                    match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.unicode()?,
                        _ => return Err(Stop::Invalid),
                    }
                }
                0x00..=0x1f => return Err(Stop::Invalid),
                _ => {
                    let ch = self
                        .s
                        .get(self.pos..)
                        .and_then(|t| t.chars().next())
                        .ok_or(Stop::Invalid)?;
                    self.pos += ch.len_utf8();
                    ch
                }
            };
            if !over && out.len() + ch.len_utf8() > cap {
                over = true;
                out = String::new();
            }
            if !over {
                out.push(ch);
            }
        }
        Ok((!over).then_some(out))
    }

    /// Checks and drops one value at nesting `depth`.
    pub fn skip(&mut self, depth: usize) -> R<()> {
        if depth > MAX_DEPTH {
            return Err(Stop::Invalid);
        }
        self.steps = self.steps.wrapping_add(1);
        if self.steps & 1023 == 0 {
            self.on_time()?;
        }
        match self.peek().ok_or(Stop::Invalid)? {
            b'{' => {
                if self.open(b'{', b'}')? {
                    loop {
                        self.string(0)?;
                        self.eat(b':')?;
                        self.skip(depth + 1)?;
                        if !self.more(b'}')? {
                            break;
                        }
                    }
                }
                Ok(())
            }
            b'[' => {
                if self.open(b'[', b']')? {
                    loop {
                        self.skip(depth + 1)?;
                        if !self.more(b']')? {
                            break;
                        }
                    }
                }
                Ok(())
            }
            b'"' => self.string(0).map(|_| ()),
            b't' => self.literal(b"true"),
            b'f' => self.literal(b"false"),
            b'n' => self.literal(b"null"),
            b'-' | b'0'..=b'9' => self.number().map(|_| ()),
            _ => Err(Stop::Invalid),
        }
    }
}
