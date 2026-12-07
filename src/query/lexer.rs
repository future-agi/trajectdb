//! Lexer for SQL + ATQL (Agent Trajectory Query Language).

use crate::error::{DbError, Result};

#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    Ident(String),
    StringLit(String),
    IntLit(i64),
    FloatLit(f64),
    // Symbols & operators
    Comma,
    Dot,
    Star,
    Plus,
    Minus,
    Slash,
    Percent,
    Concat, // ||
    LParen,
    RParen,
    LBracket,
    RBracket,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    Regex,     // ~
    IRegex,    // ~*
    NotRegex,  // !~
    NotIRegex, // !~*
    Arrow,       // -> or ->>
    Colon,       // :
    DoubleColon, // ::
    Semicolon,
    Eof,
}

pub fn tokenize_query(input: &str) -> Result<Vec<Token>> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment --
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment /* ... */
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < len {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(DbError::QueryParse("unterminated block comment".into()));
            }
            continue;
        }
        match b {
            b',' => {
                tokens.push(Token::Comma);
                i += 1;
            }
            b'.' => {
                tokens.push(Token::Dot);
                i += 1;
            }
            b'*' => {
                tokens.push(Token::Star);
                i += 1;
            }
            b'+' => {
                tokens.push(Token::Plus);
                i += 1;
            }
            b'/' => {
                tokens.push(Token::Slash);
                i += 1;
            }
            b'%' => {
                tokens.push(Token::Percent);
                i += 1;
            }
            b'|' if i + 1 < len && bytes[i + 1] == b'|' => {
                tokens.push(Token::Concat);
                i += 2;
            }
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            b'[' => {
                tokens.push(Token::LBracket);
                i += 1;
            }
            b']' => {
                tokens.push(Token::RBracket);
                i += 1;
            }
            b';' => {
                tokens.push(Token::Semicolon);
                i += 1;
            }
            b':' if i + 1 < len && bytes[i + 1] == b':' => {
                tokens.push(Token::DoubleColon);
                i += 2;
            }
            b':' => {
                tokens.push(Token::Colon);
                i += 1;
            }
            b'=' => {
                tokens.push(Token::Eq);
                i += 1;
            }
            b'!' if i + 1 < len && bytes[i + 1] == b'=' => {
                tokens.push(Token::Neq);
                i += 2;
            }
            b'!' if i + 2 < len && bytes[i + 1] == b'~' && bytes[i + 2] == b'*' => {
                tokens.push(Token::NotIRegex);
                i += 3;
            }
            b'!' if i + 1 < len && bytes[i + 1] == b'~' => {
                tokens.push(Token::NotRegex);
                i += 2;
            }
            b'~' if i + 1 < len && bytes[i + 1] == b'*' => {
                tokens.push(Token::IRegex);
                i += 2;
            }
            b'~' => {
                tokens.push(Token::Regex);
                i += 1;
            }
            b'<' => {
                if i + 1 < len && bytes[i + 1] == b'=' {
                    tokens.push(Token::Le);
                    i += 2;
                } else if i + 1 < len && bytes[i + 1] == b'>' {
                    tokens.push(Token::Neq);
                    i += 2;
                } else {
                    tokens.push(Token::Lt);
                    i += 1;
                }
            }
            b'>' => {
                if i + 1 < len && bytes[i + 1] == b'=' {
                    tokens.push(Token::Ge);
                    i += 2;
                } else {
                    tokens.push(Token::Gt);
                    i += 1;
                }
            }
            b'-' if i + 2 < len && bytes[i + 1] == b'>' && bytes[i + 2] == b'>' => {
                tokens.push(Token::Arrow);
                i += 3;
            }
            b'-' if i + 1 < len && bytes[i + 1] == b'>' => {
                tokens.push(Token::Arrow);
                i += 2;
            }
            b'-' => {
                let prev_is_val = matches!(
                    tokens.last(),
                    Some(
                        Token::Ident(_)
                            | Token::IntLit(_)
                            | Token::FloatLit(_)
                            | Token::StringLit(_)
                            | Token::RParen
                            | Token::RBracket
                    )
                );
                if !prev_is_val && i + 1 < len && bytes[i + 1].is_ascii_digit() {
                    let start = i;
                    i += 1;
                    let mut is_float = false;
                    let mut has_dot = false;
                    let mut has_exp = false;
                    while i < len {
                        if bytes[i].is_ascii_digit() {
                            i += 1;
                        } else if bytes[i] == b'.'
                            && !has_dot
                            && !has_exp
                            && i + 1 < len
                            && bytes[i + 1].is_ascii_digit()
                        {
                            has_dot = true;
                            is_float = true;
                            i += 1;
                        } else if (bytes[i] == b'e' || bytes[i] == b'E')
                            && !has_exp
                            && ((i + 1 < len && bytes[i + 1].is_ascii_digit())
                                || (i + 2 < len
                                    && (bytes[i + 1] == b'+' || bytes[i + 1] == b'-')
                                    && bytes[i + 2].is_ascii_digit()))
                        {
                            has_exp = true;
                            is_float = true;
                            i += 1;
                            if i < len && (bytes[i] == b'+' || bytes[i] == b'-') {
                                i += 1;
                            }
                        } else {
                            break;
                        }
                    }
                    let num = &input[start..i];
                    if is_float {
                        let f = num
                            .parse::<f64>()
                            .map_err(|_| DbError::QueryParse(format!("invalid float '{num}'")))?;
                        tokens.push(Token::FloatLit(f));
                    } else {
                        let iv = num
                            .parse::<i64>()
                            .map_err(|_| DbError::QueryParse(format!("invalid integer '{num}'")))?;
                        tokens.push(Token::IntLit(iv));
                    }
                } else {
                    tokens.push(Token::Minus);
                    i += 1;
                }
            }
            // PostgreSQL E'...' / e'...' escape string literals (only these interpret backslash escapes!)
            b'E' | b'e' if i + 1 < len && bytes[i + 1] == b'\'' => {
                i += 2;
                let mut s = String::new();
                let mut closed = false;
                while i < len {
                    if bytes[i] == b'\\' && i + 1 < len {
                        i += 1;
                        match bytes[i] {
                            b'n' => {
                                s.push('\n');
                                i += 1;
                            }
                            b't' => {
                                s.push('\t');
                                i += 1;
                            }
                            b'r' => {
                                s.push('\r');
                                i += 1;
                            }
                            _ => {
                                let ch = input[i..].chars().next().unwrap();
                                s.push(ch);
                                i += ch.len_utf8();
                            }
                        }
                    } else if bytes[i] == b'\'' {
                        if i + 1 < len && bytes[i + 1] == b'\'' {
                            s.push('\'');
                            i += 2;
                        } else {
                            i += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        let ch = input[i..].chars().next().unwrap();
                        s.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err(DbError::QueryParse(
                        "unterminated escape string literal".into(),
                    ));
                }
                tokens.push(Token::StringLit(s));
            }
            // Standard SQL conforming strings (`standard_conforming_strings = on`):
            // Backslash is an ordinary literal character! Only doubled quotes (`''` / `""`) escape a quote.
            b'\'' | b'"' => {
                let quote = b;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < len {
                    if bytes[i] == quote {
                        if i + 1 < len && bytes[i + 1] == quote {
                            s.push(quote as char);
                            i += 2;
                        } else {
                            i += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        let ch = input[i..].chars().next().unwrap();
                        s.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err(DbError::QueryParse("unterminated string literal".into()));
                }
                tokens.push(Token::StringLit(s));
            }
            // ClickHouse backtick-quoted identifiers (`col_name`)
            b'`' => {
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < len {
                    if bytes[i] == b'`' {
                        if i + 1 < len && bytes[i + 1] == b'`' {
                            s.push('`');
                            i += 2;
                        } else {
                            i += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        let ch = input[i..].chars().next().unwrap();
                        s.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err(DbError::QueryParse(
                        "unterminated backtick identifier".into(),
                    ));
                }
                tokens.push(Token::Ident(s));
            }
            b'0'..=b'9' => {
                let start = i;
                let mut is_float = false;
                while i < len {
                    if bytes[i].is_ascii_digit() {
                        i += 1;
                    } else if bytes[i] == b'.'
                        && !is_float
                        && i + 1 < len
                        && bytes[i + 1].is_ascii_digit()
                    {
                        is_float = true;
                        i += 1;
                    } else if (bytes[i] == b'e' || bytes[i] == b'E')
                        && ((i + 1 < len && bytes[i + 1].is_ascii_digit())
                            || (i + 2 < len
                                && (bytes[i + 1] == b'+' || bytes[i + 1] == b'-')
                                && bytes[i + 2].is_ascii_digit()))
                    {
                        is_float = true;
                        i += 1;
                        if i < len && (bytes[i] == b'+' || bytes[i] == b'-') {
                            i += 1;
                        }
                    } else {
                        break;
                    }
                }
                let num = &input[start..i];
                if is_float {
                    let f = num
                        .parse::<f64>()
                        .map_err(|_| DbError::QueryParse(format!("invalid float '{num}'")))?;
                    tokens.push(Token::FloatLit(f));
                } else {
                    let iv = num
                        .parse::<i64>()
                        .map_err(|_| DbError::QueryParse(format!("invalid integer '{num}'")))?;
                    tokens.push(Token::IntLit(iv));
                }
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                tokens.push(Token::Ident(input[start..i].to_string()));
            }
            other => {
                return Err(DbError::QueryParse(format!(
                    "unexpected character '{}' at offset {i}",
                    other as char
                )));
            }
        }
    }
    tokens.push(Token::Eof);
    Ok(tokens)
}
