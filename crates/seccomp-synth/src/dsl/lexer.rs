//! Lexer for `.caps` capability manifest files.

use super::{DslError, MAX_CAPS_BYTES};

/// A single lexical token with its 1-based source line number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Token {
    pub kind: TokenKind,
    pub line: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum TokenKind {
    Ident(String),
    Str(String),
    Int(u64),
    LBrace,
    RBrace,
    LParen,
    RParen,
    Comma,
    Semi,
    Eq,
    EqEq,
    BangEq,
    Lt,
    Le,
    Gt,
    Ge,
    AndAnd,
    OrOr,
    Amp,
    Pipe,
    Caret,
    Tilde,
    Bang,
    Eof,
}

pub(super) fn tokenize(input: &str) -> Result<Vec<Token>, DslError> {
    if input.len() > MAX_CAPS_BYTES {
        return Err(DslError::InputTooLarge {
            bytes: input.len(),
            max: MAX_CAPS_BYTES,
        });
    }

    let bytes = input.as_bytes();
    let mut i = 0;
    let mut line = 1usize;
    let mut out = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' => i += 1,
            b'\n' => {
                line += 1;
                i += 1;
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'{' => {
                out.push(Token {
                    kind: TokenKind::LBrace,
                    line,
                });
                i += 1;
            }
            b'}' => {
                out.push(Token {
                    kind: TokenKind::RBrace,
                    line,
                });
                i += 1;
            }
            b'(' => {
                out.push(Token {
                    kind: TokenKind::LParen,
                    line,
                });
                i += 1;
            }
            b')' => {
                out.push(Token {
                    kind: TokenKind::RParen,
                    line,
                });
                i += 1;
            }
            b',' => {
                out.push(Token {
                    kind: TokenKind::Comma,
                    line,
                });
                i += 1;
            }
            b';' => {
                out.push(Token {
                    kind: TokenKind::Semi,
                    line,
                });
                i += 1;
            }
            b'^' => {
                out.push(Token {
                    kind: TokenKind::Caret,
                    line,
                });
                i += 1;
            }
            b'~' => {
                out.push(Token {
                    kind: TokenKind::Tilde,
                    line,
                });
                i += 1;
            }
            b'=' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(Token {
                        kind: TokenKind::EqEq,
                        line,
                    });
                    i += 2;
                } else {
                    out.push(Token {
                        kind: TokenKind::Eq,
                        line,
                    });
                    i += 1;
                }
            }
            b'!' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(Token {
                        kind: TokenKind::BangEq,
                        line,
                    });
                    i += 2;
                } else {
                    out.push(Token {
                        kind: TokenKind::Bang,
                        line,
                    });
                    i += 1;
                }
            }
            b'<' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(Token {
                        kind: TokenKind::Le,
                        line,
                    });
                    i += 2;
                } else {
                    out.push(Token {
                        kind: TokenKind::Lt,
                        line,
                    });
                    i += 1;
                }
            }
            b'>' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(Token {
                        kind: TokenKind::Ge,
                        line,
                    });
                    i += 2;
                } else {
                    out.push(Token {
                        kind: TokenKind::Gt,
                        line,
                    });
                    i += 1;
                }
            }
            b'&' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                    out.push(Token {
                        kind: TokenKind::AndAnd,
                        line,
                    });
                    i += 2;
                } else {
                    out.push(Token {
                        kind: TokenKind::Amp,
                        line,
                    });
                    i += 1;
                }
            }
            b'|' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                    out.push(Token {
                        kind: TokenKind::OrOr,
                        line,
                    });
                    i += 2;
                } else {
                    out.push(Token {
                        kind: TokenKind::Pipe,
                        line,
                    });
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let ch = bytes[i];
                    if ch == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    }
                    if ch == b'\n' || ch < 0x20 {
                        return Err(DslError::Syntax {
                            line,
                            message: "unterminated or invalid string literal".into(),
                        });
                    }
                    if ch == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        match bytes[i] {
                            b'"' => s.push('"'),
                            b'\\' => s.push('\\'),
                            other => {
                                return Err(DslError::Syntax {
                                    line,
                                    message: format!("unsupported escape '\\{}'", other as char),
                                });
                            }
                        }
                        i += 1;
                    } else {
                        let rest = &input[i..];
                        let c = rest.chars().next().ok_or_else(|| DslError::Syntax {
                            line,
                            message: "unexpected EOF in string".into(),
                        })?;
                        s.push(c);
                        i += c.len_utf8();
                    }
                }
                if !closed {
                    return Err(DslError::Syntax {
                        line,
                        message: "unterminated string literal".into(),
                    });
                }
                out.push(Token {
                    kind: TokenKind::Str(s),
                    line,
                });
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let raw = &input[start..i];
                let val = parse_u64_literal(raw, line)?;
                out.push(Token {
                    kind: TokenKind::Int(val),
                    line,
                });
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                out.push(Token {
                    kind: TokenKind::Ident(input[start..i].to_string()),
                    line,
                });
            }
            other => {
                return Err(DslError::Syntax {
                    line,
                    message: format!("unexpected character '{}'", other as char),
                });
            }
        }
    }

    out.push(Token {
        kind: TokenKind::Eof,
        line,
    });
    Ok(out)
}

pub(super) fn parse_u64_literal(raw: &str, line: usize) -> Result<u64, DslError> {
    let clean: String = raw.chars().filter(|&c| c != '_').collect();
    let res = if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else if let Some(oct) = clean
        .strip_prefix("0o")
        .or_else(|| clean.strip_prefix("0O"))
    {
        u64::from_str_radix(oct, 8)
    } else if let Some(bin) = clean
        .strip_prefix("0b")
        .or_else(|| clean.strip_prefix("0B"))
    {
        u64::from_str_radix(bin, 2)
    } else {
        clean.parse::<u64>()
    };
    res.map_err(|_| DslError::Syntax {
        line,
        message: format!("invalid 64-bit unsigned integer literal '{raw}'"),
    })
}
