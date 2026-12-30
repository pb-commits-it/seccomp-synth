//! Recursive-descent parser for `.caps` policies with strict recursion and rule caps.

use std::collections::BTreeMap;
use std::str::FromStr;

use crate::arch::{errno_value, flag_value, syscall_name, syscall_number, Arch};

use super::bundles::is_known_capability;
use super::lexer::{Token, TokenKind};
use super::{
    ArgCmp, ArgExpr, CmpOp, DslError, PolicyAst, PolicyRule, RuleOrigin, SeccompAction,
    MAX_EXPR_DEPTH, MAX_EXPR_NODES, MAX_RULES,
};

pub(super) struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    arch: Arch,
    arch_locked: bool,
    expr_nodes: usize,
}

impl Parser {
    pub(super) fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            arch: Arch::X86_64,
            arch_locked: false,
            expr_nodes: 0,
        }
    }

    fn count_expr_node(&mut self, line: usize) -> Result<(), DslError> {
        self.expr_nodes += 1;
        if self.expr_nodes > MAX_EXPR_NODES {
            Err(DslError::ExpressionTooDeep {
                line,
                max: MAX_EXPR_NODES,
            })
        } else {
            Ok(())
        }
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek_at(&self, offset: usize) -> &Token {
        &self.tokens[(self.pos + offset).min(self.tokens.len() - 1)]
    }

    fn bump(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn eat_optional_semi(&mut self) {
        while matches!(self.peek().kind, TokenKind::Semi) {
            self.bump();
        }
    }

    fn expect(&mut self, expected: TokenKind, label: &str) -> Result<Token, DslError> {
        let tok = self.peek().clone();
        if tok.kind == expected {
            self.bump();
            Ok(tok)
        } else {
            Err(DslError::Syntax {
                line: tok.line,
                message: format!("expected {label}, found {:?}", tok.kind),
            })
        }
    }

    fn expect_ident(&mut self, label: &str) -> Result<(String, usize), DslError> {
        let tok = self.bump();
        match tok.kind {
            TokenKind::Ident(s) => Ok((s, tok.line)),
            other => Err(DslError::Syntax {
                line: tok.line,
                message: format!("expected {label}, found {other:?}"),
            }),
        }
    }

    pub(super) fn parse_policy(&mut self) -> Result<PolicyAst, DslError> {
        let mut name = None;
        let mut wrapped = false;
        if let TokenKind::Ident(ref kw) = self.peek().kind {
            if kw == "policy" {
                self.bump();
                let tok = self.bump();
                match tok.kind {
                    TokenKind::Str(s) | TokenKind::Ident(s) => name = Some(s),
                    other => {
                        return Err(DslError::Syntax {
                            line: tok.line,
                            message: format!("expected policy name, found {other:?}"),
                        });
                    }
                }
                self.expect(TokenKind::LBrace, "'{'")?;
                wrapped = true;
            }
        }

        let mut default_action = SeccompAction::KillProcess;
        let mut capabilities = Vec::new();
        let mut rules = Vec::new();
        let mut weights = BTreeMap::new();

        loop {
            self.eat_optional_semi();
            match &self.peek().kind {
                TokenKind::Eof => {
                    if wrapped {
                        return Err(DslError::Syntax {
                            line: self.peek().line,
                            message: "unclosed policy block (missing '}')".into(),
                        });
                    }
                    break;
                }
                TokenKind::RBrace if wrapped => {
                    self.bump();
                    self.eat_optional_semi();
                    self.expect(TokenKind::Eof, "end of file")?;
                    break;
                }
                TokenKind::Ident(kw) => match kw.as_str() {
                    "arch" => {
                        let line = self.bump().line;
                        if self.arch_locked {
                            return Err(DslError::Syntax {
                                line,
                                message: "'arch' must be declared before syscall rules or weights"
                                    .into(),
                            });
                        }
                        if matches!(self.peek().kind, TokenKind::Eq) {
                            self.bump();
                        }
                        let (val, vline) = self.expect_ident("architecture")?;
                        self.arch = Arch::from_str(&val).map_err(|msg| DslError::Syntax {
                            line: vline,
                            message: msg,
                        })?;
                    }
                    "default_action" => {
                        self.bump();
                        if matches!(self.peek().kind, TokenKind::Eq) {
                            self.bump();
                        }
                        default_action = self.parse_action()?;
                    }
                    "use" | "capability" => {
                        if kw == "use" {
                            self.bump();
                            let (cap_kw, cline) = self.expect_ident("'capability'")?;
                            if cap_kw != "capability" {
                                return Err(DslError::Syntax {
                                    line: cline,
                                    message: format!("expected 'capability', found '{cap_kw}'"),
                                });
                            }
                        } else {
                            self.bump();
                        }
                        let (cap_name, cline) = self.expect_ident("capability name")?;
                        if !is_known_capability(&cap_name) {
                            return Err(DslError::UnknownCapability {
                                line: cline,
                                name: cap_name,
                            });
                        }
                        capabilities.push(cap_name);
                    }
                    "weight" => {
                        self.bump();
                        self.arch_locked = true;
                        let (sc_kw, sline) = self.expect_ident("'syscall'")?;
                        if sc_kw != "syscall" {
                            return Err(DslError::Syntax {
                                line: sline,
                                message: format!("expected 'syscall', found '{sc_kw}'"),
                            });
                        }
                        let (nr, _) = self.parse_syscall_ref()?;
                        self.expect(TokenKind::Eq, "'='")?;
                        let tok = self.bump();
                        match tok.kind {
                            TokenKind::Int(w) if w > 0 => {
                                let entry = weights.entry(nr).or_insert(0u64);
                                *entry = entry.saturating_add(w);
                            }
                            other => {
                                return Err(DslError::Syntax {
                                    line: tok.line,
                                    message: format!(
                                        "expected positive integer weight, found {other:?}"
                                    ),
                                });
                            }
                        }
                    }
                    _ => {
                        self.arch_locked = true;
                        self.parse_rule_stmt(&mut rules)?;
                    }
                },
                other => {
                    return Err(DslError::Syntax {
                        line: self.peek().line,
                        message: format!("unexpected token {other:?} at statement start"),
                    });
                }
            }
        }

        Ok(PolicyAst {
            name,
            arch: self.arch,
            default_action,
            capabilities,
            rules,
            weights,
        })
    }

    fn parse_action(&mut self) -> Result<SeccompAction, DslError> {
        let (kw, line) = self.expect_ident("action")?;
        match kw.as_str() {
            "allow" => Ok(SeccompAction::Allow),
            "deny" => Ok(SeccompAction::Errno(1)),
            "trap" => Ok(SeccompAction::Trap),
            "kill_process" | "kill" => Ok(SeccompAction::KillProcess),
            "kill_thread" => Ok(SeccompAction::KillThread),
            "log" => Ok(SeccompAction::Log),
            "errno" => {
                self.expect(TokenKind::LParen, "'('")?;
                let tok = self.bump();
                let code = match tok.kind {
                    TokenKind::Int(v) => u16::try_from(v).map_err(|_| DslError::Syntax {
                        line: tok.line,
                        message: format!("errno value {v} out of u16 range"),
                    })?,
                    TokenKind::Ident(name) => {
                        errno_value(&name).ok_or_else(|| DslError::Syntax {
                            line: tok.line,
                            message: format!("unknown errno constant '{name}'"),
                        })?
                    }
                    other => {
                        return Err(DslError::Syntax {
                            line: tok.line,
                            message: format!("expected errno constant or code, found {other:?}"),
                        });
                    }
                };
                self.expect(TokenKind::RParen, "')'")?;
                Ok(SeccompAction::Errno(code))
            }
            _ => Err(DslError::Syntax {
                line,
                message: format!("unknown action '{kw}'"),
            }),
        }
    }

    fn parse_syscall_ref(&mut self) -> Result<(u32, String), DslError> {
        let tok = self.bump();
        match tok.kind {
            TokenKind::Ident(name) => {
                let nr = syscall_number(self.arch, &name).ok_or(DslError::UnknownSyscall {
                    line: tok.line,
                    arch: self.arch,
                    name: name.clone(),
                })?;
                Ok((nr, name))
            }
            TokenKind::Int(v) => {
                let nr = u32::try_from(v).map_err(|_| DslError::Syntax {
                    line: tok.line,
                    message: format!("syscall number {v} exceeds u32"),
                })?;
                if self.arch.has_x32_abi() && nr >= crate::arch::X32_SYSCALL_BIT {
                    return Err(DslError::Syntax {
                        line: tok.line,
                        message: format!("syscall number {nr:#x} sets __X32_SYSCALL_BIT"),
                    });
                }
                let name = syscall_name(self.arch, nr)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("nr_{nr}"));
                Ok((nr, name))
            }
            other => Err(DslError::Syntax {
                line: tok.line,
                message: format!("expected syscall name or number, found {other:?}"),
            }),
        }
    }

    fn parse_rule_stmt(&mut self, rules: &mut Vec<PolicyRule>) -> Result<(), DslError> {
        let line = self.peek().line;
        let action = self.parse_action()?;
        if let TokenKind::Ident(ref kw) = self.peek().kind {
            if kw == "syscall" {
                self.bump();
            }
        }
        let mut targets = vec![self.parse_syscall_ref()?];
        while matches!(self.peek().kind, TokenKind::Comma) {
            self.bump();
            targets.push(self.parse_syscall_ref()?);
        }
        let predicate = if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "where") {
            self.bump();
            self.expr_nodes = 0;
            Some(self.parse_or_expr(0)?)
        } else {
            None
        };
        if rules.len() + targets.len() > MAX_RULES {
            return Err(DslError::TooManyRules {
                count: rules.len() + targets.len(),
                max: MAX_RULES,
            });
        }
        for (nr, name) in targets {
            rules.push(PolicyRule {
                action,
                syscall: nr,
                syscall_name: name,
                predicate: predicate.clone(),
                origin: RuleOrigin::User { line },
            });
        }
        Ok(())
    }

    fn parse_or_expr(&mut self, depth: usize) -> Result<ArgExpr, DslError> {
        check_depth(depth, self.peek().line)?;
        let mut items = vec![self.parse_and_expr(depth + 1)?];
        while matches!(self.peek().kind, TokenKind::OrOr) {
            let line = self.bump().line;
            self.count_expr_node(line)?;
            items.push(self.parse_and_expr(depth + 1)?);
        }
        Ok(fold_balanced(items, |a, b| {
            ArgExpr::Or(Box::new(a), Box::new(b))
        }))
    }

    fn parse_and_expr(&mut self, depth: usize) -> Result<ArgExpr, DslError> {
        check_depth(depth, self.peek().line)?;
        let mut items = vec![self.parse_unary_expr(depth + 1)?];
        while matches!(self.peek().kind, TokenKind::AndAnd) {
            let line = self.bump().line;
            self.count_expr_node(line)?;
            items.push(self.parse_unary_expr(depth + 1)?);
        }
        Ok(fold_balanced(items, |a, b| {
            ArgExpr::And(Box::new(a), Box::new(b))
        }))
    }

    fn parse_unary_expr(&mut self, depth: usize) -> Result<ArgExpr, DslError> {
        check_depth(depth, self.peek().line)?;
        if matches!(self.peek().kind, TokenKind::Bang) {
            let line = self.bump().line;
            self.count_expr_node(line)?;
            let inner = self.parse_unary_expr(depth + 1)?;
            return Ok(ArgExpr::Not(Box::new(inner)));
        }
        if matches!(self.peek().kind, TokenKind::LParen) {
            let is_masked = matches!(
                (&self.peek_at(1).kind, &self.peek_at(2).kind),
                (TokenKind::Ident(s), TokenKind::Amp) if parse_arg_idx(s).is_some()
            );
            if is_masked {
                return self.parse_masked_cmp(depth + 1);
            }
            self.bump();
            let inner = self.parse_or_expr(depth + 1)?;
            self.expect(TokenKind::RParen, "')'")?;
            return Ok(inner);
        }
        self.parse_simple_cmp(depth + 1)
    }

    fn parse_masked_cmp(&mut self, depth: usize) -> Result<ArgExpr, DslError> {
        let lline = self.expect(TokenKind::LParen, "'('")?.line;
        self.count_expr_node(lline)?;
        let (arg_name, aline) = self.expect_ident("arg0..arg5")?;
        let arg = parse_arg_idx(&arg_name).ok_or_else(|| DslError::Syntax {
            line: aline,
            message: format!("expected arg0..arg5, found '{arg_name}'"),
        })?;
        self.expect(TokenKind::Amp, "'&'")?;
        let mask = self.parse_const_or(depth + 1)?;
        self.expect(TokenKind::RParen, "')'")?;
        let op_tok = self.bump();
        let value = self.parse_const_or(depth + 1)?;
        match op_tok.kind {
            TokenKind::EqEq => Ok(ArgExpr::MaskedEq { arg, mask, value }),
            TokenKind::BangEq => Ok(ArgExpr::MaskedNe { arg, mask, value }),
            other => Err(DslError::Syntax {
                line: op_tok.line,
                message: format!("masked predicate requires '==' or '!=', found {other:?}"),
            }),
        }
    }

    fn parse_simple_cmp(&mut self, depth: usize) -> Result<ArgExpr, DslError> {
        let (arg_name, aline) = self.expect_ident("arg0..arg5")?;
        self.count_expr_node(aline)?;
        let arg = parse_arg_idx(&arg_name).ok_or_else(|| DslError::Syntax {
            line: aline,
            message: format!("expected arg0..arg5, found '{arg_name}'"),
        })?;
        let op_tok = self.bump();
        let op = match op_tok.kind {
            TokenKind::EqEq => CmpOp::Eq,
            TokenKind::BangEq => CmpOp::Ne,
            TokenKind::Lt => CmpOp::Lt,
            TokenKind::Le => CmpOp::Le,
            TokenKind::Gt => CmpOp::Gt,
            TokenKind::Ge => CmpOp::Ge,
            other => {
                return Err(DslError::Syntax {
                    line: op_tok.line,
                    message: format!("expected comparison operator, found {other:?}"),
                });
            }
        };
        let value = self.parse_const_or(depth + 1)?;
        Ok(ArgExpr::Cmp(ArgCmp { arg, op, value }))
    }

    fn parse_const_or(&mut self, depth: usize) -> Result<u64, DslError> {
        check_depth(depth, self.peek().line)?;
        let mut val = self.parse_const_xor(depth + 1)?;
        while matches!(self.peek().kind, TokenKind::Pipe) {
            self.bump();
            val |= self.parse_const_xor(depth + 1)?;
        }
        Ok(val)
    }

    fn parse_const_xor(&mut self, depth: usize) -> Result<u64, DslError> {
        let mut val = self.parse_const_and(depth + 1)?;
        while matches!(self.peek().kind, TokenKind::Caret) {
            self.bump();
            val ^= self.parse_const_and(depth + 1)?;
        }
        Ok(val)
    }

    fn parse_const_and(&mut self, depth: usize) -> Result<u64, DslError> {
        let mut val = self.parse_const_atom(depth + 1)?;
        while matches!(self.peek().kind, TokenKind::Amp) {
            self.bump();
            val &= self.parse_const_atom(depth + 1)?;
        }
        Ok(val)
    }

    fn parse_const_atom(&mut self, depth: usize) -> Result<u64, DslError> {
        check_depth(depth, self.peek().line)?;
        let tok = self.bump();
        match tok.kind {
            TokenKind::Int(v) => Ok(v),
            TokenKind::Tilde => Ok(!self.parse_const_atom(depth + 1)?),
            TokenKind::LParen => {
                let v = self.parse_const_or(depth + 1)?;
                self.expect(TokenKind::RParen, "')'")?;
                Ok(v)
            }
            TokenKind::Ident(name) => {
                flag_value(self.arch, &name).ok_or_else(|| DslError::Syntax {
                    line: tok.line,
                    message: format!("unknown flag constant '{name}'"),
                })
            }
            other => Err(DslError::Syntax {
                line: tok.line,
                message: format!("expected constant expression, found {other:?}"),
            }),
        }
    }
}

fn fold_balanced<F>(mut items: Vec<ArgExpr>, combine: F) -> ArgExpr
where
    F: Fn(ArgExpr, ArgExpr) -> ArgExpr + Copy,
{
    debug_assert!(!items.is_empty());
    while items.len() > 1 {
        let mut next = Vec::with_capacity(items.len().div_ceil(2));
        let mut iter = items.into_iter();
        while let Some(a) = iter.next() {
            match iter.next() {
                Some(b) => next.push(combine(a, b)),
                None => next.push(a),
            }
        }
        items = next;
    }
    items.pop().expect("non-empty expression list")
}

fn check_depth(depth: usize, line: usize) -> Result<(), DslError> {
    if depth > MAX_EXPR_DEPTH {
        Err(DslError::ExpressionTooDeep {
            line,
            max: MAX_EXPR_DEPTH,
        })
    } else {
        Ok(())
    }
}

fn parse_arg_idx(s: &str) -> Option<u8> {
    let rest = s.strip_prefix("arg")?;
    let idx: u8 = rest.parse().ok()?;
    (idx < 6).then_some(idx)
}
