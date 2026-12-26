/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

use super::{Macro, Variable, Variables, verify::MAX_DOMAIN_LEN};
use crate::SystemTime;
use crate::dns::{decimal_u8, hex_nibble};
use std::{
    borrow::Cow,
    io::{Cursor, Write},
    net::IpAddr,
};

const DEFAULT_DELIMITERS: u64 = 1u64 << (b'.' - b'+');
const LAST_DELIMITER: u8 = b'_' - b'+';
const POSTMASTER: &[u8] = b"postmaster";
const VALUE_BUF_LEN: usize = POSTMASTER.len() + 1 + MAX_DOMAIN_LEN;

type ValueBuf = [u8; VALUE_BUF_LEN];

pub(super) trait MacroValues<'x>: Copy {
    fn stored(self, name: Variable) -> Option<&'x [u8]>;
    fn write(self, name: Variable, buf: &mut ValueBuf) -> &[u8];
}

#[derive(Clone, Copy)]
pub(super) struct CheckValues<'x> {
    pub ip: IpAddr,
    pub sender: &'x str,
    pub checked_domain: &'x str,
    pub helo_domain: &'x str,
    pub host_domain: &'x str,
    pub validated_domain: &'x [u8],
    pub domain: &'x str,
}

impl<'x> CheckValues<'x> {
    pub(super) fn at<'y>(self, domain: &'y str, validated_domain: &'y [u8]) -> CheckValues<'y>
    where
        'x: 'y,
    {
        CheckValues {
            domain,
            validated_domain,
            ..self
        }
    }
}

impl<'x> MacroValues<'x> for CheckValues<'x> {
    fn stored(self, name: Variable) -> Option<&'x [u8]> {
        Some(match name {
            Variable::Sender if !self.sender.is_empty() => self.sender.as_bytes(),
            Variable::SenderLocalPart => match self.sender.split_once('@') {
                Some((local_part, _)) if !local_part.is_empty() => local_part.as_bytes(),
                None if !self.sender.is_empty() => b"",
                _ => POSTMASTER,
            },
            Variable::SenderDomainPart => match self.sender.split_once('@') {
                Some((_, domain)) => domain.as_bytes(),
                None if self.sender.is_empty() => self.checked_domain.as_bytes(),
                None => b"",
            },
            Variable::Domain => self.domain.as_bytes(),
            Variable::ValidatedDomain => self.validated_domain,
            Variable::IpVersion => ip_version(&self.ip),
            Variable::HeloDomain => self.helo_domain.as_bytes(),
            Variable::HostDomain => self.host_domain.as_bytes(),
            Variable::Sender | Variable::Ip | Variable::SmtpIp | Variable::CurrentTime => {
                return None;
            }
        })
    }

    fn write(self, name: Variable, buf: &mut ValueBuf) -> &[u8] {
        match (name, self.ip) {
            (Variable::Sender, _) => {
                write_value(buf, format_args!("postmaster@{}", self.checked_domain))
            }
            (Variable::CurrentTime, _) => write_value(buf, format_args!("{}", current_time())),
            (Variable::SmtpIp, IpAddr::V6(ip)) => write_value(buf, format_args!("{ip}")),
            _ => write_dotted_ip(buf, &self.ip),
        }
    }
}

impl<'x> MacroValues<'x> for &'x Variables<'_> {
    fn stored(self, name: Variable) -> Option<&'x [u8]> {
        let value = self.vars[name as usize].as_ref();
        (!value.is_empty()
            || !self.current_time_on_demand
            || !matches!(name, Variable::CurrentTime))
        .then_some(value)
    }

    fn write(self, _: Variable, buf: &mut ValueBuf) -> &[u8] {
        write_value(buf, format_args!("{}", current_time()))
    }
}

impl Macro {
    /// Expands the macro string using `vars` (RFC 7208, Section 7.3).
    ///
    /// Returns `default` for [`Macro::None`]. When `fqdn` is `true`, a
    /// trailing `.` is appended to a list expansion, and to a variable
    /// expansion that applies a transformer, unless it already ends in one.
    /// Literals, and variables expanded verbatim, are returned unchanged.
    /// Invalid UTF-8 expands to an empty string.
    pub fn eval<'z, 'x: 'z>(
        &'z self,
        vars: &'x Variables<'x>,
        default: &'x str,
        fqdn: bool,
    ) -> Cow<'z, str> {
        self.expand(vars, default, fqdn)
    }

    pub(super) fn expand<'x>(
        &'x self,
        values: impl MacroValues<'x>,
        default: &'x str,
        fqdn: bool,
    ) -> Cow<'x, str> {
        match self {
            Macro::Literal(literal) => std::str::from_utf8(literal).unwrap_or_default().into(),
            Macro::Variable {
                letter,
                num_parts,
                reverse,
                escape,
                delimiters,
            } => match expand_variable(
                values,
                *letter,
                Transform {
                    num_parts: *num_parts,
                    reverse: *reverse,
                    escape: *escape,
                    fqdn,
                    delimiters: *delimiters,
                },
            ) {
                Cow::Borrowed(bytes) => std::str::from_utf8(bytes).unwrap_or_default().into(),
                Cow::Owned(bytes) => String::from_utf8(bytes).unwrap_or_default().into(),
            },
            Macro::List(list) => {
                let mut result = Vec::with_capacity(
                    list.iter()
                        .map(|item| match item {
                            Macro::Literal(literal) => literal.len(),
                            _ => 24,
                        })
                        .sum::<usize>()
                        + 1,
                );
                for item in list {
                    match item {
                        Macro::Literal(literal) => {
                            result.extend_from_slice(literal);
                        }
                        Macro::Variable {
                            letter,
                            num_parts,
                            reverse,
                            escape,
                            delimiters,
                        } => {
                            append_value(
                                &mut result,
                                values,
                                *letter,
                                Transform {
                                    num_parts: *num_parts,
                                    reverse: *reverse,
                                    escape: *escape,
                                    fqdn: false,
                                    delimiters: *delimiters,
                                },
                            );
                        }
                        Macro::List(_) | Macro::None => unreachable!(),
                    }
                }
                if fqdn && matches!(result.last(), Some(last) if *last != b'.') {
                    result.push(b'.');
                }
                String::from_utf8(result).unwrap_or_default().into()
            }
            Macro::None => default.into(),
        }
    }

    /// Returns `true` when the macro string references the `p` macro letter
    /// ([`Variable::ValidatedDomain`]).
    pub fn needs_ptr(&self) -> bool {
        match self {
            Macro::Variable { letter, .. } => *letter == Variable::ValidatedDomain,
            Macro::List(list) => list.iter().any(|m| matches!(m, Macro::Variable { letter, .. } if *letter == Variable::ValidatedDomain)),
            _ => false,
        }
    }
}

impl<'x> Variables<'x> {
    /// Creates an empty set of variables. The `t` macro
    /// ([`Variable::CurrentTime`]) expands to the current time unless it is
    /// set explicitly.
    pub fn new() -> Self {
        Variables {
            current_time_on_demand: true,
            ..Default::default()
        }
    }

    /// Sets the `i`, `v` and `c` macros from the client IP address.
    pub fn set_ip(&mut self, value: &IpAddr) {
        let mut buf = [0; VALUE_BUF_LEN];
        let dotted = write_dotted_ip(&mut buf, value).to_vec();
        self.vars[Variable::SmtpIp as usize] = match value {
            IpAddr::V4(_) => dotted.clone(),
            IpAddr::V6(ip) => ip.to_string().into_bytes(),
        }
        .into();
        self.vars[Variable::Ip as usize] = dotted.into();
        self.vars[Variable::IpVersion as usize] = ip_version(value).into();
    }

    /// Sets the `s` macro and, when the value contains `@`, the `l` (local
    /// part) and `o` (domain) macros. An empty local part sets `l` to
    /// `postmaster` (RFC 7208, Section 4.3).
    pub fn set_sender(&mut self, value: impl Into<Cow<'x, [u8]>>) {
        let value = value.into();
        for (pos, ch) in value.iter().enumerate() {
            if ch == &b'@' {
                self.vars[Variable::SenderLocalPart as usize] = match &value {
                    _ if pos == 0 => Cow::Borrowed(POSTMASTER),
                    Cow::Borrowed(value) => (&value[..pos]).into(),
                    Cow::Owned(value) => value[..pos].to_vec().into(),
                };
                self.vars[Variable::SenderDomainPart as usize] = match &value {
                    Cow::Borrowed(value) => (value.get(pos + 1..).unwrap_or_default()).into(),
                    Cow::Owned(value) => (value.get(pos + 1..).unwrap_or_default()).to_vec().into(),
                };
                break;
            }
        }

        self.vars[Variable::Sender as usize] = value;
    }

    /// Sets the `h` macro (HELO or EHLO domain).
    pub fn set_helo_domain(&mut self, value: impl Into<Cow<'x, [u8]>>) {
        self.vars[Variable::HeloDomain as usize] = value.into();
    }

    /// Sets the `r` macro (domain name of the host performing the check).
    pub fn set_host_domain(&mut self, value: impl Into<Cow<'x, [u8]>>) {
        self.vars[Variable::HostDomain as usize] = value.into();
    }

    /// Sets the `p` macro (validated domain name of the client IP).
    pub fn set_validated_domain(&mut self, value: impl Into<Cow<'x, [u8]>>) {
        self.vars[Variable::ValidatedDomain as usize] = value.into();
    }

    /// Sets the `d` macro (the domain being evaluated).
    pub fn set_domain(&mut self, value: impl Into<Cow<'x, [u8]>>) {
        self.vars[Variable::Domain as usize] = value.into();
    }

    /// Returns the value of the variable `name` after applying the macro
    /// transformers (RFC 7208, Section 7.3).
    ///
    /// The value is split on the characters in the `delimiters` bitmask (bit
    /// `n` stands for the byte `b'+' + n`), reversed when `reverse` is set,
    /// truncated to the `num_parts` right-hand parts (`0` keeps all), joined
    /// with `.` and URL-encoded when `escape` is set. When `fqdn` is `true`
    /// and at least one transformer applies, a trailing `.` is added; a value
    /// without transformers is returned verbatim.
    pub fn get(
        &self,
        name: Variable,
        num_parts: u32,
        reverse: bool,
        escape: bool,
        fqdn: bool,
        delimiters: u64,
    ) -> Cow<'_, [u8]> {
        expand_variable(
            self,
            name,
            Transform {
                num_parts,
                reverse,
                escape,
                fqdn,
                delimiters,
            },
        )
    }
}

fn expand_variable<'x>(
    values: impl MacroValues<'x>,
    name: Variable,
    transform: Transform,
) -> Cow<'x, [u8]> {
    let mut buf;
    let value = match values.stored(name) {
        Some(value) if value.is_empty() || transform.is_verbatim() => {
            return Cow::Borrowed(value);
        }
        Some(value) => value,
        None => {
            buf = [0; VALUE_BUF_LEN];
            values.write(name, &mut buf)
        }
    };
    let mut result = Vec::with_capacity(transform.capacity_for(value));
    append_variable(&mut result, value, transform);
    Cow::Owned(result)
}

fn append_value<'x>(
    result: &mut Vec<u8>,
    values: impl MacroValues<'x>,
    name: Variable,
    transform: Transform,
) {
    match values.stored(name) {
        Some(value) => append_variable(result, value, transform),
        None => append_variable(
            result,
            values.write(name, &mut [0; VALUE_BUF_LEN]),
            transform,
        ),
    }
}

#[derive(Clone, Copy)]
struct Transform {
    num_parts: u32,
    reverse: bool,
    escape: bool,
    fqdn: bool,
    delimiters: u64,
}

impl Transform {
    #[inline(always)]
    fn is_verbatim(&self) -> bool {
        self.num_parts == 0
            && !self.reverse
            && !self.escape
            && self.delimiters == DEFAULT_DELIMITERS
    }

    #[inline(always)]
    fn capacity_for(&self, var: &[u8]) -> usize {
        if self.escape {
            var.len() * 3 + 1
        } else {
            var.len() + 1
        }
    }

    #[inline(always)]
    fn is_delimiter(&self, ch: u8) -> bool {
        let offset = ch.wrapping_sub(b'+');
        offset <= LAST_DELIMITER && (self.delimiters & (1u64 << offset)) != 0
    }
}

fn append_variable(result: &mut Vec<u8>, var: &[u8], transform: Transform) {
    if var.is_empty() || transform.is_verbatim() {
        result.extend_from_slice(var);
    } else {
        append_transformed(result, var, transform);
    }
}

fn append_transformed(result: &mut Vec<u8>, var: &[u8], transform: Transform) {
    let skipped = if transform.num_parts == 0 {
        0
    } else {
        let total = 1 + var.iter().filter(|ch| transform.is_delimiter(**ch)).count();
        total - std::cmp::min(total, transform.num_parts as usize)
    };

    let start = result.len();
    if !transform.reverse {
        for (pos, part) in var
            .split(|ch| transform.is_delimiter(*ch))
            .skip(skipped)
            .enumerate()
        {
            add_part(result, part, pos, transform.escape);
        }
    } else {
        for (pos, part) in var
            .rsplit(|ch| transform.is_delimiter(*ch))
            .skip(skipped)
            .enumerate()
        {
            add_part(result, part, pos, transform.escape);
        }
    }
    if transform.fqdn && !matches!(result.get(start..), Some([.., b'.'])) {
        result.push(b'.');
    }
}

fn current_time() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn ip_version(ip: &IpAddr) -> &'static [u8] {
    match ip {
        IpAddr::V4(_) => b"in-addr",
        IpAddr::V6(_) => b"ip6",
    }
}

fn write_value<'b>(buf: &'b mut ValueBuf, value: std::fmt::Arguments<'_>) -> &'b [u8] {
    let mut cursor = Cursor::new(buf.as_mut_slice());
    let _ = cursor.write_fmt(value);
    let len = cursor.position() as usize;
    buf.get(..len).unwrap_or_default()
}

fn write_dotted_ip<'b>(buf: &'b mut ValueBuf, ip: &IpAddr) -> &'b [u8] {
    let mut len = 0;
    let mut push = |bytes: &[u8]| {
        if let Some(slot) = buf.get_mut(len..len + bytes.len()) {
            slot.copy_from_slice(bytes);
            len += bytes.len();
        }
    };
    match ip {
        IpAddr::V4(ip) => {
            for (pos, octet) in ip.octets().into_iter().enumerate() {
                if pos > 0 {
                    push(b".");
                }
                push(decimal_u8(octet, &mut [0; 3]));
            }
        }
        IpAddr::V6(ip) => {
            for (pos, octet) in ip.octets().into_iter().enumerate() {
                if pos > 0 {
                    push(b".");
                }
                push(&[hex_nibble(octet >> 4), b'.', hex_nibble(octet)]);
            }
        }
    }
    buf.get(..len).unwrap_or_default()
}

#[inline(always)]
fn add_part(result: &mut Vec<u8>, part: &[u8], pos: usize, escape: bool) {
    if pos > 0 {
        result.push(b'.');
    }
    if !escape {
        result.extend_from_slice(part);
    } else {
        for &ch in part {
            if ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'.' | b'_' | b'~') {
                result.push(ch);
            } else {
                result.extend_from_slice(&[b'%', hex_nibble(ch >> 4), hex_nibble(ch)]);
            }
        }
    }
}

#[cfg(test)]
mod test {
    use std::net::IpAddr;

    use crate::spf::{
        Macro, Variable, Variables,
        macros::{CheckValues, DEFAULT_DELIMITERS},
        parse::{MacroKind, SPFParser},
    };

    // The values read on demand by check_host() expand like the ones stored in Variables.
    #[test]
    fn check_values_match_variables() {
        const LETTERS: [Variable; 10] = [
            Variable::Sender,
            Variable::SenderLocalPart,
            Variable::SenderDomainPart,
            Variable::Domain,
            Variable::Ip,
            Variable::ValidatedDomain,
            Variable::IpVersion,
            Variable::HeloDomain,
            Variable::SmtpIp,
            Variable::HostDomain,
        ];
        let long_domain = format!("{}com", "abcdefg.".repeat(31));
        for checked_domain in ["checked.example.org", "a@b.example.org", &long_domain] {
            for sender in [
                "",
                "a.b-c@o.example.org",
                "@o.org",
                "nobody",
                "a@b@c.org",
                "@",
            ] {
                for ip in ["192.0.2.3", "0.10.255.100", "2001:db8::cb01", "::"] {
                    let ip = ip.parse::<IpAddr>().unwrap();
                    let values = CheckValues {
                        ip,
                        sender,
                        checked_domain,
                        helo_domain: "helo.example.org",
                        host_domain: "",
                        validated_domain: b"mx.example.org",
                        domain: "sub.current.example.org",
                    };
                    let postmaster = format!("postmaster@{checked_domain}");
                    let mut vars = Variables::new();
                    vars.set_ip(&ip);
                    vars.set_sender(if sender.is_empty() {
                        postmaster.as_bytes()
                    } else {
                        sender.as_bytes()
                    });
                    vars.set_helo_domain("helo.example.org".as_bytes());
                    vars.set_host_domain("".as_bytes());
                    vars.set_validated_domain("mx.example.org".as_bytes());
                    vars.set_domain("sub.current.example.org".as_bytes());

                    for letter in LETTERS {
                        for (num_parts, reverse, escape, delimiters) in [
                            (0, false, false, DEFAULT_DELIMITERS),
                            (2, false, false, DEFAULT_DELIMITERS),
                            (0, true, false, DEFAULT_DELIMITERS),
                            (1, true, true, DEFAULT_DELIMITERS << 1 | 0b100),
                            (0, false, true, DEFAULT_DELIMITERS),
                        ] {
                            let variable = Macro::Variable {
                                letter,
                                num_parts,
                                reverse,
                                escape,
                                delimiters,
                            };
                            let list = Macro::List(Box::new([
                                Macro::Literal(Box::from(b"x.".as_slice())),
                                variable.clone(),
                            ]));
                            for item in [variable, list] {
                                for fqdn in [false, true] {
                                    assert_eq!(
                                        item.expand(values, "", fqdn),
                                        item.eval(&vars, "", fqdn),
                                        "{item:?} {sender:?} {ip}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // The time is written when it is needed, unless it was set.
    #[test]
    fn expand_current_time() {
        let time = Macro::Variable {
            letter: Variable::CurrentTime,
            num_parts: 0,
            reverse: false,
            escape: false,
            delimiters: DEFAULT_DELIMITERS,
        };
        let vars = Variables::new();
        assert!(time.eval(&vars, "", true).parse::<u64>().unwrap() > 1_700_000_000);
        assert_eq!(time.eval(&Variables::default(), "", true), "");
    }

    #[test]
    fn expand_macro() {
        let mut vars = Variables::new();
        vars.set_sender("strong-bad@email.example.com".as_bytes());
        vars.set_ip(&"192.0.2.3".parse::<IpAddr>().unwrap());
        vars.set_validated_domain("mx.example.org".as_bytes());
        vars.set_domain("email.example.com".as_bytes());
        vars.set_helo_domain("....".as_bytes());

        for (macro_string, expansion) in [
            ("%{s}", "strong-bad@email.example.com"),
            ("%{o}", "email.example.com"),
            ("%{d}", "email.example.com"),
            ("%{d4}", "email.example.com"),
            ("%{d3}", "email.example.com"),
            ("%{d2}", "example.com"),
            ("%{d1}", "com"),
            ("%{dr}", "com.example.email"),
            ("%{d2r}", "example.email"),
            ("%{l}", "strong-bad"),
            ("%{l-}", "strong.bad"),
            ("%{lr}", "strong-bad"),
            ("%{lr-}", "bad.strong"),
            ("%{l1r-}", "strong"),
            ("%{p1r}", "mx"),
            ("%{h3r}", ".."),
            (
                "%{ir}.%{v}._spf.%{d2}",
                "3.2.0.192.in-addr._spf.example.com",
            ),
            ("%{lr-}.lp._spf.%{d2}", "bad.strong.lp._spf.example.com"),
            (
                "%{lr-}.lp.%{ir}.%{v}._spf.%{d2}",
                "bad.strong.lp.3.2.0.192.in-addr._spf.example.com",
            ),
            (
                "%{ir}.%{v}.%{l1r-}.lp._spf.%{d2}",
                "3.2.0.192.in-addr.strong.lp._spf.example.com",
            ),
            (
                "%{d2}.trusted-domains.example.net",
                "example.com.trusted-domains.example.net",
            ),
        ] {
            let m = macro_string
                .as_bytes()
                .iter()
                .macro_string(MacroKind::DomainSpec)
                .unwrap();
            assert_eq!(m.eval(&vars, "", false), expansion, "{macro_string:?}");
        }

        let mut vars = Variables::new();
        vars.set_sender("strong-bad@email.example.com".as_bytes());
        vars.set_ip(&"2001:db8::cb01".parse::<IpAddr>().unwrap());
        vars.set_validated_domain("mx.example.org".as_bytes());
        vars.set_domain("email.example.com".as_bytes());

        for (macro_string, expansion) in [
            (
                "%{ir}.%{v}._spf.%{d2}",
                concat!(
                    "1.0.b.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.",
                    "0.0.0.0.0.8.b.d.0.1.0.0.2.ip6._spf.example.com"
                ),
            ),
            ("%{c}", "2001:db8::cb01"),
            (
                "%{c} is not one of %{d}'s designated mail servers.",
                "2001:db8::cb01 is not one of email.example.com's designated mail servers.",
            ),
            (
                "See http://%{d}/why.html?s=%{S}&i=%{C}",
                concat!(
                    "See http://email.example.com/why.html?",
                    "s=strong-bad%40email.example.com&i=2001%3adb8%3a%3acb01"
                ),
            ),
        ] {
            let m = macro_string
                .as_bytes()
                .iter()
                .macro_string(MacroKind::Explanation)
                .unwrap();
            assert_eq!(m.eval(&vars, "", false), expansion, "{macro_string:?}");
        }
    }
}
