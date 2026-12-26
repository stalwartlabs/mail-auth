/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

//! DKIM1 header and body canonicalization (RFC 6376, Section 3.4).

use super::{Canonicalization, Signature};
use crate::headers::{HeaderStream, Writable, Writer};
use std::ops::ControlFlow::{self, Break, Continue};

/// Incremental body hasher for streaming DKIM signing.
///
/// This struct allows body content to be fed in chunks while maintaining
/// the canonicalization state between calls.
pub(crate) struct BodyHasher<H> {
    hasher: H,
    canonicalization: Canonicalization,
    body_length_limit: u64,
    bytes_hashed: u64,
    state: CanonicalState,
    done: bool,
}

impl<H: Writer> BodyHasher<H> {
    /// Creates a new incremental body hasher.
    ///
    /// # Arguments
    /// * `hasher` - The hash context to write canonicalized body to
    /// * `canonicalization` - The body canonicalization algorithm to use
    /// * `body_length_limit` - Maximum bytes to hash (0 = unlimited)
    pub fn new(hasher: H, canonicalization: Canonicalization, body_length_limit: u64) -> Self {
        Self {
            hasher,
            canonicalization,
            body_length_limit,
            bytes_hashed: 0,
            state: CanonicalState::new(),
            done: false,
        }
    }

    /// Feed a chunk of body data to the hasher.
    ///
    /// Data is canonicalized according to the configured algorithm and
    /// written to the underlying hash context.
    pub fn write(&mut self, chunk: &[u8]) {
        if self.done {
            return;
        }

        let chunk = if self.body_length_limit > 0 {
            let remaining = self.body_length_limit.saturating_sub(self.bytes_hashed);
            if remaining == 0 {
                return;
            }
            &chunk[..remaining.min(chunk.len() as u64) as usize]
        } else {
            chunk
        };

        self.bytes_hashed += chunk.len() as u64;
        self.state
            .write(self.canonicalization, chunk, &mut self.hasher);
    }

    /// Finalize the body hash.
    ///
    /// Applies the final canonicalization rules (trailing CRLF handling)
    /// and returns the completed hash context along with the number of
    /// body bytes that were processed.
    pub fn finish(mut self) -> (H, u64) {
        if !self.done {
            self.done = true;
            self.state.finish(self.canonicalization, &mut self.hasher);
        }
        (self.hasher, self.bytes_hashed)
    }
}

const CRLF_RUN_MAX: usize = 32;
const CRLF_RUN: [u8; CRLF_RUN_MAX * 2] = {
    let mut run = [b'\r'; CRLF_RUN_MAX * 2];
    let mut pos = 1;
    while pos < run.len() {
        run[pos] = b'\n';
        pos += 2;
    }
    run
};
const SWAR_ONES: u64 = 0x0101_0101_0101_0101;
const SWAR_HIGH: u64 = 0x8080_8080_8080_8080;
const MEMCHR_MIN_LEN: usize = 16;
const RUN_BLOCK: usize = 32;
const SHORT_RUN_BREAKS: usize = 3;

#[inline(always)]
fn write_crlf_run(writer: &mut impl Writer, count: usize) {
    if count == 1 {
        writer.write(b"\r\n");
    } else if count > 1 {
        let mut left = count;
        while left != 0 {
            let take = left.min(CRLF_RUN_MAX);
            writer.write(&CRLF_RUN[..take * 2]);
            left -= take;
        }
    }
}

#[inline(always)]
fn find_line_break(haystack: &[u8]) -> Option<usize> {
    use memchr::memchr2;

    if haystack.len() >= MEMCHR_MIN_LEN {
        memchr2(b'\r', b'\n', haystack)
    } else {
        haystack.iter().position(|&ch| ch == b'\r' || ch == b'\n')
    }
}

#[inline(always)]
fn find_wsp_or_break(haystack: &[u8]) -> Option<usize> {
    let (words, tail) = haystack.as_chunks::<8>();

    for (index, word) in words.iter().enumerate() {
        let value = u64::from_le_bytes(*word);
        let found = value.wrapping_sub(SWAR_ONES * 0x21) & !value & SWAR_HIGH;
        if found != 0 {
            return Some(index * 8 + (found.trailing_zeros() / 8) as usize);
        }
    }

    tail.iter()
        .position(|&ch| ch <= b' ')
        .map(|pos| words.len() * 8 + pos)
}

#[inline(always)]
fn simple_break(chunk: &[u8], offset: usize) -> ControlFlow<usize, usize> {
    let Some(pos) = find_line_break(&chunk[offset..]) else {
        return Break(chunk.len());
    };
    let start = offset + pos;
    match &chunk[start..] {
        [b'\r', b'\n', next, ..] if *next != b'\r' && *next != b'\n' => Continue(start + 2),
        _ => Break(start),
    }
}

#[inline(always)]
fn relaxed_break(chunk: &[u8], offset: usize) -> ControlFlow<usize, usize> {
    let Some(pos) = find_wsp_or_break(&chunk[offset..]) else {
        return Break(chunk.len());
    };
    let start = offset + pos;
    match &chunk[start..] {
        [b' ', next, ..] if start != 0 && *next > b' ' => Continue(start + 2),
        [b'\r', b'\n', next, ..] if start != 0 && *next > b' ' => Continue(start + 2),
        [b'\t' | b'\n' | b'\r' | b' ', ..] => Break(start),
        _ => Continue(start + 1),
    }
}

#[inline(always)]
fn skip_run_blocks(chunk: &[u8], from: usize, ends_run: impl Fn(u8, u8) -> bool) -> usize {
    let (before, _) = chunk[from - 1..].as_chunks::<RUN_BLOCK>();
    let (blocks, _) = chunk[from..].as_chunks::<RUN_BLOCK>();
    let skipped = before
        .iter()
        .zip(blocks)
        .take_while(|(before, block)| {
            !before
                .iter()
                .zip(*block)
                .fold(false, |ends, (last, ch)| ends | ends_run(*last, *ch))
        })
        .count();
    let offset = from + skipped * RUN_BLOCK;

    match &chunk[from..offset] {
        [.., b'\r', b'\n'] => offset - 2,
        [.., last] if *last <= b' ' => offset - 1,
        _ => offset,
    }
}

#[inline(never)]
fn simple_long_run_end(chunk: &[u8], from: usize) -> usize {
    let mut offset = skip_run_blocks(chunk, from, |last, ch| {
        ((last == b'\r') != (ch == b'\n')) | ((last == b'\n') & (ch == b'\r'))
    });

    loop {
        match simple_break(chunk, offset) {
            Continue(next) => offset = next,
            Break(end) => return end,
        }
    }
}

#[inline(never)]
fn relaxed_long_run_end(chunk: &[u8], from: usize) -> usize {
    let mut offset = skip_run_blocks(chunk, from, |last, ch| {
        (ch == b'\t')
            | ((last == b'\r') != (ch == b'\n'))
            | ((last <= b' ') & (ch <= b' ') & (last != b'\r'))
    });

    loop {
        match relaxed_break(chunk, offset) {
            Continue(next) => offset = next,
            Break(end) => return end,
        }
    }
}

fn simple_run_end(chunk: &[u8]) -> usize {
    let mut offset = 0;

    for _ in 0..SHORT_RUN_BREAKS {
        match simple_break(chunk, offset) {
            Continue(next) => offset = next,
            Break(end) => return end,
        }
    }

    simple_long_run_end(chunk, offset)
}

fn relaxed_run_end(chunk: &[u8]) -> usize {
    let mut offset = 0;

    for _ in 0..SHORT_RUN_BREAKS {
        match relaxed_break(chunk, offset) {
            Continue(next) => offset = next,
            Break(end) => return end,
        }
    }

    relaxed_long_run_end(chunk, offset)
}

struct CanonicalState {
    crlf_seq: usize,
    last_ch: u8,
    is_empty: bool,
}

impl CanonicalState {
    fn new() -> Self {
        CanonicalState {
            crlf_seq: 0,
            last_ch: 0,
            is_empty: true,
        }
    }

    fn write(
        &mut self,
        canonicalization: Canonicalization,
        chunk: &[u8],
        writer: &mut impl Writer,
    ) {
        match canonicalization {
            Canonicalization::Relaxed => self.write_relaxed(chunk, writer),
            Canonicalization::Simple => self.write_simple(chunk, writer),
        }
    }

    fn finish(&mut self, canonicalization: Canonicalization, writer: &mut impl Writer) {
        match canonicalization {
            Canonicalization::Relaxed => {
                if !self.is_empty {
                    writer.write(b"\r\n");
                }
            }
            Canonicalization::Simple => {
                writer.write(b"\r\n");
            }
        }
    }

    #[inline(always)]
    fn flush_breaks(&mut self, writer: &mut impl Writer) {
        if self.crlf_seq != 0 {
            write_crlf_run(writer, self.crlf_seq);
            self.crlf_seq = 0;
        }
    }

    fn write_simple(&mut self, chunk: &[u8], writer: &mut impl Writer) {
        let mut rest = chunk;

        while !rest.is_empty() {
            let (run, tail) = rest.split_at(simple_run_end(rest));

            if !run.is_empty() {
                self.flush_breaks(writer);
                writer.write(run);
                self.is_empty = false;
            }

            let mut consumed = 0;
            let mut breaks = self.crlf_seq;

            for &ch in tail {
                match ch {
                    b'\n' => breaks += 1,
                    b'\r' => {}
                    _ => break,
                }
                consumed += 1;
            }

            self.crlf_seq = breaks;
            rest = &tail[consumed..];
        }
    }

    fn write_relaxed(&mut self, chunk: &[u8], writer: &mut impl Writer) {
        let mut rest = chunk;

        while !rest.is_empty() {
            let (run, tail) = rest.split_at(relaxed_run_end(rest));

            if let Some(&last_ch) = run.last() {
                self.flush_breaks(writer);
                if self.last_ch == b' ' || self.last_ch == b'\t' {
                    writer.write(b" ");
                }
                writer.write(run);
                self.is_empty = false;
                self.last_ch = last_ch;
            }

            let mut consumed = 0;

            for &ch in tail {
                match ch {
                    b'\n' => self.crlf_seq += 1,
                    b' ' | b'\t' | b'\r' => {}
                    _ => break,
                }
                consumed += 1;
                self.last_ch = ch;
            }

            rest = &tail[consumed..];
        }
    }
}

pub(crate) struct CanonicalBody<'a> {
    canonicalization: Canonicalization,
    body: &'a [u8],
}

impl Writable for CanonicalBody<'_> {
    fn write(self, hasher: &mut impl Writer) {
        let mut state = CanonicalState::new();
        state.write(self.canonicalization, self.body, hasher);
        state.finish(self.canonicalization, hasher);
    }
}

impl Canonicalization {
    pub(crate) fn canonicalize_headers<'a>(
        &self,
        headers: impl Iterator<Item = (&'a [u8], &'a [u8])>,
        hasher: &mut impl Writer,
    ) {
        match self {
            Canonicalization::Relaxed => {
                for (name, value) in headers {
                    write_relaxed_name(name, hasher);
                    write_relaxed_value(value, hasher);
                }
            }
            Canonicalization::Simple => {
                for (name, value) in headers {
                    hasher.write(name);
                    hasher.write(b":");
                    hasher.write(value);
                }
            }
        }
    }

    pub(crate) fn canonical_headers<'a>(
        &self,
        headers: Vec<(&'a [u8], &'a [u8])>,
    ) -> CanonicalHeaders<'a> {
        CanonicalHeaders {
            canonicalization: *self,
            headers,
        }
    }

    pub(crate) fn canonical_body<'a>(&self, body: &'a [u8], l: u64) -> CanonicalBody<'a> {
        CanonicalBody {
            canonicalization: *self,
            body: if l == 0 {
                body
            } else {
                &body[..l.min(body.len() as u64) as usize]
            },
        }
    }

    pub(crate) fn serialize_name(&self, writer: &mut impl Writer) {
        writer.write(match self {
            Canonicalization::Relaxed => b"relaxed",
            Canonicalization::Simple => b"simple",
        });
    }
}

impl Signature {
    pub(crate) fn canonicalize<'x>(
        &self,
        mut message: impl HeaderStream<'x>,
    ) -> (usize, CanonicalHeaders<'x>, Vec<String>, CanonicalBody<'x>) {
        let mut headers = Vec::with_capacity(self.h.len());
        let mut found_headers = FoundHeaders::default();
        let mut signed_headers = Vec::with_capacity(self.h.len());

        while let Some((name, value)) = message.next_header() {
            if let Some(pos) = self
                .h
                .iter()
                .position(|header| name.eq_ignore_ascii_case(header.as_bytes()))
            {
                headers.push((name, value));
                found_headers.insert(pos);
                signed_headers.push(std::str::from_utf8(name).unwrap().into());
            }
        }

        let body = message.body();
        let body_len = body.len();
        let canonical_headers = self.ch.canonical_headers(headers);
        let canonical_body = self.cb.canonical_body(body, u64::MAX);

        signed_headers.reverse();
        for (pos, header) in self.h.iter().enumerate() {
            if !found_headers.contains(pos) {
                signed_headers.push(header.to_string());
            }
        }

        (body_len, canonical_headers, signed_headers, canonical_body)
    }
}

pub(crate) struct CanonicalHeaders<'a> {
    canonicalization: Canonicalization,
    headers: Vec<(&'a [u8], &'a [u8])>,
}

impl Writable for CanonicalHeaders<'_> {
    fn write(self, writer: &mut impl Writer) {
        self.canonicalization
            .canonicalize_headers(self.headers.into_iter().rev(), writer)
    }
}

const LANE_ONES: u64 = 0x0101_0101_0101_0101;
const LANE_HIGH: u64 = 0x8080_8080_8080_8080;
const NAME_BUF_LEN: usize = 64;

#[inline(always)]
const fn zero_lanes(word: u64) -> u64 {
    word.wrapping_sub(LANE_ONES) & !word & LANE_HIGH
}

#[inline(always)]
const fn whitespace_lanes(word: u64) -> u64 {
    zero_lanes(word ^ (LANE_ONES * 0x09))
        | zero_lanes(word ^ (LANE_ONES * 0x0a))
        | zero_lanes(word ^ (LANE_ONES * 0x0c))
        | zero_lanes(word ^ (LANE_ONES * 0x0d))
        | zero_lanes(word ^ (LANE_ONES * 0x20))
}

#[inline(always)]
pub(crate) fn find_whitespace(bytes: &[u8]) -> Option<usize> {
    let (words, tail) = bytes.as_chunks::<8>();
    for (index, word) in words.iter().enumerate() {
        let lanes = whitespace_lanes(u64::from_le_bytes(*word));
        if lanes != 0 {
            return Some(index * 8 + (lanes.trailing_zeros() / 8) as usize);
        }
    }

    tail.iter()
        .position(u8::is_ascii_whitespace)
        .map(|offset| words.len() * 8 + offset)
}

pub(crate) struct SpacedToken<'a> {
    pub spaces: &'a [u8],
    pub token: &'a [u8],
    pub spaces_and_token: &'a [u8],
}

pub(crate) struct SpacedTokens<'a> {
    rest: &'a [u8],
}

impl<'a> SpacedTokens<'a> {
    #[inline(always)]
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }
}

impl<'a> Iterator for SpacedTokens<'a> {
    type Item = SpacedToken<'a>;

    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        let start = self.rest.iter().position(|ch| !ch.is_ascii_whitespace())?;
        let end = find_whitespace(&self.rest[start..]).map_or(self.rest.len(), |len| start + len);
        let (spaces_and_token, rest) = self.rest.split_at_checked(end)?;
        let (spaces, token) = spaces_and_token.split_at_checked(start)?;
        self.rest = rest;

        Some(SpacedToken {
            spaces,
            token,
            spaces_and_token,
        })
    }
}

#[inline(always)]
fn fill_lowercase(buf: &mut [u8; NAME_BUF_LEN], name: &[u8]) -> usize {
    let mut len = 0;
    for (slot, ch) in buf
        .iter_mut()
        .zip(name.iter().filter(|ch| !ch.is_ascii_whitespace()))
    {
        *slot = ch.to_ascii_lowercase();
        len += 1;
    }
    len
}

pub(crate) fn write_relaxed_name(name: &[u8], writer: &mut impl Writer) {
    let mut buf = [0u8; NAME_BUF_LEN];
    let mut rest = name;

    while rest.len() >= NAME_BUF_LEN {
        let (chunk, tail) = rest.split_at(NAME_BUF_LEN - 1);
        let len = fill_lowercase(&mut buf, chunk);
        writer.write(buf.get(..len).unwrap_or_default());
        rest = tail;
    }

    let len = fill_lowercase(&mut buf, rest);
    if let Some(slot) = buf.get_mut(len) {
        *slot = b':';
    }
    writer.write(buf.get(..len + 1).unwrap_or_default());
}

fn write_relaxed_value(value: &[u8], writer: &mut impl Writer) {
    let mut tokens = SpacedTokens::new(value);

    if let Some(first) = tokens.next() {
        writer.write(first.token);

        for token in tokens {
            if token.spaces == b" " {
                writer.write(token.spaces_and_token);
            } else {
                if matches!(token.spaces.last(), Some(b' ' | b'\t')) {
                    writer.write(b" ");
                }
                writer.write(token.token);
            }
        }
    }

    if value.last() == Some(&b'\n') {
        writer.write(b"\r\n");
    }
}

#[derive(Default)]
pub(crate) struct FoundHeaders {
    inline: u64,
    spilled: Vec<u64>,
}

impl FoundHeaders {
    pub(crate) fn insert(&mut self, position: usize) {
        match position.checked_sub(u64::BITS as usize) {
            None => self.inline |= 1 << position,
            Some(offset) => {
                let word = offset / u64::BITS as usize;
                if self.spilled.len() <= word {
                    self.spilled.resize(word + 1, 0);
                }
                if let Some(slot) = self.spilled.get_mut(word) {
                    *slot |= 1 << (offset % u64::BITS as usize);
                }
            }
        }
    }

    pub(crate) fn contains(&self, position: usize) -> bool {
        match position.checked_sub(u64::BITS as usize) {
            None => self.inline & (1 << position) != 0,
            Some(offset) => self
                .spilled
                .get(offset / u64::BITS as usize)
                .is_some_and(|word| word & (1 << (offset % u64::BITS as usize)) != 0),
        }
    }
}

#[cfg(test)]
mod test {
    use super::{
        BodyHasher, CanonicalBody, CanonicalHeaders, RUN_BLOCK, relaxed_run_end, simple_run_end,
    };
    use crate::{
        crypto::{HashContext, HashImpl, Sha256},
        dkim::Canonicalization,
        headers::{HeaderIterator, Writable, Writer},
    };
    use encodify::base64;

    fn reference_run_end(chunk: &[u8], canonicalization: Canonicalization) -> usize {
        let relaxed = canonicalization == Canonicalization::Relaxed;
        let continues = |pos: usize| {
            chunk.get(pos).is_some_and(|next| match canonicalization {
                Canonicalization::Relaxed => *next > b' ',
                Canonicalization::Simple => !matches!(next, b'\r' | b'\n'),
            })
        };
        let mut pos = 0;
        while let Some(ch) = chunk.get(pos) {
            pos += match ch {
                b'\r'
                    if !(relaxed && pos == 0)
                        && chunk.get(pos + 1) == Some(&b'\n')
                        && continues(pos + 2) =>
                {
                    2
                }
                b' ' if relaxed && pos != 0 && continues(pos + 1) => 1,
                b'\r' | b'\n' => return pos,
                b' ' | b'\t' if relaxed => return pos,
                _ => 1,
            };
        }
        chunk.len()
    }

    fn assert_run_ends(chunk: &[u8]) {
        assert_eq!(
            simple_run_end(chunk),
            reference_run_end(chunk, Canonicalization::Simple),
            "{chunk:?}"
        );
        assert_eq!(
            relaxed_run_end(chunk),
            reference_run_end(chunk, Canonicalization::Relaxed),
            "{chunk:?}"
        );
    }

    // Every kind of break ends a run at the same byte wherever it falls in a block.
    #[test]
    fn run_end_at_every_position() {
        const BREAKS: [&[u8]; 16] = [
            b" ",
            b"\t",
            b"\r",
            b"\n",
            b"\r\n",
            b"\n\r",
            b"\r\r\n",
            b"\r\n\n",
            b"\r\n\r\n",
            b"  ",
            b" \r\n",
            b"\r\n ",
            b"\r\n\t",
            b"\x01 ",
            b" \x01",
            b"\r\n\x00",
        ];
        const HEADS: [&[u8]; 3] = [b"a b c d ", b"a\r\nb\r\nc\r\nd\r\n", b"a b c d"];
        for head in HEADS {
            for len in 0..RUN_BLOCK * 3 {
                for first in BREAKS {
                    for gap in 0..=RUN_BLOCK {
                        let mut chunk = head.to_vec();
                        chunk.resize(head.len() + len, b'x');
                        chunk.extend_from_slice(first);
                        assert_run_ends(&chunk);
                        chunk.resize(chunk.len() + gap, b'y');
                        chunk.extend_from_slice(b"\r\n");
                        assert_run_ends(&chunk);
                        chunk.extend_from_slice(&[b'z'; RUN_BLOCK * 2]);
                        assert_run_ends(&chunk);
                    }
                }
            }
        }
    }

    // Random mixes of text and breaks end their runs where the reference does.
    #[test]
    fn run_end_matches_reference() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut chunk = Vec::new();
        for round in 0..200_000u64 {
            chunk.clear();
            let spread = 9 + round % 89;
            for _ in 0..round % 131 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                match state % spread {
                    0 => chunk.push(b' '),
                    1 | 2 => chunk.extend_from_slice(b"\r\n"),
                    3 => chunk.push(b"\t\r\n\0\x0b\x7f \xff"[(state >> 40) as usize % 8]),
                    4 => chunk.extend_from_slice(b"a b"),
                    _ => chunk.push(b'a' + (state >> 50) as u8 % 26),
                }
            }
            assert_run_ends(&chunk);
        }
    }

    #[test]
    #[allow(clippy::needless_collect)]
    fn dkim_canonicalize() {
        for (message, (relaxed_headers, relaxed_body), (simple_headers, simple_body)) in [
            (
                concat!(
                    "A: X\r\n",
                    "B : Y\t\r\n",
                    "\tZ  \r\n",
                    "\r\n",
                    " C \r\n",
                    "D \t E\r\n"
                ),
                (
                    concat!("a:X\r\n", "b:Y Z\r\n",),
                    concat!(" C\r\n", "D E\r\n"),
                ),
                ("A: X\r\nB : Y\t\r\n\tZ  \r\n", " C \r\nD \t E\r\n"),
            ),
            (
                concat!(
                    "  From : John\tdoe <jdoe@domain.com>\t\r\n",
                    "SUB JECT:\ttest  \t  \r\n\r\n",
                    " body \t   \r\n",
                    "\r\n",
                    "\r\n",
                ),
                (
                    concat!("from:John doe <jdoe@domain.com>\r\n", "subject:test\r\n"),
                    " body\r\n",
                ),
                (
                    concat!(
                        "  From : John\tdoe <jdoe@domain.com>\t\r\n",
                        "SUB JECT:\ttest  \t  \r\n"
                    ),
                    " body \t   \r\n",
                ),
            ),
            (
                "H: value\t\r\n\r\n",
                ("h:value\r\n", ""),
                ("H: value\t\r\n", "\r\n"),
            ),
            (
                "\tx\t: \t\t\tz\r\n\r\nabc",
                ("x:z\r\n", "abc\r\n"),
                ("\tx\t: \t\t\tz\r\n", "abc\r\n"),
            ),
            (
                "Subject: hello\r\n\r\n\r\n",
                ("subject:hello\r\n", ""),
                ("Subject: hello\r\n", "\r\n"),
            ),
        ] {
            let mut header_iterator = HeaderIterator::new(message.as_bytes());
            let parsed_headers = (&mut header_iterator).collect::<Vec<_>>();
            let raw_body = header_iterator
                .body_offset()
                .map(|pos| &message.as_bytes()[pos..])
                .unwrap_or_default();

            for (canonicalization, expected_headers, expected_body) in [
                (Canonicalization::Relaxed, relaxed_headers, relaxed_body),
                (Canonicalization::Simple, simple_headers, simple_body),
            ] {
                let mut headers = Vec::new();
                CanonicalHeaders {
                    canonicalization,
                    headers: parsed_headers.iter().cloned().rev().collect(),
                }
                .write(&mut headers);
                assert_eq!(expected_headers, String::from_utf8(headers).unwrap());

                let mut body = Vec::new();
                CanonicalBody {
                    canonicalization,
                    body: raw_body,
                }
                .write(&mut body);
                assert_eq!(expected_body, String::from_utf8(body).unwrap());
            }
        }

        for (canonicalization, hash) in [
            (
                Canonicalization::Relaxed,
                "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
            ),
            (
                Canonicalization::Simple,
                "frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=",
            ),
        ] {
            for body in ["\r\n", ""] {
                let mut hasher = Sha256::hasher();
                CanonicalBody {
                    canonicalization,
                    body: body.as_bytes(),
                }
                .write(&mut hasher);

                assert_eq!(base64::STANDARD.encode(hasher.complete()), hash);
            }
        }
    }

    #[test]
    fn body_hasher_matches_canonical_body() {
        for (body, canonicalization) in [
            (" C \r\nD \t E\r\n", Canonicalization::Relaxed),
            (" C \r\nD \t E\r\n", Canonicalization::Simple),
            (" body \t   \r\n\r\n\r\n", Canonicalization::Relaxed),
            (" body \t   \r\n\r\n\r\n", Canonicalization::Simple),
            ("", Canonicalization::Relaxed),
            ("", Canonicalization::Simple),
            ("\r\n", Canonicalization::Relaxed),
            ("\r\n", Canonicalization::Simple),
            ("abc", Canonicalization::Relaxed),
            ("abc", Canonicalization::Simple),
            ("hello world\r\n", Canonicalization::Relaxed),
            ("hello world\r\n", Canonicalization::Simple),
        ] {
            let mut expected_hasher = Sha256::hasher();
            CanonicalBody {
                canonicalization,
                body: body.as_bytes(),
            }
            .write(&mut expected_hasher);
            let expected_hash = expected_hasher.complete();

            let mut body_hasher = BodyHasher::new(Sha256::hasher(), canonicalization, 0);
            body_hasher.write(body.as_bytes());
            let (actual_hasher, _) = body_hasher.finish();
            let actual_hash = actual_hasher.complete();

            assert_eq!(
                expected_hash.as_ref(),
                actual_hash.as_ref(),
                "BodyHasher (single chunk) mismatch for body {:?} with {:?} canonicalization",
                body,
                canonicalization
            );
        }
    }

    #[test]
    fn body_hasher_chunked_matches_single() {
        let body = " C \r\nD \t E\r\nMore content here\r\n\r\n";

        for canonicalization in [Canonicalization::Relaxed, Canonicalization::Simple] {
            let mut single_hasher = BodyHasher::new(Sha256::hasher(), canonicalization, 0);
            single_hasher.write(body.as_bytes());
            let (single_result, single_len) = single_hasher.finish();
            let single_hash = single_result.complete();

            for chunk_size in [1, 2, 3, 5, 7, 10] {
                let mut chunked_hasher = BodyHasher::new(Sha256::hasher(), canonicalization, 0);
                for chunk in body.as_bytes().chunks(chunk_size) {
                    chunked_hasher.write(chunk);
                }
                let (chunked_result, chunked_len) = chunked_hasher.finish();
                let chunked_hash = chunked_result.complete();

                assert_eq!(
                    single_hash.as_ref(),
                    chunked_hash.as_ref(),
                    "Chunked (size {}) mismatch for {:?} canonicalization",
                    chunk_size,
                    canonicalization
                );
                assert_eq!(single_len, chunked_len);
            }
        }
    }

    #[test]
    fn body_hasher_length_limit() {
        let body = "Hello World! This is a test body.\r\n";

        for canonicalization in [Canonicalization::Relaxed, Canonicalization::Simple] {
            let mut limited_hasher = BodyHasher::new(Sha256::hasher(), canonicalization, 10);
            limited_hasher.write(body.as_bytes());
            let (limited_result, limited_len) = limited_hasher.finish();
            let limited_hash = limited_result.complete();

            let mut expected_hasher = Sha256::hasher();
            CanonicalBody {
                canonicalization,
                body: &body.as_bytes()[..10],
            }
            .write(&mut expected_hasher);
            let expected_hash = expected_hasher.complete();

            assert_eq!(
                expected_hash.as_ref(),
                limited_hash.as_ref(),
                "Body length limit mismatch for {:?} canonicalization",
                canonicalization
            );
            assert_eq!(limited_len, 10);
        }
    }

    #[test]
    fn body_hasher_split_crlf() {
        let body = "Line1\r\nLine2\r\n";

        for canonicalization in [Canonicalization::Relaxed, Canonicalization::Simple] {
            let mut single_hasher = BodyHasher::new(Sha256::hasher(), canonicalization, 0);
            single_hasher.write(body.as_bytes());
            let (single_result, _) = single_hasher.finish();
            let single_hash = single_result.complete();

            let mut split_hasher = BodyHasher::new(Sha256::hasher(), canonicalization, 0);
            split_hasher.write(b"Line1\r");
            split_hasher.write(b"\nLine2\r");
            split_hasher.write(b"\n");
            let (split_result, _) = split_hasher.finish();
            let split_hash = split_result.complete();

            assert_eq!(
                single_hash.as_ref(),
                split_hash.as_ref(),
                "Split CRLF mismatch for {:?} canonicalization",
                canonicalization
            );
        }
    }

    // Whitespace-only trailing lines are dropped by relaxed body canonicalization (issue #62).
    #[test]
    fn relaxed_body_whitespace_only_trailing_lines() {
        for (body, expected) in [
            ("</html>\r\n    \r\n", "</html>\r\n"),
            ("</html>\r\n\t\r\n", "</html>\r\n"),
            ("</html>\r\n \t \t\r\n", "</html>\r\n"),
            ("a\r\n  \r\n\t\r\n \t \r\n", "a\r\n"),
            ("a\r\n  \r\n\r\n  \r\n\r\n", "a\r\n"),
            ("a \t \r\n \r\n", "a\r\n"),
            ("a\r\n  b \r\n  \r\n", "a\r\n b\r\n"),
            ("a\r\n  ", "a\r\n"),
            ("   \r\n", ""),
            (" \t \r\n\r\n\t\r\n", ""),
            ("a\r\n  \r\nb\r\n", "a\r\n\r\nb\r\n"),
            ("a\r\n \r\n b\r\n", "a\r\n\r\n b\r\n"),
            ("\r\n  \r\nX", "\r\n\r\nX\r\n"),
        ] {
            assert_relaxed_body(body.as_bytes(), expected.as_bytes());
        }
    }

    // The issue #62 body hashes to the bh= value computed by dkimpy.
    #[test]
    fn relaxed_body_hash_issue_62() {
        let body = concat!(
            "<!DOCTYPE html>\r\n",
            "<html>\r\n",
            "  <head>\r\n",
            "    <meta charset=\"UTF-8\">\r\n",
            "    <title>Your order has shipped</title>\r\n",
            "  </head>\r\n",
            "  <body>\r\n",
            "    <p>Hello World</a></p>\r\n",
            "    <p>Kind regards,<br>Example Shop</p>\r\n",
            "  </body>\r\n",
            "</html>\r\n",
            "    \r\n",
        );

        let mut hasher = Sha256::hasher();
        CanonicalBody {
            canonicalization: Canonicalization::Relaxed,
            body: body.as_bytes(),
        }
        .write(&mut hasher);

        assert_eq!(
            base64::STANDARD.encode(hasher.complete()),
            "mthm2ruDPxvVp7DFDs/wRVXW+DzuZhdraVTNDuO1+N0="
        );
    }

    // Relaxed body canonicalization matches a line-based RFC 6376 reference on every short CRLF body.
    #[test]
    fn relaxed_body_matches_reference() {
        const TOKENS: [&[u8]; 4] = [b"a", b" ", b"\t", b"\r\n"];
        const MAX_TOKENS: u32 = 7;

        let mut body = Vec::new();
        for len in 0..=MAX_TOKENS {
            for mut index in 0..TOKENS.len().pow(len) {
                body.clear();
                for _ in 0..len {
                    body.extend_from_slice(TOKENS[index % TOKENS.len()]);
                    index /= TOKENS.len();
                }
                assert_relaxed_body(&body, &reference_relaxed_body(&body));
            }
        }
    }

    fn reference_relaxed_body(body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut lines = body.split(|&ch| ch == b'\n').peekable();
        while let Some(line) = lines.next() {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if lines.peek().is_none() && line.is_empty() {
                break;
            }
            let mut in_wsp = false;
            for &ch in line {
                if matches!(ch, b' ' | b'\t') {
                    in_wsp = true;
                } else {
                    if in_wsp {
                        out.push(b' ');
                        in_wsp = false;
                    }
                    out.push(ch);
                }
            }
            out.extend_from_slice(b"\r\n");
        }
        while out.ends_with(b"\r\n\r\n") {
            out.truncate(out.len() - 2);
        }
        if out == b"\r\n" {
            out.clear();
        }
        out
    }

    fn assert_relaxed_body(body: &[u8], expected: &[u8]) {
        let mut canonical = Vec::new();
        CanonicalBody {
            canonicalization: Canonicalization::Relaxed,
            body,
        }
        .write(&mut canonical);
        assert_eq!(canonical, expected, "CanonicalBody mismatch for {body:?}");

        let mut expected_hasher = Sha256::hasher();
        expected_hasher.write(expected);
        let expected_hash = expected_hasher.complete();

        for chunk_size in 1..=body.len() {
            let mut body_hasher = BodyHasher::new(Sha256::hasher(), Canonicalization::Relaxed, 0);
            for chunk in body.chunks(chunk_size) {
                body_hasher.write(chunk);
            }
            let (actual_hasher, _) = body_hasher.finish();
            assert_eq!(
                actual_hasher.complete().as_ref(),
                expected_hash.as_ref(),
                "BodyHasher (chunk size {chunk_size}) mismatch for {body:?}"
            );
        }
    }
}
