/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

//! Revisions of a message as references into the message and its recipes,
//! for hashing without writing them out.

use super::{HeaderRecipe, Step, apply_body_recipe, copy_range, strip_cr};
use crate::{
    dkim::{Canonicalization, canonicalize::BodyHasher},
    dkim2::canonicalize::{SignedHeaders, cmp_ignore_ascii_case},
    headers::{Writable, Writer},
};
use memchr::{memchr, memchr_iter, memrchr, memrchr_iter};

const NEAR_END: usize = 64;
const FEW_PIECES: usize = 16;
const MIN_PIECE_LEN: usize = 1024;

impl<'x> SignedHeaders<'x> {
    pub(crate) fn apply(&mut self, recipes: &'x [HeaderRecipe]) {
        let mut recipes = recipes.iter().collect::<Vec<_>>();
        recipes
            .sort_unstable_by(|a, b| cmp_ignore_ascii_case(a.name.as_bytes(), b.name.as_bytes()));

        let mut fields = Vec::with_capacity(self.fields.len() + recipes.len());
        let mut rest = self.fields.as_slice();
        for recipe in recipes {
            let name = recipe.name.as_bytes();
            let cmp = |field: &(&[u8], &[u8])| cmp_ignore_ascii_case(field.0.trim_ascii(), name);
            let (before, tail) = rest.split_at(rest.partition_point(|field| cmp(field).is_lt()));
            let (current, after) = tail.split_at(tail.partition_point(|field| cmp(field).is_eq()));
            rest = after;

            fields.extend_from_slice(before);
            let mut next = 1;
            for step in &recipe.steps {
                match step {
                    Step::Copy { start, end } => {
                        let range = copy_range(*start, *end, current.len(), &mut next);
                        fields.extend(
                            current
                                .iter()
                                .take(*range.end())
                                .skip(range.start().saturating_sub(1))
                                .map(|(_, value)| (name, value.trim_ascii())),
                        );
                    }
                    Step::Data(values) => {
                        fields.extend(values.iter().map(|value| (name, value.as_bytes())));
                    }
                    Step::Bytes(values) => {
                        fields.extend(values.iter().map(|value| (name, value.as_slice())));
                    }
                }
            }
        }
        fields.extend_from_slice(rest);
        self.fields = fields;
        self.recreated = true;
    }
}

pub(crate) enum RevisionBody<'x> {
    Received(&'x [u8]),
    Recreated(Vec<Segment<'x>>),
    Written(Vec<u8>),
}

impl<'x> RevisionBody<'x> {
    pub(crate) fn len(&self) -> usize {
        match self {
            RevisionBody::Received(body) => body.len(),
            RevisionBody::Recreated(segments) => segments.iter().map(Segment::len).sum(),
            RevisionBody::Written(body) => body.len(),
        }
    }

    pub(crate) fn apply(&self, steps: &'x [Step]) -> Self {
        match self {
            RevisionBody::Received(body)
                if !first_line_ends_with_lf(body) && has_long_pieces(steps, 1, body.len()) =>
            {
                RevisionBody::Recreated(apply_steps(&[Segment::received(body)], steps))
            }
            RevisionBody::Received(body) => written(body, steps),
            RevisionBody::Written(body) => written(body, steps),
            RevisionBody::Recreated(segments) => {
                let len = self.len();
                if has_long_pieces(steps, segments.len(), len) {
                    RevisionBody::Recreated(apply_steps(segments, steps))
                } else {
                    let mut body = Vec::with_capacity(len);
                    for segment in segments {
                        segment.write_to(|bytes| body.extend_from_slice(bytes));
                    }
                    written(&body, steps)
                }
            }
        }
    }
}

fn first_line_ends_with_lf(body: &[u8]) -> bool {
    memchr(b'\n', body)
        .and_then(|pos| body.get(..pos))
        .is_some_and(|line| !line.ends_with(b"\r"))
}

fn has_long_pieces(steps: &[Step], segments: usize, len: usize) -> bool {
    let limit = FEW_PIECES.max(len / MIN_PIECE_LEN);
    steps
        .iter()
        .try_fold(segments, |pieces, step| {
            let pieces = pieces
                + match step {
                    Step::Copy { .. } => 1,
                    Step::Data(values) => values.len(),
                    Step::Bytes(values) => values.len(),
                };
            (pieces <= limit).then_some(pieces)
        })
        .is_some()
}

fn written<'x>(body: &[u8], steps: &[Step]) -> RevisionBody<'x> {
    let mut previous = Vec::with_capacity(body.len());
    apply_body_recipe(body, steps, &mut previous);
    RevisionBody::Written(previous)
}

impl Writable for &RevisionBody<'_> {
    fn write(self, writer: &mut impl Writer) {
        let body = match self {
            RevisionBody::Received(body) => *body,
            RevisionBody::Written(body) => body.as_slice(),
            RevisionBody::Recreated(segments) => {
                let mut hasher = BodyHasher::new(Forward(writer), Canonicalization::Simple, 0);
                for segment in segments {
                    segment.write_to(|bytes| hasher.write(bytes));
                }
                hasher.finish();
                return;
            }
        };
        Canonicalization::Simple
            .canonical_body(body, u64::MAX)
            .write(writer);
    }
}

struct Forward<'x, W>(&'x mut W);

impl<W: Writer> Writer for Forward<'_, W> {
    fn write(&mut self, bytes: &[u8]) {
        self.0.write(bytes);
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Segment<'x> {
    Copied { bytes: &'x [u8], lines: usize },
    Data(&'x [String]),
    Bytes(&'x [Vec<u8>]),
}

impl<'x> Segment<'x> {
    const EMPTY_LINE: Self = Segment::Copied {
        bytes: b"\r\n",
        lines: 1,
    };

    fn received(body: &'x [u8]) -> Self {
        let (terminated, last) = body.split_at(memrchr(b'\n', body).map_or(0, |pos| pos + 1));
        let lines = memchr_iter(b'\n', terminated).count();
        if strip_cr(last).is_empty() {
            Segment::Copied {
                bytes: terminated,
                lines,
            }
        } else {
            Segment::Copied {
                bytes: body,
                lines: lines + 1,
            }
        }
    }

    fn lines(&self) -> usize {
        match self {
            Segment::Copied { lines, .. } => *lines,
            Segment::Data(values) => values.len(),
            Segment::Bytes(values) => values.len(),
        }
    }

    fn split_at(self, line: usize) -> (Self, Self) {
        match self {
            Segment::Copied { bytes, lines } => {
                let line = line.min(lines);
                let (head, tail) = bytes.split_at(line_start(bytes, lines, line));
                (
                    Segment::Copied {
                        bytes: head,
                        lines: line,
                    },
                    Segment::Copied {
                        bytes: tail,
                        lines: lines - line,
                    },
                )
            }
            Segment::Data(values) => {
                let (head, tail) = values.split_at(line.min(values.len()));
                (Segment::Data(head), Segment::Data(tail))
            }
            Segment::Bytes(values) => {
                let (head, tail) = values.split_at(line.min(values.len()));
                (Segment::Bytes(head), Segment::Bytes(tail))
            }
        }
    }

    fn len(&self) -> usize {
        match self {
            Segment::Copied { bytes, .. } => bytes.len(),
            Segment::Data(values) => values.iter().map(|value| value.len() + 2).sum(),
            Segment::Bytes(values) => values.iter().map(|value| value.len() + 2).sum(),
        }
    }

    fn write_to(&self, mut write: impl FnMut(&[u8])) {
        match self {
            Segment::Copied { bytes, .. } => {
                write(bytes);
                if bytes.last() != Some(&b'\n') {
                    write(b"\r\n");
                }
            }
            Segment::Data(values) => {
                for value in *values {
                    write(value.as_bytes());
                    write(b"\r\n");
                }
            }
            Segment::Bytes(values) => {
                for value in *values {
                    write(value);
                    write(b"\r\n");
                }
            }
        }
    }
}

fn line_start(bytes: &[u8], lines: usize, line: usize) -> usize {
    if line == 0 {
        return 0;
    } else if line >= lines {
        return bytes.len();
    }
    let line_break = if line > NEAR_END && lines - line <= NEAR_END {
        let breaks = lines - usize::from(bytes.last() != Some(&b'\n'));
        memrchr_iter(b'\n', bytes).nth(breaks - line)
    } else {
        memchr_iter(b'\n', bytes).nth(line - 1)
    };
    line_break.map_or(bytes.len(), |pos| pos + 1)
}

fn apply_steps<'x>(current: &[Segment<'x>], steps: &'x [Step]) -> Vec<Segment<'x>> {
    let available = current.iter().map(Segment::lines).sum();
    let mut segments = current.iter().copied();
    let mut unread = None;
    let mut next = 1;
    let mut recreated = Vec::with_capacity(steps.len().max(1));

    for step in steps {
        match step {
            Step::Copy { start, end } => {
                let first_unread = next;
                let range = copy_range(*start, *end, available, &mut next);
                if range.is_empty() {
                    continue;
                }
                let mut skip = range.start() - first_unread;
                let mut wanted = range.end() - range.start() + 1;
                while wanted > 0 {
                    let Some(segment) = unread.take().or_else(|| segments.next()) else {
                        break;
                    };
                    if skip >= segment.lines() {
                        skip -= segment.lines();
                        continue;
                    }
                    let (copied, rest) = segment.split_at(skip).1.split_at(wanted);
                    skip = 0;
                    wanted -= copied.lines();
                    recreated.push(copied);
                    unread = Some(rest).filter(|rest| rest.lines() > 0);
                }
            }
            Step::Data(values) if !values.is_empty() => recreated.push(Segment::Data(values)),
            Step::Bytes(values) if !values.is_empty() => recreated.push(Segment::Bytes(values)),
            Step::Data(_) | Step::Bytes(_) => {}
        }
    }

    if recreated.is_empty() {
        recreated.push(Segment::EMPTY_LINE);
    }
    recreated
}
