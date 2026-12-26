/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

//! Body recipes, computed without splitting the equal ends of both bodies
//! into lines.

use super::{Step, body_lines, diff_steps, line_count, lines_of};
use memchr::{memchr_iter, memrchr, memrchr_iter};

const MARGIN: usize = 1;
const BLOCK_LEN: usize = 32;
const MIN_BODY_LEN: usize = 1024;
const MAX_LINE_LEN: usize = 4096;

pub(crate) fn diff_body(original: &[u8], modified: &[u8]) -> crate::Result<Vec<Step>> {
    let (start, _) = original.split_at(original.len().min(MAX_LINE_LEN));
    if original.len().min(modified.len()) < MIN_BODY_LEN
        || memchr_iter(b'\n', start).nth(MARGIN).is_none()
    {
        diff_lines(original, modified)
    } else {
        diff_middle(original, modified)
    }
}

/// Compares the lines around the differences only. The result is the one of
/// `diff_lines`.
pub(crate) fn diff_middle(original: &[u8], modified: &[u8]) -> crate::Result<Vec<Step>> {
    let common = common_prefix_len(original, modified);
    let (head, _) = original.split_at(common);
    let equal = memrchr(b'\n', head).map_or(0, |pos| pos + 1);
    let common = common_suffix_len(
        original.get(equal..).unwrap_or_default(),
        modified.get(equal..).unwrap_or_default(),
    );

    let head_len = memrchr_iter(b'\n', head)
        .nth(MARGIN)
        .map_or(0, |pos| pos + 1);
    let suffix = original.get(original.len() - common..).unwrap_or_default();
    let tail_len = memchr_iter(b'\n', suffix)
        .nth(MARGIN)
        .map_or(0, |pos| suffix.len() - pos - 1);
    if head_len == 0 && tail_len == 0 {
        return diff_lines(original, modified);
    }

    let (head, rest) = original.split_at(head_len);
    let (middle, tail) = rest.split_at(rest.len() - tail_len);
    let modified_middle = modified
        .get(head_len..modified.len() - tail_len)
        .unwrap_or_default();
    let modified_lines = body_lines(modified_middle);
    let mut steps = diff_steps(&body_lines(middle), &modified_lines, |_| true)?;

    let head_lines = line_count(head) as u32;
    if head_len != 0 {
        let Some(Step::Copy { start: 1, .. }) = steps.first() else {
            return diff_lines(original, modified);
        };
        for step in &mut steps {
            if let Step::Copy { start, end } = step {
                *start += head_lines;
                *end += head_lines;
            }
        }
        if let Some(Step::Copy { start, .. }) = steps.first_mut() {
            *start = 1;
        }
    }

    if tail_len == 0 {
        return Ok(steps);
    }

    let middle_end = head_lines + modified_lines.len() as u32;
    let tail_end = middle_end + line_count(tail) as u32;
    let moved_end = match steps.as_mut_slice() {
        [.., Step::Copy { end, .. }] if *end == middle_end => {
            *end = tail_end;
            tail_end
        }
        [.., Step::Copy { end, .. }, inserted] if *end == middle_end => {
            let moved = match inserted {
                Step::Data(lines) => move_down(lines, rest, tail_len),
                Step::Bytes(lines) => move_down(lines, rest, tail_len),
                Step::Copy { .. } => return diff_lines(original, modified),
            };
            *end += moved as u32;
            *end
        }
        _ => return diff_lines(original, modified),
    };
    if moved_end != tail_end {
        steps.push(Step::Copy {
            start: moved_end + 1,
            end: tail_end,
        });
    }
    Ok(steps)
}

/// Moves the lines inserted just before the last `tail_len` bytes of `body`
/// down over equal lines, as far as a comparison of all lines does. Returns
/// the number of lines passed.
fn move_down<T>(inserted: &mut [T], body: &[u8], tail_len: usize) -> usize {
    let (middle, tail) = body.split_at(body.len() - tail_len);
    let start = memrchr_iter(b'\n', middle)
        .nth(inserted.len())
        .map_or(0, |pos| pos + 1);
    let (_, inserted_on) = body.split_at(start);
    let moved = lines_of(inserted_on)
        .zip(lines_of(tail))
        .take_while(|(line, next)| line == next)
        .count();
    if let Some(shift) = moved.checked_rem(inserted.len()) {
        inserted.rotate_left(shift);
    }
    moved
}

pub(crate) fn diff_lines(original: &[u8], modified: &[u8]) -> crate::Result<Vec<Step>> {
    diff_steps(&body_lines(original), &body_lines(modified), |_| true)
}

fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    let (blocks_a, _) = a.as_chunks::<BLOCK_LEN>();
    let (blocks_b, _) = b.as_chunks::<BLOCK_LEN>();
    let equal = equal_items(blocks_a, blocks_b) * BLOCK_LEN;
    let (_, a) = a.split_at(equal);
    let (_, b) = b.split_at(equal);
    equal + equal_items(a, b)
}

fn common_suffix_len(a: &[u8], b: &[u8]) -> usize {
    let (_, blocks_a) = a.as_rchunks::<BLOCK_LEN>();
    let (_, blocks_b) = b.as_rchunks::<BLOCK_LEN>();
    let equal = equal_items(blocks_a.iter().rev(), blocks_b.iter().rev()) * BLOCK_LEN;
    let (a, _) = a.split_at(a.len() - equal);
    let (b, _) = b.split_at(b.len() - equal);
    equal + equal_items(a.iter().rev(), b.iter().rev())
}

fn equal_items<T: PartialEq>(
    a: impl IntoIterator<Item = T>,
    b: impl IntoIterator<Item = T>,
) -> usize {
    a.into_iter().zip(b).take_while(|(a, b)| a == b).count()
}
