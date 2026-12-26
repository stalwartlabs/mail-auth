/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

use crate::{
    AuthenticatedMessage,
    crypto::{HashAlgorithm, HashContext, HashImpl, Sha256},
    digests::BodyHashKey,
    dkim::{Canonicalization, canonicalize::BodyHasher},
    dkim2::{
        BodyRecipe, Dkim2Hash, HeaderRecipe, Recipe, Step,
        canonicalize::{SignedHeaders, body_digests, digests, header_digests},
        recipe::{
            apply_body_recipe,
            diff::{diff_body, diff_lines, diff_middle},
            revision::RevisionBody,
        },
        verify::{FromDomain, strip_and_canonicalize_signature},
    },
    headers::{HeaderIterator, Writable, Writer},
    stream::MessageStream,
};
use mail_parser::MessageParser;

#[inline]
pub fn write_canonical_body(
    canonicalization: Canonicalization,
    body: &[u8],
    limit: u64,
    writer: &mut impl Writer,
) {
    canonicalization.canonical_body(body, limit).write(writer);
}

pub fn whole_body_digest(canonicalization: Canonicalization, body: &[u8], limit: u64) -> Vec<u8> {
    let mut hasher = Sha256::hasher();
    canonicalization
        .canonical_body(body, limit)
        .write(&mut hasher);
    hasher.complete().as_ref().to_vec()
}

pub fn chunked_body_digest(
    canonicalization: Canonicalization,
    body: &[u8],
    limit: u64,
    chunk: usize,
) -> (Vec<u8>, u64) {
    let mut hasher = BodyHasher::new(Sha256::hasher(), canonicalization, limit);
    for piece in body.chunks(chunk) {
        hasher.write(piece);
    }
    let (hasher, hashed) = hasher.finish();
    (hasher.complete().as_ref().to_vec(), hashed)
}

#[inline]
pub fn canonicalize_headers<'x>(
    canonicalization: Canonicalization,
    headers: impl Iterator<Item = (&'x [u8], &'x [u8])>,
    out: &mut Vec<u8>,
) {
    canonicalization.canonicalize_headers(headers, out);
}

/// Asserts that `message` fed to a [`MessageStream`] in pieces of `chunk`
/// bytes yields the header fields and body hashes of the buffered parse.
pub fn assert_stream_matches_buffered(message: &[u8], chunk: usize) {
    let extra = [
        (Canonicalization::Relaxed, HashAlgorithm::Sha256),
        (Canonicalization::Simple, HashAlgorithm::Sha256),
    ];
    let mut stream = MessageStream::new()
        .strict(false)
        .also_hash_dkim2(Dkim2Hash::Sha256)
        .also_hash_dkim2(Dkim2Hash::Sha512);
    for (canonicalization, hash) in extra {
        stream = stream.also_hash(canonicalization, hash);
    }
    for piece in message.chunks(chunk.max(1)) {
        stream.write(piece);
    }
    let streamed = stream.finish();
    let Some(buffered) = AuthenticatedMessage::parse_with_opts(message, None, false) else {
        assert!(streamed.is_err(), "streamed a message that does not parse");
        return;
    };
    let streamed = streamed.expect("stream failed on a message that parses");
    let parsed = streamed.message();
    let body = buffered.raw_body();

    assert!(parsed.is_streamed() && parsed.raw_body().is_empty());
    assert_eq!(parsed.headers, buffered.headers);
    assert_eq!(streamed.body.len, body.len() as u64);
    for key in buffered.body_hash_keys() {
        assert_eq!(parsed.body_hash(key), buffered.body_hash(key), "{key:?}");
    }
    for (canonicalization, hash) in extra {
        let digest = hash.hash(canonicalization.canonical_body(body, 0));
        let key = BodyHashKey {
            canonicalization,
            algorithm: hash,
            limit: 0,
        };
        assert_eq!(parsed.body_hash(key), Ok(&digest));
    }
    let digests = &parsed.streamed_body.as_ref().expect("streamed").dkim2;
    for (streamed, whole) in digests
        .iter()
        .zip(body_digests(body, [true; Dkim2Hash::COUNT]))
    {
        assert_eq!(
            streamed.as_ref().map(AsRef::as_ref),
            whole.as_ref().map(AsRef::as_ref)
        );
    }
}

/// Asserts that the `DKIM2-Signature` value without its signatures equals
/// the one of a byte-by-byte reference.
pub fn assert_signature_stripped(value: &[u8]) {
    let mut expected = b"dkim2-signature:".to_vec();
    for (pos, spec) in value.split(|&ch| ch == b';').enumerate() {
        if pos > 0 {
            expected.push(b';');
        }
        let is_signature_tag = spec.contains(&b'=')
            && spec
                .split(|&ch| ch == b'=')
                .next()
                .is_some_and(|name| name.trim_ascii() == b"s");
        let mut colons = 0;
        for &ch in spec.iter().filter(|ch| !ch.is_ascii_whitespace()) {
            if is_signature_tag && matches!(ch, b',' | b'|') {
                colons = 0;
                expected.push(ch);
            } else if !is_signature_tag || colons < 2 {
                expected.push(ch);
                colons += usize::from(ch == b':');
            }
        }
    }
    expected.extend_from_slice(b"\r\n");

    let mut stripped = Vec::new();
    strip_and_canonicalize_signature(value, &mut stripped);
    assert_eq!(stripped, expected, "{:?}", String::from_utf8_lossy(value));
}

const REVISION_TOKENS: &[&[u8]] = &[
    b"\r\n",
    b"\r\n",
    b"\r\n",
    b"\r\n\r\n",
    b"\n",
    b"\r",
    b"\r\r\n",
    b" ",
    b"\t",
    b"\x0c",
    b"\x0b",
    b":",
    b"x",
    b"line of text",
    b"b@example.org",
    b"\r\nFrom: a@example.com",
    b"\r\nfrom : B <b@example.org>\r\n",
    b"\r\nSubject: one",
    b"\r\nsubject:two\r\n",
    b"\nTo",
    b"\r\nTo: c@example.net\r\n\t",
    b"\r\nReceived: x",
    b"\r\nComments: \xff\r\n",
    b"",
];
const REVISION_FIELDS: &[&str] = &["Subject", "from", "to", "comments", "keywords"];

struct Script<'x>(&'x [u8]);

impl Script<'_> {
    fn next(&mut self) -> usize {
        let Some((&byte, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        usize::from(byte)
    }

    fn values(&mut self) -> Vec<Vec<u8>> {
        (0..self.next() % 4)
            .map(|_| {
                (0..self.next() % 4)
                    .flat_map(|_| REVISION_TOKENS[self.next() % REVISION_TOKENS.len()])
                    .copied()
                    .filter(|ch| !matches!(ch, b'\r' | b'\n'))
                    .collect()
            })
            .collect()
    }

    fn steps(&mut self) -> Vec<Step> {
        let count = match self.next() % 16 {
            0 => 20,
            count => count % 6,
        };
        (0..count)
            .map(|_| match self.next() % 6 {
                0 => Step::Data(
                    self.values()
                        .iter()
                        .map(|value| String::from_utf8_lossy(value).into_owned())
                        .collect(),
                ),
                1 => Step::Bytes(self.values()),
                2 => Step::Copy {
                    start: self.next() as u32,
                    end: u32::MAX,
                },
                3 => Step::Copy {
                    start: self.next() as u32,
                    end: self.next() as u32,
                },
                _ => Step::Copy {
                    start: self.next() as u32 % 8,
                    end: self.next() as u32 % 12,
                },
            })
            .collect()
    }

    fn recipe(&mut self) -> Recipe {
        let changed = self.next();
        let headers = REVISION_FIELDS
            .iter()
            .enumerate()
            .filter(|(index, _)| changed >> index & 1 == 1)
            .map(|(_, name)| HeaderRecipe {
                name: name.to_string(),
                steps: self.steps(),
            })
            .collect();
        let body = if changed & 0x80 == 0 {
            BodyRecipe::Steps(self.steps())
        } else {
            BodyRecipe::None
        };
        Recipe { headers, body }
    }
}

/// Builds a message and recipes from `script` and asserts that the revisions
/// recreated as references hash like the ones that are written out.
pub fn assert_revisions_match_written(script: &[u8]) {
    let mut script = Script(script);
    let recipes = (0..1 + script.next() % 4)
        .map(|_| {
            let mut json = Vec::new();
            script.recipe().write_json(&mut json).expect("encodes");
            Recipe::from_json(&json).expect("decodes")
        })
        .collect::<Vec<_>>();
    let message = if script.next() % 4 == 0 {
        script.0.to_vec()
    } else {
        script
            .0
            .iter()
            .flat_map(|&byte| REVISION_TOKENS[usize::from(byte) % REVISION_TOKENS.len()])
            .copied()
            .skip_while(u8::is_ascii_whitespace)
            .collect()
    };

    if let Some(message) = AuthenticatedMessage::parse(&message) {
        assert_recipes_match_written(&message, &recipes);
    }
    if let Some(parsed) = MessageParser::new().parse(&message) {
        let message = AuthenticatedMessage::from_parsed(&parsed, &message, true);
        if !message.headers.iter().any(|(name, _)| name.contains(&b':')) {
            assert_recipes_match_written(&message, &recipes);
        }
    }
}

fn assert_recipes_match_written(message: &AuthenticatedMessage<'_>, recipes: &[Recipe]) {
    const WANTED: [bool; Dkim2Hash::COUNT] = [true; Dkim2Hash::COUNT];

    let mut headers = SignedHeaders::new(&message.headers);
    let mut body = RevisionBody::Received(message.raw_body());
    let mut written_body = message.raw_body().to_vec();
    let mut written_headers = Vec::new();
    for (hop, recipe) in recipes.iter().enumerate() {
        if let BodyRecipe::Steps(steps) = &recipe.body {
            body = body.apply(steps);
            let mut previous = Vec::new();
            apply_body_recipe(&written_body, steps, &mut previous);
            written_body = previous;
        }
        if !recipe.headers.is_empty() {
            headers.apply(&recipe.headers);
            let mut previous = Vec::new();
            if written_headers.is_empty() {
                recipe.apply_headers(&message.headers, &mut previous);
            } else {
                let current = HeaderIterator::new(&written_headers).collect::<Vec<_>>();
                recipe.apply_headers(&current, &mut previous);
            }
            written_headers = previous;
        }
        let written = if written_headers.is_empty() {
            message.headers.clone()
        } else {
            HeaderIterator::new(&written_headers).collect()
        };

        let context = || {
            format!(
                "hop {hop} of {:?} with {recipes:?}",
                String::from_utf8_lossy(message.raw_message)
            )
        };
        assert_eq!(
            digests(&body, WANTED),
            body_digests(&written_body, WANTED),
            "body, {}",
            context()
        );
        assert_eq!(
            header_digests(&headers, WANTED),
            header_digests(&SignedHeaders::new(&written), WANTED),
            "headers, {}",
            context()
        );
        if recipe.headers.iter().any(|header| header.name == "from") {
            assert_eq!(
                FromDomain::parse_recreated(&headers),
                FromDomain::parse(&written),
                "from, {}",
                context()
            );
        }
    }
}

const DIFF_LINES: &[&str] = &[
    "",
    "",
    "a",
    "a",
    "b",
    "a line that is longer than one block of the comparison",
    "--",
];

/// Builds two bodies from `script` and asserts that skipping their equal
/// ends gives the recipe of a full comparison.
pub fn assert_body_diff_matches_full(script: &[u8]) {
    const EDITS: usize = 4;

    let mut script = Script(script);
    let alphabet = 1 + script.next() % DIFF_LINES.len();
    let edits = (0..script.next() % (EDITS + 1))
        .map(|_| (script.next(), script.next(), script.next()))
        .collect::<Vec<_>>();
    let endings = [script.next(), script.next()];
    let mut original = script
        .0
        .iter()
        .map(|&byte| (DIFF_LINES[usize::from(byte >> 1) % alphabet], byte & 1 == 0))
        .map(|(line, numbered)| {
            if numbered && endings[0] & 0x40 != 0 {
                format!("{line}{}", line.len())
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>();
    let mut modified = original.clone();
    for (kind, at, count) in edits {
        let lines = if kind & 0x80 == 0 {
            &mut modified
        } else {
            &mut original
        };
        let at = at * (lines.len() + 1) / 256;
        let end = lines.len().min(at + count % 12);
        match kind % 3 {
            0 => drop(lines.drain(at..end)),
            1 => {
                let copied = lines[at..end].to_vec();
                lines.splice(at..at, copied);
            }
            _ => {
                let line = DIFF_LINES[count % alphabet].to_string();
                lines.splice(at..end, [line]);
            }
        }
    }
    let [original, modified] =
        [(original, endings[0]), (modified, endings[1])].map(|(lines, ending)| {
            let mut body = lines.join(if ending & 0x20 == 0 { "\r\n" } else { "\n" });
            body.push_str(["\r\n", "\r\n", "", "\r", "\n", "\r\n\r"][ending % 6]);
            body
        });
    let expected = diff_lines(original.as_bytes(), modified.as_bytes());
    for diff in [diff_body, diff_middle] {
        assert_eq!(
            diff(original.as_bytes(), modified.as_bytes()),
            expected,
            "{original:?} to {modified:?}"
        );
    }
}
