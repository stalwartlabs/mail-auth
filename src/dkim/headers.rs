/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

//! Serialization of a DKIM1 [`Signature`] as a `DKIM-Signature` header.

use super::{Canonicalization, HashAlgorithm, Signature};
use crate::{
    headers::{HEADER_CAPACITY, HeaderWriter, IntegerBuffer, Writer},
    utf8::to_str_lossy,
};
use encodify::{Fold, base64, qp};
use std::fmt::{Display, Formatter};

impl Signature {
    /// Writes the signature as a `DKIM-Signature` header.
    ///
    /// With `as_header` set, writes `DKIM-Signature: <tags>;\r\n`, folded
    /// with `\r\n\t`, ready to prepend to a message; this is what
    /// [`HeaderWriter::write_header`] does. With `as_header` unset, writes the
    /// form hashed during signing: no trailing CRLF and, under relaxed header
    /// canonicalization, a lowercase `dkim-signature:` name folded with
    /// single spaces. Tags with default values (`i=`, `t=`, `x=`, `l=`,
    /// `r=`, `atps=`) are omitted.
    pub fn write(&self, writer: &mut impl Writer, as_header: bool) {
        let (header, new_line) = match self.ch {
            Canonicalization::Relaxed if !as_header => (&b"dkim-signature:"[..], &b" "[..]),
            _ => (&b"DKIM-Signature: "[..], &b"\r\n\t"[..]),
        };
        let fold = Fold {
            separator: new_line,
            ..Fold::DKIM
        };
        writer.write(header);
        writer.write(b"v=1; a=");
        writer.write(self.a.name().as_bytes());
        for (tag, value) in [(&b"; s="[..], &self.s), (&b"; d="[..], &self.d)] {
            writer.write(tag);
            writer.write(value.as_bytes());
        }
        writer.write(b"; c=");
        self.ch.serialize_name(writer);
        writer.write(b"/");
        self.cb.serialize_name(writer);

        if let Some(atps) = &self.atps {
            writer.write(b"; atps=");
            writer.write(atps.as_bytes());
            writer.write(b"; atpsh=");
            writer.write(match self.atpsh {
                Some(HashAlgorithm::Sha256) => b"sha256",
                Some(HashAlgorithm::Sha1) => b"sha1",
                Some(HashAlgorithm::Sha512) | None => b"none",
            });
        }
        if self.r {
            writer.write(b"; r=y");
        }

        writer.write(b";");
        writer.write(new_line);

        let mut bw = 1;
        for (num, h) in self.h.iter().enumerate() {
            if num > 0 && bw + h.len() + 1 >= 76 {
                writer.write(new_line);
                bw = 1;
            }
            if num > 0 {
                writer.write_len(b":", &mut bw);
            } else {
                writer.write_len(b"h=", &mut bw);
            }
            writer.write_len(h.as_bytes(), &mut bw);
        }

        if !self.i.is_empty() {
            if bw + self.i.len() + 3 >= 76 {
                writer.write(b";");
                writer.write(new_line);
                bw = 1;
            } else {
                writer.write_len(b"; ", &mut bw);
            }
            writer.write_len(b"i=", &mut bw);
            qp::DKIM.encode_folded(&self.i, &mut bw, fold, |piece| writer.write(piece));
        }

        let mut integer = IntegerBuffer::new();
        for (tag, value) in [
            (&b"t="[..], self.t),
            (&b"x="[..], self.x),
            (&b"l="[..], self.l),
        ] {
            if value > 0 {
                let value = integer.digits(value);
                writer.write_len(b";", &mut bw);
                if bw + tag.len() + value.len() >= 76 {
                    writer.write(new_line);
                    bw = 1;
                } else {
                    writer.write_len(b" ", &mut bw);
                }

                writer.write_len(tag, &mut bw);
                writer.write_len(value, &mut bw);
            }
        }

        writer.write_len(b"; bh=", &mut bw);
        base64::STANDARD.encode_folded(&self.bh, &mut bw, fold, |piece| writer.write(piece));

        if bw + b"; b=".len() >= fold.width {
            writer.write(b";");
            writer.write(new_line);
            bw = fold.indent;
        } else {
            writer.write_len(b"; ", &mut bw);
        }
        writer.write_len(b"b=", &mut bw);
        base64::STANDARD.encode_folded(&self.b, &mut bw, fold, |piece| writer.write(piece));

        writer.write(b";");
        if as_header {
            writer.write(b"\r\n");
        }
    }
}

impl HeaderWriter for Signature {
    fn write_header(&self, writer: &mut impl Writer) {
        self.write(writer, true);
    }
}

impl Display for Signature {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut buf = Vec::with_capacity(HEADER_CAPACITY);
        self.write(&mut buf, false);
        f.write_str(&to_str_lossy(&buf))
    }
}

#[cfg(test)]
mod test {
    use crate::{
        dkim::{Canonicalization, Signature},
        headers::HeaderWriter,
    };

    // The b= value starts on the line of its tag, no line is blank, and the text before b= is the text that was hashed (#84).
    #[test]
    fn dkim_header_never_folds_after_b_tag() {
        for ch in [Canonicalization::Relaxed, Canonicalization::Simple] {
            for len in 1..=160 {
                let mut signature = Signature {
                    d: "example.com".to_string(),
                    s: "default".to_string(),
                    h: vec![
                        "f".repeat(len / 2 + 1),
                        "x".repeat(len % 70 + 1),
                        "y".repeat(len / 3),
                    ],
                    bh: vec![0; 32],
                    ch,
                    ..Default::default()
                };
                let mut hashed = Vec::new();
                signature.write(&mut hashed, false);
                let hashed = String::from_utf8(hashed).unwrap();

                signature.b = vec![0; 256];
                let header = signature.to_header();
                let (tags, value) = header.rsplit_once("b=").unwrap();
                assert!(value.starts_with('A'), "{header:?}");
                assert!(!header.contains("\r\n\t\r\n"), "{header:?}");

                let tags = match ch {
                    Canonicalization::Relaxed => tags
                        .replace("\r\n\t", " ")
                        .replace("DKIM-Signature: ", "dkim-signature:"),
                    Canonicalization::Simple => tags.to_string(),
                };
                assert_eq!(hashed, format!("{tags}b=;"));
            }
        }
    }
}
