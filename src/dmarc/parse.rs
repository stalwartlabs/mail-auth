/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

use super::{Alignment, DmarcRecord, FailureOptions, Policy, Psd, Uri};
use crate::DnsError;
use crate::{
    Error,
    parse::{
        ItemParser, N, T, TagParser, TagSet, TxtRecordParser, V, Y, split_tag_value,
        split_value_at, starts_with_dmarc1_version,
    },
    utf8::into_string_lossy,
};
use encodify::hex::decode_pair;
use memchr::{memchr, memchr_iter};
use std::slice::Iter;

const MAILTO: &[u8] = b"mailto:";
const MAX_RESERVED_URIS: usize = 16;

impl TxtRecordParser for DmarcRecord {
    fn parse(bytes: &[u8]) -> crate::Result<Self> {
        if !starts_with_dmarc1_version(bytes) {
            return Err(Error::Dns(DnsError::InvalidRecordType));
        }

        let mut dmarc = DmarcRecord {
            adkim: Alignment::Relaxed,
            aspf: Alignment::Relaxed,
            fo: FailureOptions::All,
            np: Policy::Unspecified,
            p: Policy::Unspecified,
            rua: vec![],
            ruf: vec![],
            sp: Policy::Unspecified,
            psd: Psd::Default,
            t: false,
        };

        let mut seen = TagSet::default();
        seen.insert(V);
        let mut has_invalid_policy = false;

        let (_, mut tags) = split_tag_value(bytes);
        while !tags.is_empty() {
            let (tag, rest) = split_tag_value(tags);
            tags = rest;
            let mut value = tag.iter();
            let Some(key) = value.key() else {
                continue;
            };
            if !seen.insert(key) {
                return Err(Error::Parse);
            }
            match key {
                ADKIM => {
                    dmarc.adkim = value.alignment().unwrap_or(Alignment::Relaxed);
                }
                ASPF => {
                    dmarc.aspf = value.alignment().unwrap_or(Alignment::Relaxed);
                }
                FO => {
                    dmarc.fo = value.report().unwrap_or(FailureOptions::All);
                }
                NP => {
                    dmarc.np = value.policy();
                    has_invalid_policy |= dmarc.np == Policy::Unspecified;
                }
                P => {
                    dmarc.p = value.policy();
                    has_invalid_policy |= dmarc.p == Policy::Unspecified;
                }
                RUA => {
                    dmarc.rua = value.uris();
                }
                RUF => {
                    dmarc.ruf = value.uris();
                }
                SP => {
                    dmarc.sp = value.policy();
                    has_invalid_policy |= dmarc.sp == Policy::Unspecified;
                }
                PSD => {
                    dmarc.psd = match value.value() {
                        Y => Psd::Yes,
                        N => Psd::No,
                        _ => Psd::Default,
                    };
                }
                T => {
                    dmarc.t = value.value() == Y;
                }
                _ => (),
            }
        }

        if has_invalid_policy {
            dmarc.p = Policy::Unspecified;
            dmarc.sp = Policy::Unspecified;
            dmarc.np = Policy::Unspecified;
        }
        if dmarc.sp == Policy::Unspecified {
            dmarc.sp = dmarc.p;
        }
        if dmarc.np == Policy::Unspecified {
            dmarc.np = dmarc.sp;
        }

        Ok(dmarc)
    }

    fn parse_records(records: &[Vec<u8>]) -> crate::Result<Self> {
        let mut records = records
            .iter()
            .filter(|record| starts_with_dmarc1_version(record));
        match (records.next(), records.next()) {
            (Some(record), None) => Self::parse(record),
            (Some(_), Some(_)) => Err(Error::Dns(DnsError::MultipleRecords)),
            (None, _) => Err(Error::Dns(DnsError::InvalidRecordType)),
        }
    }
}

trait DMARCParser: Sized {
    fn alignment(&mut self) -> Option<Alignment>;
    fn report(&mut self) -> Option<FailureOptions>;
    fn policy(&mut self) -> Policy;
    fn uris(&mut self) -> Vec<Uri>;
}

impl DMARCParser for Iter<'_, u8> {
    fn alignment(&mut self) -> Option<Alignment> {
        let a = match self.next_skip_whitespaces()? {
            b'r' | b'R' => Alignment::Relaxed,
            b's' | b'S' => Alignment::Strict,
            _ => return None,
        };
        self.seek_tag_end().then_some(a)
    }

    fn report(&mut self) -> Option<FailureOptions> {
        let mut r = FailureOptions::All;

        loop {
            r = match self.next_skip_whitespaces()? {
                b'0' => FailureOptions::All,
                b'1' => FailureOptions::Any,
                b'd' | b'D' => {
                    if r == FailureOptions::Spf {
                        FailureOptions::DkimSpf
                    } else {
                        FailureOptions::Dkim
                    }
                }
                b's' | b'S' => {
                    if r == FailureOptions::Dkim {
                        FailureOptions::DkimSpf
                    } else {
                        FailureOptions::Spf
                    }
                }
                _ => return None,
            };
            match self.next_skip_whitespaces() {
                Some(b':') => (),
                None => return Some(r),
                Some(_) => return None,
            }
        }
    }

    fn policy(&mut self) -> Policy {
        let p = match self.next_skip_whitespaces().unwrap_or(0) {
            b'n' | b'N' if self.match_bytes(b"one") => Policy::None,
            b'q' | b'Q' if self.match_bytes(b"uarantine") => Policy::Quarantine,
            b'r' | b'R' if self.match_bytes(b"eject") => Policy::Reject,
            _ => return Policy::Unspecified,
        };
        if self.seek_tag_end() {
            p
        } else {
            Policy::Unspecified
        }
    }

    fn uris(&mut self) -> Vec<Uri> {
        let mut uris = Vec::new();
        let mut list = self.as_slice();
        while !list.is_empty() {
            let (uri, rest) = split_value_at(list, memchr(b',', list));
            list = rest;
            let Some(uri) = Uri::parse(uri) else {
                continue;
            };
            if uris.is_empty() {
                let following = if rest.is_empty() {
                    0
                } else {
                    memchr_iter(b',', rest).take(MAX_RESERVED_URIS).count() + 1
                };
                uris.reserve_exact(following + 1);
            }
            uris.push(uri);
        }
        uris
    }
}

impl ItemParser for Uri {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.trim_ascii();
        let (mut found_uri, bytes) = match bytes.split_at_checked(MAILTO.len()) {
            Some((scheme, address)) if scheme.eq_ignore_ascii_case(MAILTO) => (true, address),
            _ => (false, bytes),
        };
        let mut bytes = bytes.iter();
        let mut uri = Vec::with_capacity(bytes.len());
        let mut found_at = false;
        let mut max_size: usize = 0;

        while let Some(&ch) = bytes.next() {
            match ch {
                b'%' => {
                    let mut digits = bytes.by_ref().filter(|ch| !ch.is_ascii_whitespace());
                    let ch = decode_pair(*digits.next()?, *digits.next()?)?;
                    if !ch.is_ascii_whitespace() {
                        found_at |= ch == b'@';
                        uri.push(ch);
                    }
                }
                b'!' => {
                    let mut has_digits = false;
                    let mut has_units = false;

                    for &ch in bytes.by_ref() {
                        let unit: u64 = match ch {
                            b'0'..=b'9' if !has_units => {
                                max_size = max_size
                                    .saturating_mul(10)
                                    .saturating_add((ch - b'0') as usize);
                                has_digits = true;
                                continue;
                            }
                            b'k' | b'K' => 1024,
                            b'm' | b'M' => 1024 * 1024,
                            b'g' | b'G' => 1024 * 1024 * 1024,
                            b't' | b'T' => 1024 * 1024 * 1024 * 1024,
                            _ if ch.is_ascii_whitespace() => continue,
                            _ => return None,
                        };
                        if has_units || !has_digits {
                            return None;
                        }
                        max_size = usize::try_from((max_size as u64).saturating_mul(unit))
                            .unwrap_or(usize::MAX);
                        has_units = true;
                    }
                }
                b':' if !found_uri => {
                    found_uri = uri.eq_ignore_ascii_case(b"mailto");
                    found_at = false;
                    uri.clear();
                }
                b'@' => {
                    found_at = true;
                    uri.push(ch);
                }
                _ => {
                    if !ch.is_ascii_whitespace() {
                        uri.push(ch);
                        let rest = bytes.as_slice();
                        let table = if found_uri {
                            &URI_STOP_AFTER_SCHEME
                        } else {
                            &URI_STOP
                        };
                        let run_end = rest
                            .iter()
                            .position(|&ch| table[ch as usize])
                            .unwrap_or(rest.len());
                        if let Some((run, tail)) = rest.split_at_checked(run_end) {
                            uri.extend_from_slice(run);
                            bytes = tail.iter();
                        }
                    }
                }
            }
        }

        (found_uri && found_at).then(|| Uri {
            uri: lowercase_uri(uri),
            max_size,
        })
    }
}

const URI_STOP: [bool; 256] = uri_stop_table(true);
const URI_STOP_AFTER_SCHEME: [bool; 256] = uri_stop_table(false);

const fn uri_stop_table(stop_colon: bool) -> [bool; 256] {
    let mut table = [false; 256];
    let mut ch = 0usize;
    while ch < 256 {
        table[ch] = matches!(
            ch as u8,
            b'%' | b'!' | b'@' | b'\t' | b'\n' | b'\x0C' | b'\r' | b' '
        ) || (stop_colon && ch as u8 == b':');
        ch += 1;
    }
    table
}

fn lowercase_uri(uri: Vec<u8>) -> String {
    let mut value = into_string_lossy(uri);
    if value.is_ascii() {
        value.make_ascii_lowercase();
        value
    } else {
        value.to_lowercase()
    }
}

const ADKIM: u64 = (b'a' as u64)
    | ((b'd' as u64) << 8)
    | ((b'k' as u64) << 16)
    | ((b'i' as u64) << 24)
    | ((b'm' as u64) << 32);
const ASPF: u64 =
    (b'a' as u64) | ((b's' as u64) << 8) | ((b'p' as u64) << 16) | ((b'f' as u64) << 24);
const FO: u64 = (b'f' as u64) | ((b'o' as u64) << 8);
const NP: u64 = (b'n' as u64) | ((b'p' as u64) << 8);
const P: u64 = b'p' as u64;
const RUA: u64 = (b'r' as u64) | ((b'u' as u64) << 8) | ((b'a' as u64) << 16);
const RUF: u64 = (b'r' as u64) | ((b'u' as u64) << 8) | ((b'f' as u64) << 16);
const SP: u64 = (b's' as u64) | ((b'p' as u64) << 8);
const PSD: u64 = (b'p' as u64) | ((b's' as u64) << 8) | ((b'd' as u64) << 16);

#[cfg(test)]
mod test {
    use crate::{
        DnsError, Error,
        dmarc::{Alignment, DmarcRecord, FailureOptions, Policy, Psd, Uri},
        parse::TxtRecordParser,
    };

    // Report addresses take no more memory than their text and one list entry each.
    #[test]
    fn uris_have_exact_capacity() {
        for (rua, expected) in [
            ("mailto:a@x.org", &["a@x.org"][..]),
            (
                "mailto:reports@example.org, mailto:b@example.net",
                &["reports@example.org", "b@example.net"],
            ),
            (
                " MAILTO:Reports@Example.org ,mailto:b@x.org,mailto:c@x.org ",
                &["reports@example.org", "b@x.org", "c@x.org"],
            ),
        ] {
            let record = format!("v=DMARC1; p=none; rua={rua}; ruf={rua}");
            let record = DmarcRecord::parse(record.as_bytes()).unwrap();
            for uris in [&record.rua, &record.ruf] {
                assert_eq!(uris.capacity(), expected.len(), "{rua:?}");
                assert_eq!(uris.len(), expected.len(), "{rua:?}");
                for (uri, expected) in uris.iter().zip(expected) {
                    assert_eq!(uri.uri, *expected);
                    assert_eq!(uri.uri.capacity(), expected.len(), "{rua:?}");
                }
            }
        }

        let many = "mailto:a@x.org,".repeat(100);
        for (rua, len, capacity) in [
            ("", 0, 0),
            ("https://x.org/a,http:b", 0, 0),
            ("https://x.org/a,mailto:b@x.org", 1, 1),
            ("m,mailto:b@x.org,", 1, 1),
            (many.as_str(), 100, 200),
        ] {
            let record = format!("v=DMARC1; p=none; rua={rua}");
            let record = DmarcRecord::parse(record.as_bytes()).unwrap();
            assert_eq!(record.rua.len(), len, "{rua:?}");
            assert!(record.rua.capacity() <= capacity, "{rua:?}");
        }
    }

    #[test]
    fn parse_dmarc() {
        for (record, expected_result) in [
            (
                "v=DMARC1; p=none; rua=mailto:dmarc-feedback@example.com",
                DmarcRecord {
                    adkim: Alignment::Relaxed,
                    aspf: Alignment::Relaxed,
                    fo: FailureOptions::All,
                    np: Policy::None,
                    p: Policy::None,
                    rua: vec![Uri::new("dmarc-feedback@example.com", 0)],
                    ruf: vec![],
                    sp: Policy::None,
                    psd: Psd::Default,
                    t: false,
                },
            ),
            (
                concat!(
                    "v=DMARC1; p=none; rua=mailto:dmarc-feedback@example.com;",
                    "ruf=mailto:auth-reports@example.com"
                ),
                DmarcRecord {
                    adkim: Alignment::Relaxed,
                    aspf: Alignment::Relaxed,
                    fo: FailureOptions::All,
                    np: Policy::None,
                    p: Policy::None,
                    rua: vec![Uri::new("dmarc-feedback@example.com", 0)],
                    ruf: vec![Uri::new("auth-reports@example.com", 0)],
                    sp: Policy::None,
                    psd: Psd::Default,
                    t: false,
                },
            ),
            (
                concat!(
                    "v=DMARC1; p=quarantine; rua=mailto:dmarc-feedback@example.com,",
                    "mailto:tld-test@thirdparty.example.net!10m; pct=25; fo=d:s"
                ),
                DmarcRecord {
                    adkim: Alignment::Relaxed,
                    aspf: Alignment::Relaxed,
                    fo: FailureOptions::DkimSpf,
                    np: Policy::Quarantine,
                    p: Policy::Quarantine,
                    ruf: vec![],
                    rua: vec![
                        Uri::new("dmarc-feedback@example.com", 0),
                        Uri::new("tld-test@thirdparty.example.net", 10 * 1024 * 1024),
                    ],
                    sp: Policy::Quarantine,
                    psd: Psd::Default,
                    t: false,
                },
            ),
            (
                concat!(
                    "v=DMARC1; p=reject; sp=quarantine; np=None; aspf=s; adkim=s; fo = 1;",
                    "rua=mailto:dmarc-feedback@example.com"
                ),
                DmarcRecord {
                    adkim: Alignment::Strict,
                    aspf: Alignment::Strict,
                    fo: FailureOptions::Any,
                    np: Policy::None,
                    p: Policy::Reject,
                    rua: vec![Uri::new("dmarc-feedback@example.com", 0)],
                    ruf: vec![],
                    sp: Policy::Quarantine,
                    psd: Psd::Default,
                    t: false,
                },
            ),
            (
                concat!(
                    "v=DMARC1; p=reject; ri = 3600; aspf=r; adkim =r; ",
                    "rua=mailto:dmarc-feedback@example.com!10 K , mailto:user%20@example.com ! 2G;",
                    "ignore_me= true; fo=s; rf = AfrF; ",
                ),
                DmarcRecord {
                    adkim: Alignment::Relaxed,
                    aspf: Alignment::Relaxed,
                    fo: FailureOptions::Spf,
                    np: Policy::Reject,
                    p: Policy::Reject,
                    rua: vec![
                        Uri::new("dmarc-feedback@example.com", 10 * 1024),
                        Uri::new("user@example.com", 2 * 1024 * 1024 * 1024),
                    ],
                    ruf: vec![],
                    sp: Policy::Reject,
                    psd: Psd::Default,
                    t: false,
                },
            ),
            (
                concat!(
                    "v=DMARC1; p=quarantine; rua=mailto:dmarc-feedback@example.com,",
                    "mailto:tld-test@thirdparty.example.net; fo=s:d; t=y; psd=y;;",
                ),
                DmarcRecord {
                    adkim: Alignment::Relaxed,
                    aspf: Alignment::Relaxed,
                    fo: FailureOptions::DkimSpf,
                    np: Policy::Quarantine,
                    p: Policy::Quarantine,
                    rua: vec![
                        Uri::new("dmarc-feedback@example.com", 0),
                        Uri::new("tld-test@thirdparty.example.net", 0),
                    ],
                    ruf: vec![],
                    sp: Policy::Quarantine,
                    psd: Psd::Yes,
                    t: true,
                },
            ),
        ] {
            assert_eq!(
                DmarcRecord::parse(record.as_bytes())
                    .unwrap_or_else(|err| panic!("{record:?} : {err:?}")),
                expected_result,
                "{record}"
            );
        }
    }

    #[test]
    fn parse_dmarc_duplicate_tags() {
        // RFC 7489 6.3 with RFC 6376 3.2: a repeated tag invalidates the record
        for record in [
            "v=DMARC1; p=reject; p=none",
            "v=DMARC1; p=reject; v=DMARC1",
            "v=DMARC1; p=reject; sp=none; SP=none",
        ] {
            assert_eq!(
                DmarcRecord::parse(record.as_bytes()).map(|_| ()),
                Err(Error::Parse),
                "{record}"
            );
        }
    }

    #[test]
    fn parse_dmarc_version() {
        // RFC 9989 4.7: the version is the first tag and its value is case sensitive
        for record in ["v=DMARC1", " V = DMARC1 ; p=none", "v=DMARC1;"] {
            assert!(DmarcRecord::parse(record.as_bytes()).is_ok(), "{record}");
        }
        for record in [
            "",
            "v=dmarc1; p=reject",
            "v=DMARC2; p=reject",
            "v=DMARC1 p=reject",
            "p=reject; v=DMARC1",
            "v=spf1 -all",
        ] {
            assert_eq!(
                DmarcRecord::parse(record.as_bytes()).map(|_| ()),
                Err(Error::Dns(DnsError::InvalidRecordType)),
                "{record}"
            );
        }
    }

    #[test]
    fn dmarc_record_selection() {
        // RFC 9989 4.10: other records are discarded, and so are several DMARC records
        for (records, expected) in [
            (
                &["v=spf1 -all", "v=DMARC1; p=reject", "v=dmarc1; p=none"][..],
                Ok(Policy::Reject),
            ),
            (
                &["v=DMARC1; p=none", "v=DMARC1; p=reject"],
                Err(Error::Dns(DnsError::MultipleRecords)),
            ),
            (
                &["v=DMARC1; p=none", "v=DMARC1; p=none; p=none"],
                Err(Error::Dns(DnsError::MultipleRecords)),
            ),
            (
                &["v=spf1 -all"],
                Err(Error::Dns(DnsError::InvalidRecordType)),
            ),
            (&[], Err(Error::Dns(DnsError::InvalidRecordType))),
        ] {
            let raw = records
                .iter()
                .map(|record| record.as_bytes().to_vec())
                .collect::<Vec<_>>();
            assert_eq!(
                DmarcRecord::parse_records(&raw).map(|record| record.p),
                expected,
                "{records:?}"
            );
        }
    }

    #[test]
    fn parse_dmarc_invalid_policy() {
        // RFC 9989 4.10.1: an invalid p, sp or np leaves the record without a policy
        for record in [
            "v=DMARC1; p=bogus; rua=mailto:d@example.com",
            "v=DMARC1; p=; rua=mailto:d@example.com",
            "v=DMARC1; p=rejected; sp=reject; rua=mailto:d@example.com",
            "v=DMARC1; p=reject; sp=bogus; rua=mailto:d@example.com",
            "v=DMARC1; p=reject; sp=reject; np=bogus; rua=mailto:d@example.com",
        ] {
            let parsed = DmarcRecord::parse(record.as_bytes()).unwrap();
            assert_eq!(
                [parsed.p, parsed.sp, parsed.np],
                [Policy::Unspecified; 3],
                "{record}"
            );
            assert_eq!(parsed.rua, [Uri::new("d@example.com", 0)], "{record}");
        }
    }

    #[test]
    fn parse_dmarc_invalid_tags() {
        // RFC 9989 4.8: syntax errors in other tags fall back to the defaults
        let expected = DmarcRecord::parse(b"v=DMARC1; p=reject").unwrap();
        for record in [
            "v=DMARC1; adkim=x; p=reject",
            "v=DMARC1; adkim=; aspf=strict; p=reject",
            "v=DMARC1; fo=x; p=reject",
            "v=DMARC1; fo=1:; p=reject",
            "v=DMARC1; t=yes; psd=maybe; p=reject",
            "v=DMARC1; junk; p=reject",
            "v=DMARC1; rua=https://example.com/report; p=reject",
            "v=DMARC1; rua=mailto:d@example.com!10x; p=reject",
            "v=DMARC1; ruf=mailto:d%zz@example.com; p=reject",
            "v=DMARC1; rua=mailto:d@example.com%4; p=reject",
            "v=DMARC1; rua=mailto:d@example.com%; p=reject",
            "v=DMARC1; rua=x@:mailto:; p=reject",
        ] {
            assert_eq!(
                DmarcRecord::parse(record.as_bytes()).as_ref(),
                Ok(&expected),
                "{record}"
            );
        }
        // Valid URIs next to an invalid one are kept
        assert_eq!(
            DmarcRecord::parse(
                b"v=DMARC1; p=none; rua=mailto:a@x.org!1 m!, mailto:%zz@x.org, mailto:c@x.org%4, mailto:b%40x.org!1t"
            )
            .unwrap()
            .rua,
            [Uri::new("b@x.org", 1024 * 1024 * 1024 * 1024)]
        );
    }
}
