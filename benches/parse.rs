/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use mail_auth::{
    AuthenticatedMessage, dkim::DomainKey, dmarc::DmarcRecord, dns::TxtRecordParser, spf::SpfRecord,
};
use std::hint::black_box;

const FIXTURES: [(&str, &str, bool); 3] = [
    ("dkim", include_str!("../resources/dkim/001.txt"), true),
    ("arc", include_str!("../resources/arc/001.txt"), true),
    (
        "dkim2",
        include_str!("../resources/dkim2/emails/chain-list.eml"),
        false,
    ),
];
const EXTRA_BODY_LINES: usize = 1000;
const SPF_RECORDS: [(&str, &str); 4] = [
    (
        "include",
        "v=spf1 include:_spf.google.com include:spf.protection.outlook.com ~all",
    ),
    (
        "ip",
        "v=spf1 ip4:192.0.2.0/24 ip4:198.51.100.7 ip6:2001:db8::/32 ip6:2001:db8:1::1 -all",
    ),
    (
        "a-mx",
        "v=spf1 a mx a:mail.example.com/28 mx:example.org/24//64 a:colo.example.com//96 -all",
    ),
    (
        "macro",
        "v=spf1 exists:%{ir}.%{l1r+-}._spf.%{d} a:%{d2}/24 redirect=_spf.%{d} exp=explain._spf.%{d}",
    ),
];

const DMARC_RECORDS: [(&str, &str); 3] = [
    ("short", "v=DMARC1; p=reject"),
    (
        "rua",
        "v=DMARC1; p=quarantine; sp=reject; rua=mailto:dmarc-feedback@example.com; ruf=mailto:dmarc-failures@example.com; fo=1",
    ),
    (
        "all-tags",
        "v=DMARC1; p=reject; sp=quarantine; np=reject; adkim=s; aspf=r; fo=d:s; pct=100; ri=86400; t=n; psd=n; rua=mailto:a1b2c3d4@dmarc-reports.example.com,mailto:Postmaster@Example.org!10m; ruf=mailto:failures%2Bdmarc@example.net",
    ),
];

const DOMAIN_KEY_RECORDS: [(&str, &str); 4] = [
    (
        "ed25519",
        "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
    ),
    (
        "ed25519-all-tags",
        "v=DKIM1; h=sha256; k=ed25519; s=email; t=s; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
    ),
    (
        "ed25519-other-service",
        "v=DKIM1; h=sha1:sha256; k=ed25519; s=tlsrpt; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
    ),
    (
        "rsa",
        "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB",
    ),
];

fn message(fixture: &str, dns_preamble: bool, extra_body: bool) -> Vec<u8> {
    let raw = match fixture.split_once("\n\n") {
        Some((_, raw)) if dns_preamble => raw,
        _ => fixture,
    };
    let mut message = raw.replace("\r\n", "\n").replace('\n', "\r\n").into_bytes();
    if extra_body {
        for _ in 0..EXTRA_BODY_LINES {
            message.extend_from_slice(
                b"The quick brown fox jumps over the lazy dog, again and again.\r\n",
            );
        }
    }
    message
}

fn parse(c: &mut Criterion) {
    for (name, fixture, dns_preamble) in FIXTURES {
        let mut group = c.benchmark_group(format!("parse/{name}"));
        for (label, extra_body) in [("fixture", false), ("large", true)] {
            let message = message(fixture, dns_preamble, extra_body);
            group.throughput(Throughput::Bytes(message.len() as u64));
            group.bench_function(label, |b| {
                b.iter(|| AuthenticatedMessage::parse(black_box(&message)))
            });
        }
        group.finish();
    }
}

fn parse_spf(c: &mut Criterion) {
    let mut group = c.benchmark_group("parse/spf");
    for (label, record) in SPF_RECORDS {
        group.throughput(Throughput::Bytes(record.len() as u64));
        group.bench_function(label, |b| {
            b.iter(|| SpfRecord::parse(black_box(record.as_bytes())))
        });
    }
    group.finish();
}

fn parse_dmarc(c: &mut Criterion) {
    let mut group = c.benchmark_group("parse/dmarc");
    for (label, record) in DMARC_RECORDS {
        group.throughput(Throughput::Bytes(record.len() as u64));
        group.bench_function(label, |b| {
            b.iter(|| DmarcRecord::parse(black_box(record.as_bytes())))
        });
    }
    group.finish();
}

fn parse_domain_key(c: &mut Criterion) {
    let mut group = c.benchmark_group("parse/domain-key");
    for (label, record) in DOMAIN_KEY_RECORDS {
        group.throughput(Throughput::Bytes(record.len() as u64));
        group.bench_function(label, |b| {
            b.iter(|| DomainKey::parse(black_box(record.as_bytes())))
        });
    }
    group.finish();
}

criterion_group!(benches, parse, parse_spf, parse_dmarc, parse_domain_key);
criterion_main!(benches);
