/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

use super::DmarcParameters;
use crate::{
    AuthenticatedMessage, DkimOutput, DkimResult, DmarcResult, DnsError, Error,
    MessageAuthenticator, SpfOutput, SpfResult,
    dkim::{DkimError, Signature},
    dmarc::{Alignment, DmarcRecord, Policy, Uri},
    dns::cache::test::DummyCaches,
    parse::TxtRecordParser,
};
use mail_parser::MessageParser;
use std::time::{Duration, Instant};

#[tokio::test]
async fn dmarc_verify_alignment() {
    let resolver = MessageAuthenticator::new_system_conf().unwrap();
    let caches = DummyCaches::new();

    for (
        dmarc_dns,
        dmarc,
        message,
        mail_from_domain,
        signature_domain,
        dkim,
        spf,
        expect_dkim,
        expect_spf,
        policy,
    ) in [
        (
            "_dmarc.example.org.",
            "v=DMARC1; p=reject; aspf=s; adkim=s; fo=1; rua=mailto:d@example.org",
            "From: hello@example.org\r\n\r\n",
            "example.org",
            "example.org",
            DkimResult::Pass,
            SpfResult::Pass,
            DmarcResult::Pass,
            DmarcResult::Pass,
            Policy::Reject,
        ),
        (
            "_dmarc.example.org.",
            "v=DMARC1; p=reject; aspf=r; adkim=r; fo=1; rua=mailto:d@example.org",
            "From: hello@example.org\r\n\r\n",
            "subdomain.example.org",
            "subdomain.example.org",
            DkimResult::Pass,
            SpfResult::Pass,
            DmarcResult::Pass,
            DmarcResult::Pass,
            Policy::Reject,
        ),
        (
            "_dmarc.example.org.",
            "v=DMARC1; p=reject; aspf=s; adkim=s; fo=1; rua=mailto:d@example.org",
            "From: hello@example.org\r\n\r\n",
            "subdomain.example.org",
            "subdomain.example.org",
            DkimResult::Pass,
            SpfResult::Pass,
            DmarcResult::Fail(Error::NotAligned),
            DmarcResult::Fail(Error::NotAligned),
            Policy::Reject,
        ),
        (
            "_dmarc.xn--eebajf.xn--9dbq2a.",
            "v=DMARC1; p=reject; aspf=s; adkim=s; fo=1; rua=mailto:d@xn--eebajf.xn--9dbq2a",
            "From: hello@\u{5de}\u{5d9}\u{5d9}\u{5dc}.\u{5e7}\u{5d5}\u{5dd}\r\n\r\n",
            "xn--eebajf.xn--9dbq2a",
            "xn--eebajf.xn--9dbq2a",
            DkimResult::Pass,
            SpfResult::Pass,
            DmarcResult::Pass,
            DmarcResult::Pass,
            Policy::Reject,
        ),
        (
            "_dmarc.xn--eebajf.xn--9dbq2a.",
            "v=DMARC1; p=reject; aspf=s; adkim=s; fo=1; rua=mailto:d@xn--eebajf.xn--9dbq2a",
            "From: hello@xn--eebajf.xn--9dbq2a\r\n\r\n",
            "\u{5de}\u{5d9}\u{5d9}\u{5dc}.\u{5e7}\u{5d5}\u{5dd}",
            "\u{5de}\u{5d9}\u{5d9}\u{5dc}.\u{5e7}\u{5d5}\u{5dd}",
            DkimResult::Pass,
            SpfResult::Pass,
            DmarcResult::Pass,
            DmarcResult::Pass,
            Policy::Reject,
        ),
        (
            "_dmarc.example.org.",
            "v=DMARC1; p=reject; aspf=s; adkim=s; fo=1; rua=mailto:d@example.org",
            "From: hello@example.org\r\n\r\n",
            "example.org",
            "example.org",
            DkimResult::Fail(Error::Dkim(DkimError::SignatureExpired)),
            SpfResult::Fail,
            DmarcResult::None,
            DmarcResult::None,
            Policy::Reject,
        ),
    ] {
        caches.txt_add(
            dmarc_dns,
            DmarcRecord::parse(dmarc.as_bytes()).unwrap(),
            Instant::now() + Duration::new(3200, 0),
        );

        let auth_message = AuthenticatedMessage::parse(message.as_bytes()).unwrap();
        let signature = Signature {
            d: signature_domain.into(),
            ..Default::default()
        };
        let dkim = DkimOutput {
            result: dkim,
            signature: (&signature).into(),
            report: None,
            is_atps: false,
        };
        let spf = SpfOutput {
            result: spf,
            domain: mail_from_domain.to_string(),
            report: None,
            explanation: None,
            identity: None,
        };
        let result = resolver
            .verify_dmarc(caches.parameters(DmarcParameters::new(
                &auth_message,
                &[dkim],
                mail_from_domain,
                &spf,
            )))
            .await;
        assert_eq!(result.dkim_result, expect_dkim, "dkim {message}");
        assert_eq!(result.spf_result, expect_spf, "spf {message}");
        assert_eq!(result.policy, policy, "policy {message}");
        let expect_result = if expect_dkim == DmarcResult::Pass || expect_spf == DmarcResult::Pass {
            DmarcResult::Pass
        } else {
            DmarcResult::Fail(Error::NotAligned)
        };
        assert_eq!(result.result(), expect_result, "result {message}");
    }
}

#[tokio::test]
async fn dmarc_policy_discovery() {
    let resolver = MessageAuthenticator::new_system_conf().unwrap();
    let expires = Instant::now() + Duration::new(3200, 0);

    let caches = DummyCaches::new();
    caches.txt_add(
        "_dmarc.example.org.",
        DmarcRecord::parse(b"v=DMARC1; p=reject; sp=quarantine; np=none").unwrap(),
        expires,
    );
    assert_eq!(
        policy_of(&resolver, &caches, "hello@example.org").await,
        Policy::Reject,
    );

    let caches = DummyCaches::new();
    caches.txt_add(
        "_dmarc.example.org.",
        DmarcRecord::parse(b"v=DMARC1; p=reject; sp=quarantine; np=none").unwrap(),
        expires,
    );
    caches.ipv4_add("sub.example.org.", vec![[127, 0, 0, 1].into()], expires);
    assert_eq!(
        policy_of(&resolver, &caches, "hello@sub.example.org").await,
        Policy::Quarantine,
    );

    let caches = DummyCaches::new();
    caches.txt_add(
        "_dmarc.example.org.",
        DmarcRecord::parse(b"v=DMARC1; p=reject; sp=quarantine; np=none").unwrap(),
        expires,
    );
    assert_eq!(
        policy_of(&resolver, &caches, "hello@ghost.example.org").await,
        Policy::None,
    );

    let caches = DummyCaches::new();
    caches.txt_add(
        "_dmarc.example.org.",
        DmarcRecord::parse(b"v=DMARC1; rua=mailto:d@example.org").unwrap(),
        expires,
    );
    assert_eq!(
        policy_of(&resolver, &caches, "hello@example.org").await,
        Policy::None,
    );

    let caches = DummyCaches::new();
    caches.txt_add(
        "_dmarc.example.org.",
        DmarcRecord::parse(b"v=DMARC1; sp=reject; rua=mailto:d@example.org").unwrap(),
        expires,
    );
    caches.ipv4_add("sub.example.org.", vec![[127, 0, 0, 1].into()], expires);
    assert_eq!(
        policy_of(&resolver, &caches, "hello@sub.example.org").await,
        Policy::None,
    );

    let caches = DummyCaches::new();
    caches.txt_add(
        "_dmarc.example.org.",
        DmarcRecord::parse(b"v=DMARC1; sp=reject; np=reject").unwrap(),
        expires,
    );
    caches.ipv4_add("sub.example.org.", vec![[127, 0, 0, 1].into()], expires);
    let result = verify(&resolver, &caches, "hello@sub.example.org").await;
    assert_eq!(result.record(), None);
    assert_eq!(result.result(), DmarcResult::None);

    let caches = DummyCaches::new();
    let result = verify(&resolver, &caches, "hello@nothing.example").await;
    assert_eq!(result.record(), None);
    assert_eq!(result.result(), DmarcResult::None);
}

#[tokio::test]
async fn dmarc_invalid_records() {
    let resolver = MessageAuthenticator::new_system_conf().unwrap();
    let expires = Instant::now() + Duration::new(3200, 0);
    let fail = DmarcResult::Fail(Error::NotAligned);

    for (author, records, expect, policy, rua) in [
        // Several DMARC records at one name are all discarded, whatever their order
        (
            "example.com",
            &[(
                "example.com",
                &["v=DMARC1; p=none", "v=DMARC1; p=reject"][..],
            )][..],
            DmarcResult::None,
            Policy::None,
            None,
        ),
        (
            "example.com",
            &[("example.com", &["v=DMARC1; p=reject", "v=DMARC1; p=none"])],
            DmarcResult::None,
            Policy::None,
            None,
        ),
        // The walk goes on past a name whose records are discarded
        (
            "sub.example.com",
            &[
                ("sub.example.com", &["v=DMARC1; p=none", "v=DMARC1; p=none"]),
                ("example.com", &["v=DMARC1; p=reject; rua=mailto:d@x.org"]),
            ],
            fail.clone(),
            Policy::Reject,
            Some("d@x.org"),
        ),
        (
            "sub.example.com",
            &[
                ("sub.example.com", &["v=DMARC1; p=none; p=none"]),
                ("example.com", &["v=DMARC1; p=reject; rua=mailto:d@x.org"]),
            ],
            fail.clone(),
            Policy::Reject,
            Some("d@x.org"),
        ),
        (
            "example.com",
            &[("example.com", &["v=dmarc1; p=reject"])],
            DmarcResult::None,
            Policy::None,
            None,
        ),
        // An invalid policy is p=none with a rua, and no DMARC without one
        (
            "example.com",
            &[("example.com", &["v=DMARC1; p=bogus; rua=mailto:d@x.org"])],
            fail.clone(),
            Policy::None,
            Some("d@x.org"),
        ),
        (
            "example.com",
            &[("example.com", &["v=DMARC1; p=bogus"])],
            DmarcResult::None,
            Policy::None,
            None,
        ),
        (
            "ghost.example.com",
            &[(
                "example.com",
                &["v=DMARC1; p=reject; np=bogus; rua=mailto:d@x.org"],
            )],
            fail.clone(),
            Policy::None,
            Some("d@x.org"),
        ),
        (
            "example.com",
            &[(
                "example.com",
                &["v=DMARC1; p=reject; adkim=x; rua=mailto:d@x.org"],
            )],
            fail.clone(),
            Policy::Reject,
            Some("d@x.org"),
        ),
        // An invalid record above the Author Domain leaves its own record in force
        (
            "sub.example.com",
            &[
                (
                    "sub.example.com",
                    &["v=DMARC1; p=reject; rua=mailto:d@x.org"],
                ),
                ("example.com", &["v=DMARC1; p=bogus"]),
            ],
            fail.clone(),
            Policy::Reject,
            Some("d@x.org"),
        ),
        (
            "sub.example.com",
            &[
                (
                    "sub.example.com",
                    &["v=DMARC1; p=reject; rua=mailto:d@x.org"],
                ),
                ("example.com", &["v=DMARC1; p=reject; p=none"]),
            ],
            fail,
            Policy::Reject,
            Some("d@x.org"),
        ),
    ] {
        let caches = DummyCaches::new();
        for (name, records) in records {
            let raw = records
                .iter()
                .map(|record| record.as_bytes().to_vec())
                .collect::<Vec<_>>();
            caches.txt_add(
                format!("_dmarc.{name}."),
                DmarcRecord::parse_records(&raw),
                expires,
            );
        }
        let result = verify_aligned(
            &resolver,
            &caches,
            &format!("hello@{author}"),
            "other.example.net",
        )
        .await;
        assert_eq!(result.result(), expect, "{author} {records:?}");
        assert_eq!(result.policy(), policy, "{author} {records:?}");
        assert_eq!(
            result
                .record()
                .and_then(|record| record.rua().first())
                .map(|uri| uri.uri()),
            rua,
            "{author} {records:?}"
        );
    }
}

#[tokio::test]
async fn dmarc_verify_temp_errors() {
    let resolver = MessageAuthenticator::new_system_conf().unwrap();
    let caches = DummyCaches::new();
    caches.txt_add(
        "_dmarc.example.org.",
        DmarcRecord::parse(
            b"v=DMARC1; p=reject; rua=mailto:d@example.org; ruf=mailto:f@example.org",
        )
        .unwrap(),
        Instant::now() + Duration::new(3200, 0),
    );
    let dns_error = Error::Dns(DnsError::Resolver("timeout".to_string()));
    let empty_dns_error = Error::Dns(DnsError::Resolver(String::new()));
    let auth_message = AuthenticatedMessage::parse(b"From: hello@example.org\r\n\r\n").unwrap();

    for (mail_from_domain, spf, signature_domain, dkim, expect_spf, expect_dkim, expect) in [
        (
            "example.org",
            SpfResult::TempError,
            "example.org",
            DkimResult::Fail(Error::Dkim(DkimError::BodyHashMismatch)),
            DmarcResult::TempError(empty_dns_error.clone()),
            DmarcResult::None,
            DmarcResult::TempError(empty_dns_error.clone()),
        ),
        (
            "other.net",
            SpfResult::TempError,
            "other.net",
            DkimResult::TempError(dns_error.clone()),
            DmarcResult::None,
            DmarcResult::None,
            DmarcResult::Fail(Error::NotAligned),
        ),
        (
            "other.net",
            SpfResult::Fail,
            "example.org",
            DkimResult::TempError(dns_error.clone()),
            DmarcResult::None,
            DmarcResult::TempError(dns_error.clone()),
            DmarcResult::TempError(dns_error.clone()),
        ),
        (
            "example.org",
            SpfResult::TempError,
            "example.org",
            DkimResult::Pass,
            DmarcResult::TempError(empty_dns_error.clone()),
            DmarcResult::Pass,
            DmarcResult::Pass,
        ),
        (
            "attacker._dns_error.net",
            SpfResult::Pass,
            "attacker._dns_error.net",
            DkimResult::Pass,
            DmarcResult::Fail(Error::NotAligned),
            DmarcResult::Fail(Error::NotAligned),
            DmarcResult::Fail(Error::NotAligned),
        ),
        (
            "sub._dns_error.example.org",
            SpfResult::Pass,
            "other.net",
            DkimResult::None,
            DmarcResult::TempError(empty_dns_error.clone()),
            DmarcResult::None,
            DmarcResult::TempError(empty_dns_error.clone()),
        ),
    ] {
        let signature = Signature {
            d: signature_domain.into(),
            ..Default::default()
        };
        let dkim = DkimOutput {
            result: dkim,
            signature: (&signature).into(),
            report: None,
            is_atps: false,
        };
        let spf = SpfOutput {
            result: spf,
            domain: mail_from_domain.to_string(),
            report: None,
            explanation: None,
            identity: None,
        };
        let result = resolver
            .verify_dmarc(caches.parameters(DmarcParameters::new(
                &auth_message,
                &[dkim],
                mail_from_domain,
                &spf,
            )))
            .await;
        let case = format!("{mail_from_domain} {signature_domain}");
        assert_eq!(result.spf_result, expect_spf, "spf {case}");
        assert_eq!(result.dkim_result, expect_dkim, "dkim {case}");
        assert_eq!(result.result(), expect, "result {case}");
        assert_eq!(
            result.failure_report().is_none(),
            matches!(expect, DmarcResult::TempError(_) | DmarcResult::Pass),
            "failure report {case}"
        );
    }
}

#[tokio::test]
async fn dmarc_tree_walk_psd() {
    let resolver = MessageAuthenticator::new_system_conf().unwrap();
    let expires = Instant::now() + Duration::new(3200, 0);

    let caches = DummyCaches::new();
    caches.txt_add(
        "_dmarc.mail.example.com.",
        DmarcRecord::parse(b"v=DMARC1; p=reject; psd=n; rua=mailto:d@example.com").unwrap(),
        expires,
    );
    caches.ipv4_add("a.mail.example.com.", vec![[127, 0, 0, 1].into()], expires);
    let result = verify_aligned(
        &resolver,
        &caches,
        "hello@a.mail.example.com",
        "b.mail.example.com",
    )
    .await;
    assert_eq!(result.spf_result(), &DmarcResult::Pass);

    let caches = DummyCaches::new();
    caches.txt_add(
        "_dmarc.bank.example.",
        DmarcRecord::parse(b"v=DMARC1; p=reject; psd=y; rua=mailto:d@bank.example").unwrap(),
        expires,
    );
    caches.txt_add(
        "_dmarc.giant.bank.example.",
        DmarcRecord::parse(b"v=DMARC1; p=reject; rua=mailto:d@giant.bank.example").unwrap(),
        expires,
    );
    let result = verify_aligned(
        &resolver,
        &caches,
        "hello@giant.bank.example",
        "mega.bank.example",
    )
    .await;
    assert_eq!(result.spf_result(), &DmarcResult::Fail(Error::NotAligned));
}

#[tokio::test]
async fn dmarc_tree_walk_query_cap() {
    let resolver = MessageAuthenticator::new_system_conf().unwrap();
    let expires = Instant::now() + Duration::new(3200, 0);

    let caches = DummyCaches::new();
    caches.txt_add(
        "_dmarc.example.com.",
        DmarcRecord::parse(b"v=DMARC1; p=reject; np=none; rua=mailto:d@example.com").unwrap(),
        expires,
    );
    assert_eq!(
        policy_of(
            &resolver,
            &caches,
            "hello@a.b.c.d.e.f.g.h.i.j.mail.example.com",
        )
        .await,
        Policy::None,
    );
}

// Random zones give the policy, record and alignment of a list of every record found.
#[tokio::test]
async fn dmarc_tree_walk_matches_list() {
    type Found<'x> = Vec<(&'x str, &'x str)>;

    fn labels(domain: &str) -> usize {
        domain.split('.').count()
    }

    fn suffix(domain: &str, count: usize) -> &str {
        domain
            .splitn(labels(domain) - count + 1, '.')
            .last()
            .unwrap()
    }

    fn walk<'x>(zone: &'x [(String, String)], domain: &'x str) -> Found<'x> {
        let total = labels(domain);
        let mut found = Vec::new();
        for count in (1..=total).rev().filter(|c| *c == total || *c <= 7) {
            let name = suffix(domain, count);
            if let Some((_, record)) = zone.iter().find(|(owner, _)| owner == name) {
                found.push((name, record.as_str()));
                if record.contains("psd=") {
                    break;
                }
            }
        }
        found
    }

    fn organization<'x>(found: &Found<'x>, domain: &'x str) -> &'x str {
        for (name, record) in found {
            if record.contains("psd=n") {
                return name;
            } else if record.contains("psd=y") && *name != domain {
                return suffix(domain, labels(name) + 1);
            }
        }
        found.last().map_or(domain, |(name, _)| *name)
    }

    const POLICIES: [Policy; 3] = [Policy::None, Policy::Quarantine, Policy::Reject];

    let resolver = MessageAuthenticator::new_system_conf().unwrap();
    let expires = Instant::now() + Duration::new(3200, 0);
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = |limit: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 33) as usize % limit
    };
    let (mut aligned, mut inherited) = (0, 0);
    for _ in 0..4000 {
        let long = 2 + random(9);
        let from = (0..long).map(|_| ["a", "b"][random(2)]).collect::<Vec<_>>();
        let from = from.join(".");
        let mut related = |random: &mut dyn FnMut(usize) -> usize| {
            let mut domain = suffix(&from, 1 + random(labels(&from))).to_string();
            for _ in 0..random(4) {
                domain = format!("{}.{domain}", ["a", "b"][random(2)]);
            }
            domain
        };
        let senders = [
            related(&mut random),
            related(&mut random),
            related(&mut random),
        ];
        let mut zone: Vec<(String, String)> = Vec::new();
        for domain in senders.iter().chain([&from]) {
            for count in 1..=labels(domain) {
                let name = suffix(domain, count);
                if random(3) == 0 && !zone.iter().any(|(owner, _)| owner == name) {
                    let policy = |index: usize| ["none", "quarantine", "reject"][index];
                    zone.push((
                        name.to_string(),
                        format!(
                            "v=DMARC1; p={}; sp={}; np={}; aspf={}; adkim=r{}; rua=mailto:{name}@x",
                            policy(random(3)),
                            policy(random(3)),
                            policy(random(3)),
                            ["r", "r", "s"][random(3)],
                            ["", "", "; psd=y", "; psd=n"][random(4)],
                        ),
                    ));
                }
            }
        }

        let caches = DummyCaches::new();
        for (name, record) in &zone {
            caches.txt_add(
                format!("_dmarc.{name}."),
                DmarcRecord::parse(record.as_bytes()).unwrap(),
                expires,
            );
        }
        let message = format!("From: x@{from}\r\n\r\n");
        let message = AuthenticatedMessage::parse(message.as_bytes()).unwrap();
        let signatures = [&senders[1], &senders[2]].map(|domain| Signature {
            d: domain.clone(),
            ..Default::default()
        });
        let dkim = signatures.each_ref().map(|signature| DkimOutput {
            result: DkimResult::Pass,
            signature: Some(signature),
            report: None,
            is_atps: false,
        });
        let spf = SpfOutput {
            result: SpfResult::Pass,
            domain: senders[0].clone(),
            report: None,
            explanation: None,
            identity: None,
        };
        let output = resolver
            .verify_dmarc(caches.parameters(DmarcParameters::new(
                &message,
                &dkim,
                &senders[0],
                &spf,
            )))
            .await;

        let context = format!("{from}, {senders:?}, {zone:?}");
        let found = walk(&zone, &from);
        let Some(last) = found.last() else {
            assert!(output.record().is_none(), "{context}");
            continue;
        };
        let organization_of_author = organization(&found, &from);
        let own = found.iter().find(|(name, _)| *name == from);
        let (_, record) = own
            .or_else(|| found.iter().find(|(n, _)| *n == organization_of_author))
            .unwrap_or(last);
        let record = DmarcRecord::parse(record.as_bytes()).unwrap();
        let policy = if own.is_some() { &record.p } else { &record.np };
        assert_eq!(output.record().unwrap().rua(), record.rua(), "{context}");
        assert_eq!(output.policy(), *policy, "{context}");
        assert!(POLICIES.contains(policy));
        let is_aligned = |domain: &str, relaxed: bool| {
            domain == from
                || relaxed && organization(&walk(&zone, domain), domain) == organization_of_author
        };
        let relaxed = record.aspf == Alignment::Relaxed;
        let expect_spf = is_aligned(&senders[0], relaxed);
        let expect_dkim = is_aligned(&senders[1], true) || is_aligned(&senders[2], true);
        assert_eq!(
            *output.spf_result() == DmarcResult::Pass,
            expect_spf,
            "{context}"
        );
        assert_eq!(
            *output.dkim_result() == DmarcResult::Pass,
            expect_dkim,
            "{context}"
        );
        aligned += usize::from(expect_dkim);
        inherited += usize::from(own.is_none());
    }
    assert!(aligned > 500 && inherited > 500, "{aligned} {inherited}");
}

async fn verify(
    resolver: &MessageAuthenticator,
    caches: &DummyCaches,
    from: &str,
) -> DmarcOutputHelper {
    verify_aligned(resolver, caches, from, "").await
}

async fn verify_aligned(
    resolver: &MessageAuthenticator,
    caches: &DummyCaches,
    from: &str,
    mail_from_domain: &str,
) -> DmarcOutputHelper {
    let message = format!("From: {from}\r\n\r\n");
    let auth_message = AuthenticatedMessage::parse(message.as_bytes()).unwrap();
    let spf = SpfOutput {
        result: SpfResult::Pass,
        domain: mail_from_domain.to_string(),
        report: None,
        explanation: None,
        identity: None,
    };
    resolver
        .verify_dmarc(caches.parameters(DmarcParameters::new(
            &auth_message,
            &[],
            mail_from_domain,
            &spf,
        )))
        .await
}

async fn policy_of(resolver: &MessageAuthenticator, caches: &DummyCaches, from: &str) -> Policy {
    verify(resolver, caches, from).await.policy()
}

type DmarcOutputHelper = crate::DmarcOutput;

#[tokio::test]
async fn dmarc_verify_dkim2() {
    use crate::Dkim2Result;
    use crate::dkim2::{ChainLink, Dkim2Output, Signature as Dkim2Signature};

    let resolver = MessageAuthenticator::new_system_conf().unwrap();
    let caches = DummyCaches::new();

    for (dmarc_dns, dmarc, message, signature_domain, dkim2_result, expect_dkim, policy) in [
        (
            "_dmarc.example.org.",
            "v=DMARC1; p=reject; aspf=s; adkim=s; fo=1; rua=mailto:d@example.org",
            "From: hello@example.org\r\n\r\n",
            "example.org",
            Dkim2Result::Pass,
            DmarcResult::Pass,
            Policy::Reject,
        ),
        (
            "_dmarc.example.org.",
            "v=DMARC1; p=reject; aspf=r; adkim=r; fo=1; rua=mailto:d@example.org",
            "From: hello@example.org\r\n\r\n",
            "subdomain.example.org",
            Dkim2Result::Pass,
            DmarcResult::Pass,
            Policy::Reject,
        ),
        (
            "_dmarc.example.org.",
            "v=DMARC1; p=reject; aspf=s; adkim=s; fo=1; rua=mailto:d@example.org",
            "From: hello@example.org\r\n\r\n",
            "subdomain.example.org",
            Dkim2Result::Pass,
            DmarcResult::Fail(Error::NotAligned),
            Policy::Reject,
        ),
        (
            "_dmarc.example.org.",
            "v=DMARC1; p=reject; aspf=s; adkim=s; fo=1; rua=mailto:d@example.org",
            "From: hello@example.org\r\n\r\n",
            "example.org",
            Dkim2Result::Fail(Error::NotAligned),
            DmarcResult::None,
            Policy::Reject,
        ),
    ] {
        caches.txt_add(
            dmarc_dns,
            DmarcRecord::parse(dmarc.as_bytes()).unwrap(),
            Instant::now() + Duration::new(3200, 0),
        );

        let auth_message = AuthenticatedMessage::parse(message.as_bytes()).unwrap();
        let signature = Dkim2Signature {
            i: 1,
            d: signature_domain.into(),
            ..Default::default()
        };
        let dkim2 = Dkim2Output {
            chain: vec![ChainLink {
                signature: &signature,
                instance: None,
                result: dkim2_result.clone(),
                custody_ok: true,
            }],
            ..Dkim2Output::from(dkim2_result.clone())
        };
        let provisional = Dkim2Output {
            verification: crate::dkim2::Verification::Provisional,
            ..dkim2.clone()
        };
        let spf = SpfOutput {
            result: SpfResult::None,
            domain: "example.org".to_string(),
            report: None,
            explanation: None,
            identity: None,
        };
        let result = resolver
            .verify_dmarc(
                caches.parameters(
                    DmarcParameters::new(&auth_message, &[], "example.org", &spf)
                        .with_dkim2_output(&dkim2),
                ),
            )
            .await;
        assert_eq!(result.dkim_result, expect_dkim);
        assert_eq!(result.policy, policy);

        let result = resolver
            .verify_dmarc(
                caches.parameters(
                    DmarcParameters::new(&auth_message, &[], "example.org", &spf)
                        .with_dkim2_output(&provisional),
                ),
            )
            .await;
        assert!(
            !matches!(result.dkim_result, DmarcResult::Pass),
            "a provisional DKIM2 pass must not align"
        );
    }
}

#[tokio::test]
async fn dmarc_verify_report_address() {
    // RFC 9990 4: one or more v=DMARC1 records authorize the destination
    let resolver = MessageAuthenticator::new_system_conf().unwrap();
    let caches = DummyCaches::new().with_txt(
        "example.org._report._dmarc.external.org.",
        DmarcRecord::parse_records(&[b"v=DMARC1".to_vec(), b"v=DMARC1;".to_vec()]),
        Instant::now() + Duration::new(3200, 0),
    );
    caches.txt_add(
        "example.org._report._dmarc.other.org.",
        DmarcRecord::parse_records(&[b"v=dmarc1".to_vec()]),
        Instant::now() + Duration::new(3200, 0),
    );
    let uris = vec![
        Uri::new("dmarc@example.org", 0),
        Uri::new("dmarc@external.org", 0),
        Uri::new("domain@other.org", 0),
    ];

    assert_eq!(
        resolver
            .authorized_report_addresses(caches.parameters(("example.org", uris.as_slice())))
            .await
            .unwrap(),
        vec![
            &Uri::new("dmarc@example.org", 0),
            &Uri::new("dmarc@external.org", 0),
        ]
    );
}

#[tokio::test]
async fn dmarc_verify_report_address_idn() {
    let resolver = MessageAuthenticator::new_system_conf().unwrap();
    let caches = DummyCaches::new();
    let uris = vec![
        Uri::new(
            "dmarc@\u{5de}\u{5d9}\u{5d9}\u{5dc}.\u{5e7}\u{5d5}\u{5dd}",
            0,
        ),
        Uri::new("dmarc@sub.xn--eebajf.xn--9dbq2a", 0),
    ];

    assert_eq!(
        resolver
            .authorized_report_addresses(
                caches.parameters(("xn--eebajf.xn--9dbq2a", uris.as_slice()))
            )
            .await
            .unwrap(),
        uris.iter().collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn dmarc_alignment_is_case_insensitive() {
    let resolver = MessageAuthenticator::new_system_conf().unwrap();
    let caches = DummyCaches::new();
    caches.txt_add(
        "_dmarc.example.org.",
        DmarcRecord::parse(b"v=DMARC1; p=reject; aspf=s; rua=mailto:d@example.org").unwrap(),
        Instant::now() + Duration::new(3200, 0),
    );

    let result = verify_aligned(&resolver, &caches, "hello@example.org", "EXAMPLE.ORG").await;
    assert_eq!(result.spf_result(), &DmarcResult::Pass);
}

#[tokio::test]
async fn dmarc_rejects_malformed_author_addresses() {
    let resolver = MessageAuthenticator::new_system_conf().unwrap();
    let caches = DummyCaches::new();
    for domain in ["bank.example", "attacker.example"] {
        caches.txt_add(
            format!("_dmarc.{domain}."),
            DmarcRecord::parse(b"v=DMARC1; p=reject").unwrap(),
            Instant::now() + Duration::new(3200, 0),
        );
    }

    // Shapes that hide the author domain shown to the reader produce no Author Domain
    for from in [
        "victim@, attacker@attacker.example",
        "victim@bank.example @attacker.example",
        "<victim@bank.example\t@attacker.example>",
        "\"victim\"@x\"@attacker.example",
        "victim@attacker.example.",
        "victim@attacker..example",
        "victim@[192.0.2.1]",
        "victim@bank.example, attacker@attacker.example",
        "<@relay.example:victim@bank.example @attacker.example>",
    ] {
        let result = verify_aligned(&resolver, &caches, from, "attacker.example").await;
        assert_eq!(result.domain(), "", "{from:?}");
        assert_eq!(result.result(), DmarcResult::None, "{from:?}");
    }

    // Well-formed authors keep their Author Domain
    for from in [
        "attacker@attacker.example",
        "Name <ATTACKER@Attacker.Example>, other@attacker.example",
        "\"john smith\"@attacker.example",
        "\"a\\\"b\"@attacker.example",
        "user+tag@sub.attacker.example (comment)",
        "user@_sub.attacker.example",
        "Victim, attacker@attacker.example",
        "@attacker.example",
        "<@relay.example:user@attacker.example>",
    ] {
        let result = verify_aligned(&resolver, &caches, from, "attacker.example").await;
        assert!(
            result.domain().ends_with("attacker.example"),
            "{from:?}: {:?}",
            result.domain()
        );
    }
}

#[test]
fn dmarc_author_domain_invalid_mailbox() {
    // A From mailbox the parser rejected outright hides the Author Domain
    let message = AuthenticatedMessage {
        from: vec!["attacker@attacker.example".to_string()],
        has_invalid_from: true,
        ..Default::default()
    };
    assert_eq!(message.author_domain(), None);
    let message = AuthenticatedMessage {
        from: vec!["attacker@attacker.example".to_string()],
        ..Default::default()
    };
    assert_eq!(message.author_domain().as_deref(), Some("attacker.example"));
}
