/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use mail_auth::{crypto::Ed25519Key, dkim::DkimSigner, signer::Ready};
use std::hint::black_box;

const BODY_LINES: usize = 20000;

fn message() -> Vec<u8> {
    let mut message =
        b"From: bill@example.com\r\nTo: jdoe@example.com\r\nSubject: Report\r\n\r\n".to_vec();
    for _ in 0..BODY_LINES {
        message.extend_from_slice(
            b"The quick brown fox jumps over the lazy dog, again and again.\r\n",
        );
    }
    message
}

fn signer(domain: &str) -> DkimSigner<Ed25519Key, Ready> {
    let pkcs8 = Ed25519Key::generate_pkcs8().expect("generate key");
    DkimSigner::from_key(Ed25519Key::from_pkcs8_der(&pkcs8).expect("load key"))
        .domain(domain)
        .selector("ed")
        .headers(["From", "To", "Subject"])
}

fn sign(c: &mut Criterion) {
    let message = message();
    let first = signer("example.com");
    let second = signer("fbl.example.net");
    let mut group = c.benchmark_group("sign/two-signers");
    group.throughput(Throughput::Bytes(message.len() as u64));
    group.bench_function("sign", |b| {
        b.iter(|| {
            let message = black_box(message.as_slice());
            (first.sign(message), second.sign(message))
        })
    });
    group.bench_function("shared-body-hash", |b| {
        b.iter(|| {
            let message = black_box(message.as_slice());
            let body_hash = first.compute_body_hash(message);
            (
                first.sign_with_body_hash(message, &body_hash),
                second.sign_with_body_hash(message, &body_hash),
            )
        })
    });
    group.finish();
}

criterion_group!(benches, sign);
criterion_main!(benches);
