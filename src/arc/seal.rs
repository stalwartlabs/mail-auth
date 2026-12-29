/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

use super::{ArcError, ArcSealer, ChainValidation, SealedSet, Signature};
use crate::SystemTime;
use crate::{
    ArcOutput, AuthenticatedMessage, AuthenticationResults, DkimResult, Error,
    crypto::{Sha256, SigningKey},
    digests::{BodyHashKey, DigestKey},
    dkim::{
        Canonicalization,
        canonicalize::{CanonicalHeaders, FoundHeaders},
    },
    headers::{Writable, Writer},
    signer::Ready,
};

impl<T: SigningKey<Hasher = Sha256>> ArcSealer<T, Ready> {
    /// Seals `message`, producing the next ARC set (RFC 8617, Section 5.1).
    ///
    /// `results` holds the `Authentication-Results` of this host, copied into
    /// the new `ARC-Authentication-Results`. `arc_output` is the result of
    /// [`MessageAuthenticator::verify_arc`](crate::MessageAuthenticator::verify_arc)
    /// on the same message: it sets the new instance number (one above the
    /// newest set, or 1 for an empty chain) and the `cv=` tag (`none` for an
    /// empty chain, `pass` when the chain validated, `fail` otherwise). The
    /// new `ARC-Seal` covers the sets of the chain and the new set, or only the
    /// new set when it carries `cv=fail` (RFC 8617, Section 5.1.2).
    ///
    /// Write the returned [`SealedSet`] in front of the message with
    /// [`HeaderWriter`](crate::headers::HeaderWriter).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arc`] with [`ArcError::InvalidChainValidation`] when
    /// [`ArcOutput::can_be_sealed`] is `false`, [`Error::NoHeadersFound`]
    /// when the list of headers to sign is empty, and a crypto error when
    /// signing fails.
    pub fn seal<'x>(
        &self,
        message: &'x AuthenticatedMessage<'x>,
        results: &'x AuthenticationResults,
        arc_output: &ArcOutput,
    ) -> crate::Result<SealedSet<'x>> {
        if !arc_output.can_be_sealed() {
            return Err(Error::Arc(ArcError::InvalidChainValidation));
        } else if !self.signature.a.is_dkim1() {
            return Err(Error::Dkim(crate::dkim::DkimError::UnsupportedAlgorithm));
        }

        let mut set = SealedSet {
            signature: self.signature.clone(),
            seal: self.seal.clone(),
            results,
        };

        if arc_output.set.is_empty() {
            set.signature.i = 1;
            set.seal.i = 1;
            set.seal.cv = ChainValidation::None;
        } else {
            let i = arc_output.set.last().unwrap().seal.header.i + 1;
            set.signature.i = i;
            set.seal.i = i;
            set.seal.cv = match &arc_output.result {
                DkimResult::Pass => ChainValidation::Pass,
                _ => ChainValidation::Fail,
            };
        }

        let (canonical_headers, signed_headers) = set.signature.canonicalize_headers(message)?;
        if signed_headers.is_empty() {
            return Err(Error::NoHeadersFound);
        }

        if let Some(body) = message.streamed_body.as_deref() {
            if set.signature.l > 0 {
                set.signature.l = body.len;
            }
            let key = BodyHashKey::from(&set.signature);
            set.signature.bh = body
                .hashes
                .iter()
                .find(|(k, _)| *k == key || *k == BodyHashKey { limit: 0, ..key })
                .map(|(_, digest)| digest.as_ref().to_vec())
                .ok_or(Error::BodyNotAvailable)?;
        } else {
            if set.signature.l > 0 {
                set.signature.l = message.raw_body().len() as u64;
            }
            let key = BodyHashKey {
                limit: 0,
                ..BodyHashKey::from(&set.signature)
            };
            set.signature.bh = message.digests.get(DigestKey::Body(key)).map_or_else(
                || {
                    let body = key.canonicalization.canonical_body(message.raw_body(), 0);
                    self.key.hash(body).as_ref().to_vec()
                },
                |digest| digest.as_ref().to_vec(),
            );
        }

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        set.signature.t = now;
        set.signature.x = if set.signature.x > 0 {
            now.saturating_add(set.signature.x)
        } else {
            0
        };
        set.signature.h = signed_headers;

        set.signature.b = self.key.sign(SignableSet {
            set: &set,
            headers: canonical_headers,
        })?;

        set.seal.b = self.key.sign(SignableChain {
            arc_output,
            set: &set,
        })?;

        Ok(set)
    }
}

struct SignableSet<'a> {
    set: &'a SealedSet<'a>,
    headers: CanonicalHeaders<'a>,
}

impl Writable for SignableSet<'_> {
    fn write(self, writer: &mut impl Writer) {
        self.headers.write(writer);
        self.set
            .signature
            .write(writer, Some(self.set.signature.ch));
    }
}

struct SignableChain<'a> {
    arc_output: &'a ArcOutput<'a>,
    set: &'a SealedSet<'a>,
}

impl Writable for SignableChain<'_> {
    fn write(self, writer: &mut impl Writer) {
        if self.set.seal.cv == ChainValidation::Pass {
            Canonicalization::Relaxed.canonicalize_headers(
                self.arc_output.set.iter().flat_map(|set| {
                    [
                        (set.results.name, set.results.value),
                        (set.signature.name, set.signature.value),
                        (set.seal.name, set.seal.value),
                    ]
                }),
                writer,
            );
        }

        self.set.results.write(writer, self.set.seal.i, false);
        self.set
            .signature
            .write(writer, Some(Canonicalization::Relaxed));
        writer.write(b"\r\n");
        self.set.seal.write(writer, false);
    }
}

impl Signature {
    pub(crate) fn canonicalize_headers<'x>(
        &self,
        message: &'x AuthenticatedMessage<'x>,
    ) -> crate::Result<(CanonicalHeaders<'x>, Vec<String>)> {
        let mut headers = Vec::with_capacity(self.h.len());
        let mut found_headers = FoundHeaders::default();
        let mut signed_headers = Vec::with_capacity(self.h.len());

        for (name, value) in &message.headers {
            if let Some(pos) = self
                .h
                .iter()
                .position(|header| name.eq_ignore_ascii_case(header.as_bytes()))
            {
                headers.push((*name, *value));
                found_headers.insert(pos);
                signed_headers.push(std::str::from_utf8(name).unwrap().into());
            }
        }

        let canonical_headers = self.ch.canonical_headers(headers);

        signed_headers.reverse();
        for (pos, header) in self.h.iter().enumerate() {
            if !found_headers.contains(pos) {
                signed_headers.push(header.to_string());
            }
        }

        Ok((canonical_headers, signed_headers))
    }
}

#[cfg(test)]
#[allow(unused)]
mod test {
    use crate::{
        AuthenticatedMessage, AuthenticationResults, DkimResult, DnsError, Error,
        MessageAuthenticator,
        arc::{ArcError, ArcSealer, ChainValidation},
        crypto::{CryptoError, Ed25519Key, HashAlgorithm, RsaKey, Sha256, SigningKey},
        digests::BodyHashKey,
        dkim::{Canonicalization, DkimSigner, DomainKey, verify::Verifier},
        dns::cache::test::DummyCaches,
        headers::HeaderWriter,
        parse::TxtRecordParser,
    };
    use encodify::base64;
    use mail_parser::MessageParser;
    use rustls_pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer, pem::PemObject};
    use std::time::{Duration, Instant};

    const RSA_PRIVATE_KEY: &str = include_str!("../../resources/rsa-private.pem");

    const RSA_PUBLIC_KEY: &str = concat!(
        "v=DKIM1; t=s; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ",
        "8AMIIBCgKCAQEAv9XYXG3uK95115mB4nJ37nGeNe2CrARm",
        "1agrbcnSk5oIaEfMZLUR/X8gPzoiNHZcfMZEVR6bAytxUh",
        "c5EvZIZrjSuEEeny+fFd/cTvcm3cOUUbIaUmSACj0dL2/K",
        "wW0LyUaza9z9zor7I5XdIl1M53qVd5GI62XBB76FH+Q0bW",
        "PZNkT4NclzTLspD/MTpNCCPhySM4Kdg5CuDczTH4aNzyS0",
        "TqgXdtw6A4Sdsp97VXT9fkPW9rso3lrkpsl/9EQ1mR/DWK",
        "6PBmRfIuSFuqnLKY6v/z2hXHxF7IoojfZLa2kZr9Aed4l9",
        "WheQOTA19k5r2BmlRw/W9CrgCBo0Sdj+KQIDAQAB",
    );

    const ED25519_PRIVATE_KEY: &str = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=";
    const ED25519_PUBLIC_KEY: &str =
        "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

    #[tokio::test]
    async fn arc_seal() {
        use crate::dns::cache::test::DummyCaches;

        let message = concat!(
            "From: queso@manchego.org\r\n",
            "To: affumicata@scamorza.org\r\n",
            "Subject: Say cheese\r\n",
            "\r\n",
            "We need to settle which one of us ",
            "is tastier.\r\n"
        );

        let resolver = MessageAuthenticator::new_system_conf().unwrap();
        let caches = DummyCaches::new()
            .with_txt(
                "rsa._domainkey.manchego.org.".to_string(),
                DomainKey::parse(RSA_PUBLIC_KEY.as_bytes()).unwrap(),
                Instant::now() + Duration::new(3600, 0),
            )
            .with_txt(
                "ed._domainkey.scamorza.org.".to_string(),
                DomainKey::parse(ED25519_PUBLIC_KEY.as_bytes()).unwrap(),
                Instant::now() + Duration::new(3600, 0),
            );

        let pk_ed_public = base64::LENIENT
            .decode(ED25519_PUBLIC_KEY.rsplit_once("p=").unwrap().1)
            .unwrap();
        let pk_ed_private = base64::LENIENT.decode(ED25519_PRIVATE_KEY).unwrap();

        let pk_rsa = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
        ))
        .unwrap();
        let mut raw_message = DkimSigner::from_key(pk_rsa)
            .domain("manchego.org")
            .selector("rsa")
            .headers(["From", "To", "Subject"])
            .sign(message.as_bytes())
            .unwrap()
            .to_header()
            + message;

        for _ in 0..25 {
            let pk_rsa = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
                PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
            ))
            .unwrap();

            raw_message = arc_verify_and_seal(
                &resolver,
                &caches,
                &raw_message,
                "scamorza.org",
                "ed",
                Ed25519Key::from_seed_and_public_key(&pk_ed_private, &pk_ed_public).unwrap(),
            )
            .await;
            raw_message = arc_verify_and_seal(
                &resolver,
                &caches,
                &raw_message,
                "manchego.org",
                "rsa",
                pk_rsa,
            )
            .await;
        }
    }

    fn ed25519_key() -> Ed25519Key {
        let public = base64::LENIENT
            .decode(ED25519_PUBLIC_KEY.rsplit_once("p=").unwrap().1)
            .unwrap();
        let private = base64::LENIENT.decode(ED25519_PRIVATE_KEY).unwrap();
        Ed25519Key::from_seed_and_public_key(&private, &public).unwrap()
    }

    fn ed25519_caches() -> DummyCaches {
        DummyCaches::new().with_txt(
            "ed._domainkey.scamorza.org.".to_string(),
            DomainKey::parse(ED25519_PUBLIC_KEY.as_bytes()).unwrap(),
            Instant::now() + Duration::new(3600, 0),
        )
    }

    // A chain that failed before it could be read is not sealed as if there was none.
    #[tokio::test]
    async fn unreadable_chain_is_not_sealed() {
        const MESSAGE: &str = "From: a@manchego.org\r\nTo: b@scamorza.org\r\n\r\nbody\r\n";
        const SEAL: &str = "ARC-Seal: i=1; a=rsa-sha256; d=a.org; s=s; cv=none; b=dzdV\r\n";
        const SIGNATURE: &str =
            "ARC-Message-Signature: i=1; a=rsa-sha256; d=a.org; s=s; h=from; bh=MTIz; b=dzdV\r\n";
        const RESULTS: &str = "ARC-Authentication-Results: i=1; mx.a.org; spf=pass\r\n";
        let resolver = MessageAuthenticator::new_system_conf().unwrap();
        let caches = ed25519_caches();
        let results = AuthenticationResults::new("scamorza.org");
        let sealer = ArcSealer::from_key(ed25519_key())
            .domain("scamorza.org")
            .selector("ed")
            .headers(["From", "To"]);
        let set = [SEAL, SIGNATURE, RESULTS].concat();
        for (headers, expected) in [
            (
                set.repeat(51),
                DkimResult::Fail(Error::Arc(ArcError::ChainTooLong)),
            ),
            (
                [SIGNATURE, RESULTS].concat(),
                DkimResult::Fail(Error::Arc(ArcError::BrokenChain)),
            ),
            (
                [
                    &set,
                    "ARC-Seal: i=99; a=rsa-sha256; d=a.org; s=s; cv=pass; b=dzdV\r\n",
                ]
                .concat(),
                DkimResult::Neutral(Error::Arc(ArcError::InvalidInstance(99))),
            ),
        ] {
            let raw = headers + MESSAGE;
            let message = AuthenticatedMessage::parse(raw.as_bytes()).unwrap();
            let output = resolver.verify_arc(caches.parameters(&message)).await;
            assert_eq!(output.result(), &expected);
            assert!(output.chain().is_empty() && !output.can_be_sealed());
            assert_eq!(
                sealer.seal(&message, &results, &output).unwrap_err(),
                Error::Arc(ArcError::InvalidChainValidation)
            );
        }

        let message = AuthenticatedMessage::parse(MESSAGE.as_bytes()).unwrap();
        let output = resolver.verify_arc(caches.parameters(&message)).await;
        assert!(output.can_be_sealed());
        let sealed = sealer.seal(&message, &results, &output).unwrap();
        assert_eq!(
            (sealed.seal.i, &sealed.seal.cv),
            (1, &ChainValidation::None)
        );
    }

    // Sealing uses a body digest that the message holds, but does not add one.
    #[tokio::test]
    async fn seal_reads_but_does_not_store_body_digest() {
        let resolver = MessageAuthenticator::new_system_conf().unwrap();
        let caches = ed25519_caches();
        let results = AuthenticationResults::new("scamorza.org");
        for body in ["", "one  two \r\n\r\n\r\n"] {
            let raw = format!("From: a@manchego.org\r\nTo: b@scamorza.org\r\n\r\n{body}");
            for canonicalization in [Canonicalization::Relaxed, Canonicalization::Simple] {
                for body_length in [false, true] {
                    let sealer = ArcSealer::from_key(ed25519_key())
                        .domain("scamorza.org")
                        .selector("ed")
                        .headers(["From", "To"])
                        .body_canonicalization(canonicalization)
                        .body_length(body_length);
                    let message = AuthenticatedMessage::parse(raw.as_bytes()).unwrap();
                    let output = resolver.verify_arc(caches.parameters(&message)).await;
                    let sealed = sealer.seal(&message, &results, &output).unwrap();
                    let expected = HashAlgorithm::Sha256
                        .hash(canonicalization.canonical_body(body.as_bytes(), 0));
                    assert_eq!(sealed.signature.bh, expected.as_ref());
                    assert_eq!(message.digests.len(), 0);

                    let key = BodyHashKey::from(&sealed.signature);
                    message.body_hash(key).unwrap();
                    let sealed = sealer.seal(&message, &results, &output).unwrap();
                    assert_eq!(sealed.signature.bh, expected.as_ref());
                    assert_eq!(message.digests.len(), 1);
                }
            }
        }
    }

    // The seal covers the relaxed form of the message signature, whatever its c= tag and h= lengths.
    #[tokio::test]
    async fn sealed_message_verifies_with_each_header_canonicalization() {
        let resolver = MessageAuthenticator::new_system_conf().unwrap();
        let caches = ed25519_caches();
        let results = AuthenticationResults::new("scamorza.org");
        let raw = "From: a@manchego.org\r\nTo: b@scamorza.org\r\n\r\nbody\r\n";
        for ch in [Canonicalization::Relaxed, Canonicalization::Simple] {
            for len in 1..=80 {
                for headers in [
                    vec!["From".to_string(), "x".repeat(len)],
                    vec!["x".repeat(len)],
                ] {
                    let message = AuthenticatedMessage::parse(raw.as_bytes()).unwrap();
                    let output = resolver.verify_arc(caches.parameters(&message)).await;
                    let sealed = ArcSealer::from_key(ed25519_key())
                        .domain("scamorza.org")
                        .selector("ed")
                        .headers(headers)
                        .header_canonicalization(ch)
                        .seal(&message, &results, &output)
                        .unwrap();
                    let raw = sealed.to_header() + raw;
                    let message = AuthenticatedMessage::parse(raw.as_bytes()).unwrap();
                    let output = resolver.verify_arc(caches.parameters(&message)).await;
                    assert_eq!(output.result(), &DkimResult::Pass, "{raw}");
                }
            }
        }
    }

    // A key limited to another service or hash verifies neither the message signature nor the seal.
    #[tokio::test]
    async fn arc_honours_key_restrictions() {
        let resolver = MessageAuthenticator::new_system_conf().unwrap();
        let caches = ed25519_caches();
        let results = AuthenticationResults::new("scamorza.org");
        let raw = "From: a@manchego.org\r\nTo: b@scamorza.org\r\n\r\nbody\r\n";
        let message = AuthenticatedMessage::parse(raw.as_bytes()).unwrap();
        let output = resolver.verify_arc(caches.parameters(&message)).await;
        let mut sealer = ArcSealer::from_key(ed25519_key())
            .domain("scamorza.org")
            .selector("ed")
            .headers(["From", "To"]);
        sealer.seal.s = "seal".to_string();
        let sealed = sealer.seal(&message, &results, &output).unwrap();
        let raw = sealed.to_header() + raw;
        let message = AuthenticatedMessage::parse(raw.as_bytes()).unwrap();
        for (tags, expected) in [
            ("", DkimResult::Pass),
            ("s=email; h=sha256; ", DkimResult::Pass),
            (
                "s=tlsrpt; ",
                DkimResult::PermError(Error::Dns(DnsError::InvalidRecordType)),
            ),
            (
                "h=sha1; ",
                DkimResult::PermError(Error::Crypto(CryptoError::IncompatibleAlgorithms)),
            ),
        ] {
            let limited = ED25519_PUBLIC_KEY.replace("p=", &format!("{tags}p="));
            for (signature_record, seal_record) in [
                (limited.as_str(), ED25519_PUBLIC_KEY),
                (ED25519_PUBLIC_KEY, limited.as_str()),
            ] {
                let valid_until = Instant::now() + Duration::new(3600, 0);
                let caches = DummyCaches::new()
                    .with_txt(
                        "ed._domainkey.scamorza.org.".to_string(),
                        DomainKey::parse(signature_record.as_bytes()).unwrap(),
                        valid_until,
                    )
                    .with_txt(
                        "seal._domainkey.scamorza.org.".to_string(),
                        DomainKey::parse(seal_record.as_bytes()).unwrap(),
                        valid_until,
                    );
                let output = resolver.verify_arc(caches.parameters(&message)).await;
                assert_eq!(
                    output.result(),
                    &expected,
                    "{signature_record} {seal_record}"
                );
            }
        }
    }

    // The 50th set is the last one that can be added.
    #[tokio::test]
    async fn full_chain_is_not_sealed() {
        let resolver = MessageAuthenticator::new_system_conf().unwrap();
        let caches = ed25519_caches();
        let results = AuthenticationResults::new("scamorza.org");
        let sealer = ArcSealer::from_key(ed25519_key())
            .domain("scamorza.org")
            .selector("ed")
            .headers(["From", "To"]);
        let mut raw = "From: a@manchego.org\r\nTo: b@scamorza.org\r\n\r\nbody\r\n".to_string();
        for sets in 0..=50 {
            let message = AuthenticatedMessage::parse(raw.as_bytes()).unwrap();
            let output = resolver.verify_arc(caches.parameters(&message)).await;
            assert_eq!(output.chain().len(), sets);
            assert_eq!(output.result() == &DkimResult::Pass, sets > 0);
            assert_eq!(output.can_be_sealed(), sets < 50);
            match sealer.seal(&message, &results, &output) {
                Ok(sealed) => {
                    assert!(sets < 50);
                    raw = sealed.to_header() + &raw;
                }
                Err(err) => {
                    assert_eq!(sets, 50);
                    assert_eq!(err, Error::Arc(ArcError::InvalidChainValidation));
                }
            }
        }

        for (instance, can_be_sealed) in [(49, true), (50, false)] {
            let raw = format!(
                "ARC-Seal: i={instance}; a=rsa-sha256; d=a.org; s=s; cv=pass; b=dzdV\r\n\
                 ARC-Message-Signature: i={instance}; a=rsa-sha256; d=a.org; s=s; h=from; bh=MTIz; b=dzdV\r\n\
                 ARC-Authentication-Results: i={instance}; mx.a.org; spf=pass\r\n\
                 From: a@manchego.org\r\n\r\nbody\r\n"
            );
            let message = AuthenticatedMessage::parse(raw.as_bytes()).unwrap();
            let output = resolver.verify_arc(caches.parameters(&message)).await;
            assert_eq!(
                output.result(),
                &DkimResult::Fail(Error::Arc(ArcError::InvalidInstance(1)))
            );
            assert_eq!(output.can_be_sealed(), can_be_sealed);
        }
    }

    // A seal with cv=fail signs its own set only; one with cv=pass signs the whole chain.
    #[tokio::test]
    async fn failed_chain_seal_covers_own_set_only() {
        let resolver = MessageAuthenticator::new_system_conf().unwrap();
        let caches = ed25519_caches();
        let key = DomainKey::parse(ED25519_PUBLIC_KEY.as_bytes()).unwrap();
        let results = AuthenticationResults::new("scamorza.org");
        let mut raw = "From: a@manchego.org\r\nTo: b@scamorza.org\r\n\r\nbody\r\n".to_string();
        for _ in 0..2 {
            raw = arc_verify_and_seal(
                &resolver,
                &caches,
                &raw,
                "scamorza.org",
                "ed",
                ed25519_key(),
            )
            .await;
        }
        for (raw, cv) in [
            (raw.clone(), ChainValidation::Pass),
            (raw + "changed\r\n", ChainValidation::Fail),
        ] {
            let message = AuthenticatedMessage::parse(raw.as_bytes()).unwrap();
            let output = resolver.verify_arc(caches.parameters(&message)).await;
            let sealed = ArcSealer::from_key(ed25519_key())
                .domain("scamorza.org")
                .selector("ed")
                .headers(["From", "To"])
                .seal(&message, &results, &output)
                .unwrap();
            assert_eq!((sealed.seal.i, &sealed.seal.cv), (3, &cv));

            let raw = sealed.to_header() + &raw;
            let message = AuthenticatedMessage::parse(raw.as_bytes()).unwrap();
            let own_seal = message.arc_seals()[2].value.strip_signature();
            let verify = |first: usize| {
                let mut headers = Vec::new();
                for pos in first..3 {
                    let results = &message.arc_authentication_results()[pos];
                    let signature = &message.arc_message_signatures()[pos];
                    let seal = &message.arc_seals()[pos];
                    headers.push((results.name, results.value));
                    headers.push((signature.name, signature.value));
                    headers.push((seal.name, if pos == 2 { &own_seal } else { seal.value }));
                }
                key.verify(
                    &mut headers.into_iter(),
                    &message.arc_seals()[2].header,
                    Canonicalization::Relaxed,
                )
                .is_ok()
            };
            let failed = cv == ChainValidation::Fail;
            assert_eq!((verify(0), verify(2)), (!failed, failed));

            let output = resolver.verify_arc(caches.parameters(&message)).await;
            assert_eq!(output.result() == &DkimResult::Pass, !failed);
            assert_eq!(output.can_be_sealed(), !failed);
        }
    }

    async fn arc_verify_and_seal(
        resolver: &MessageAuthenticator,
        caches: &DummyCaches,
        raw_message: &str,
        d: &str,
        s: &str,
        pk: impl SigningKey<Hasher = Sha256>,
    ) -> String {
        let message = AuthenticatedMessage::parse(raw_message.as_bytes()).unwrap();
        assert_eq!(
            message,
            AuthenticatedMessage::from_parsed(
                &MessageParser::new().parse(raw_message).unwrap(),
                raw_message.as_bytes(),
                true
            )
        );
        let dkim_result = resolver.verify_dkim(caches.parameters(&message)).await;
        let arc_result = resolver.verify_arc(caches.parameters(&message)).await;
        assert!(
            matches!(arc_result.result(), DkimResult::Pass | DkimResult::None),
            "ARC validation failed: {:?}",
            arc_result.result()
        );
        let auth_results = AuthenticationResults::new(d).with_dkim_results(&dkim_result, d);
        let arc = ArcSealer::from_key(pk)
            .domain(d)
            .selector(s)
            .headers(["From", "To", "Subject", "DKIM-Signature"])
            .seal(&message, &auth_results, &arc_result)
            .unwrap_or_else(|err| panic!("Got {err:?} for {raw_message}"));
        format!(
            "{}{}{}",
            arc.to_header(),
            auth_results.to_header(),
            raw_message
        )
    }
}
