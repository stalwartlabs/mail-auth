/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

//! One-shot DKIM1 signing of a message held in memory, as a single buffer or
//! as a sequence of chunks.

use super::{BodyHash, DkimSigner, Signature, canonicalize::CanonicalHeaders};
use crate::SystemTime;
use crate::signer::Ready;
use crate::{
    Error,
    crypto::{HashAlgorithm, SigningKey},
    headers::{ChainedHeaderIterator, HeaderIterator, HeaderStream, Writable, Writer},
};
use std::cell::OnceCell;

impl<T: SigningKey> DkimSigner<T, Ready> {
    /// Signs a complete RFC 5322 message (headers and body).
    ///
    /// Headers listed with [`headers`](DkimSigner::headers) are signed, the
    /// body is hashed with the configured canonicalization, `t=` is set to
    /// the current time and `x=` and `l=` are filled in when enabled. The
    /// returned [`Signature`] is written in front of the message as a
    /// `DKIM-Signature` header with
    /// [`HeaderWriter`](crate::headers::HeaderWriter).
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoHeadersFound`] when the list of headers to sign is
    /// empty, or [`Error::Crypto`] when the signing operation fails. Listed
    /// headers that are absent from the message are still signed (as empty),
    /// which prevents them from being added later.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use mail_auth::{crypto::Ed25519Key, dkim::DkimSigner, headers::HeaderWriter};
    ///
    /// # fn main() -> mail_auth::Result<()> {
    /// # let pkcs8_der: Vec<u8> = Vec::new();
    /// let message = "From: bill@example.com\r\nSubject: Hi\r\n\r\nHello.\r\n";
    /// let signature = DkimSigner::from_key(Ed25519Key::from_pkcs8_der(&pkcs8_der)?)
    ///     .domain("example.com")
    ///     .selector("ed")
    ///     .headers(["From", "Subject"])
    ///     .sign(message.as_bytes())?;
    /// println!("{}{}", signature.to_header(), message);
    /// # Ok(())
    /// # }
    /// ```
    #[inline(always)]
    pub fn sign(&self, message: &[u8]) -> crate::Result<Signature> {
        self.sign_stream(
            HeaderIterator::new(message),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        )
    }

    #[inline(always)]
    /// Signs a message supplied as consecutive chunks, for example extra
    /// headers prepended to a stored message.
    ///
    /// The chunks are read as if concatenated; otherwise identical to
    /// [`sign`](DkimSigner::sign). When a chunk ends inside a header field or
    /// inside the body, the rest of the message is copied into one buffer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoHeadersFound`] when the list of headers to sign is
    /// empty, or [`Error::Crypto`] when the signing operation fails. Listed
    /// headers that are absent from the message are still signed (as empty),
    /// which prevents them from being added later.
    pub fn sign_chained<'x>(
        &self,
        chunks: impl IntoIterator<Item = &'x [u8]>,
    ) -> crate::Result<Signature> {
        let joined = OnceCell::new();
        self.sign_stream(
            ChainedHeaderIterator::new(chunks.into_iter().map(|chunk| -> &[u8] { chunk }), &joined),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        )
    }

    /// Computes the body hash (`bh=`) of a complete RFC 5322 message with this
    /// signer's body canonicalization and hash algorithm.
    ///
    /// Pass the result to [`sign_with_body_hash`](DkimSigner::sign_with_body_hash)
    /// to sign the same message with several signers (for example a sender
    /// domain and a feedback-loop domain) while canonicalizing and hashing the
    /// body only once.
    pub fn compute_body_hash(&self, message: &[u8]) -> BodyHash {
        let mut headers = HeaderIterator::new(message);
        headers.by_ref().for_each(drop);
        BodyHash {
            canonicalization: self.template.cb,
            algorithm: HashAlgorithm::from(self.template.a),
            hash: self
                .key
                .hash(self.template.cb.canonical_body(headers.body(), u64::MAX)),
        }
    }

    /// Signs a complete RFC 5322 message using a body hash computed earlier
    /// with [`compute_body_hash`](DkimSigner::compute_body_hash), skipping the
    /// body canonicalization and hashing.
    ///
    /// Otherwise identical to [`sign`](DkimSigner::sign). The body hash is
    /// not checked against the message: it must be the hash of this
    /// message's body, or the signature will not verify. A body hash computed
    /// with a different body canonicalization or hash algorithm than this
    /// signer's is ignored, and the body is hashed again.
    ///
    /// # Errors
    ///
    /// Same as [`sign`](DkimSigner::sign).
    #[inline(always)]
    pub fn sign_with_body_hash(
        &self,
        message: &[u8],
        body_hash: &BodyHash,
    ) -> crate::Result<Signature> {
        self.sign_stream_inner(
            HeaderIterator::new(message),
            || Some(body_hash),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        )
    }

    /// Signs a message supplied as consecutive chunks using a body hash
    /// computed earlier with
    /// [`compute_body_hash`](DkimSigner::compute_body_hash).
    ///
    /// Otherwise identical to [`sign_chained`](DkimSigner::sign_chained).
    /// When extra headers are prepended to a message, pass the body hash of
    /// that message: header chunks do not change its body. The body hash is
    /// not checked against the message: it must be the hash of this message's
    /// body, or the signature will not verify. It is ignored, and the body is
    /// hashed again, when it was computed with a different body
    /// canonicalization or hash algorithm than this signer's, or when a chunk
    /// other than the last ends inside a header field or inside the body.
    ///
    /// # Errors
    ///
    /// Same as [`sign`](DkimSigner::sign).
    #[inline(always)]
    pub fn sign_chained_with_body_hash<'x>(
        &self,
        chunks: impl IntoIterator<Item = &'x [u8]>,
        body_hash: &BodyHash,
    ) -> crate::Result<Signature> {
        let joined = OnceCell::new();
        self.sign_stream_inner(
            ChainedHeaderIterator::new(chunks.into_iter().map(|chunk| -> &[u8] { chunk }), &joined),
            || joined.get().is_none().then_some(body_hash),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        )
    }

    #[inline(always)]
    pub(crate) fn sign_stream<'x>(
        &self,
        message: impl HeaderStream<'x>,
        now: u64,
    ) -> crate::Result<Signature> {
        self.sign_stream_inner(message, || None, now)
    }

    fn sign_stream_inner<'x, 'y>(
        &self,
        message: impl HeaderStream<'x>,
        body_hash: impl FnOnce() -> Option<&'y BodyHash>,
        now: u64,
    ) -> crate::Result<Signature> {
        if !self.template.a.is_dkim1()
            || matches!(
                self.template.atpsh,
                Some(crate::crypto::HashAlgorithm::Sha512)
            )
        {
            return Err(Error::Dkim(super::DkimError::UnsupportedAlgorithm));
        }

        let (body_len, canonical_headers, signed_headers, canonical_body) =
            self.template.canonicalize(message);

        if signed_headers.is_empty() {
            return Err(Error::NoHeadersFound);
        }

        let mut signature = self.template.clone();
        signature.bh = match body_hash().filter(|body_hash| body_hash.is_compatible(&self.template))
        {
            Some(body_hash) => body_hash.as_bytes().to_vec(),
            None => self.key.hash(canonical_body).as_ref().to_vec(),
        };
        signature.t = now;
        signature.x = if signature.x > 0 {
            now.saturating_add(signature.x)
        } else {
            0
        };
        signature.h = signed_headers;
        if signature.l > 0 {
            signature.l = body_len as u64;
        }

        signature.b = self.key.sign(SignableMessage {
            headers: canonical_headers,
            signature: &signature,
        })?;

        Ok(signature)
    }
}

pub(super) struct SignableMessage<'a> {
    pub(super) headers: CanonicalHeaders<'a>,
    pub(super) signature: &'a Signature,
}

impl Writable for SignableMessage<'_> {
    fn write(self, writer: &mut impl Writer) {
        self.headers.write(writer);
        self.signature.write(writer, false);
    }
}

#[cfg(test)]
#[allow(unused)]
pub(crate) mod test {
    use crate::{
        AuthenticatedMessage, DkimOutput, DkimResult, MessageAuthenticator,
        crypto::{Ed25519Key, RsaKey, Sha256},
        dkim::DomainKey,
        dkim::{
            AtpsRecord, Canonicalization, DkimReportRecord, DkimSigner, HashAlgorithm, Signature,
        },
        dns::cache::test::DummyCaches,
        headers::{ChainedHeaderIterator, HeaderIterator},
        parse::TxtRecordParser,
    };
    use core::str;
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

    #[test]
    fn dkim_sign() {
        let pk = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
        ))
        .unwrap();

        let signature = DkimSigner::from_key(pk)
            .domain("stalw.art")
            .selector("default")
            .headers(["From", "To", "Subject"])
            .sign_stream(
                HeaderIterator::new(
                    concat!(
                        "From: hello@stalw.art\r\n",
                        "To: dkim@stalw.art\r\n",
                        "Subject: Testing  DKIM!\r\n\r\n",
                        "Here goes the test\r\n\r\n"
                    )
                    .as_bytes(),
                ),
                311923920,
            )
            .unwrap();

        assert_eq!(
            concat!(
                "dkim-signature:v=1; a=rsa-sha256; s=default; d=stalw.art; ",
                "c=relaxed/relaxed; h=Subject:To:From; t=311923920; ",
                "bh=QoiUNYyUV+1tZ/xUPRcE+gST2zAStvJx1OK078Yl m5s=; ",
                "b=B/p1FPSJ+Jl4A94381+DTZZnNO4c3fVqDnj0M0Vk5JuvnKb5",
                "dKSwaoIHPO8UUJsroqH z+R0/eWyW1Vlz+uMIZc2j7MVPJcGaY",
                "Ni85uCQbPd8VpDKWWab6m21ngXYIpagmzKOKYllyOeK3X qwDz",
                "Bo0T2DdNjGyMUOAWHxrKGU+fbcPHQYxTBCpfOxE/nc/uxxqh+i",
                "2uXrsxz7PdCEN01LZiYVV yOzcv0ER9A7aDReE2XPVHnFL8jxE",
                "2BD53HRv3hGkIDcC6wKOKG/lmID+U8tQk5CP0dLmprgjgTv Se",
                "bu6xNc6SSIgpvwryAAzJEVwmaBqvE8RNk3Vg10lBZEuNsj2Q==;",
            ),
            signature.to_string()
        );
    }

    #[test]
    fn dkim_expiration_saturates_and_rounds_up() {
        let message = "From: hello@stalw.art\r\n\r\nbody\r\n".as_bytes();
        for (expiration, expected_x) in [
            (Duration::MAX, u64::MAX),
            (Duration::from_millis(500), 311923921),
            (Duration::from_secs(60), 311923980),
            (Duration::ZERO, 0),
        ] {
            let pk = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
                PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
            ))
            .unwrap();
            let signature = DkimSigner::from_key(pk)
                .domain("stalw.art")
                .selector("default")
                .headers(["From"])
                .expiration(expiration)
                .sign_stream(HeaderIterator::new(message), 311923920)
                .unwrap();
            assert_eq!(signature.x, expected_x, "{expiration:?}");
        }
    }

    #[tokio::test]
    async fn dkim_sign_verify() {
        use crate::dns::cache::test::DummyCaches;

        let message = concat!(
            "From: bill@example.com\r\n",
            "To: jdoe@example.com\r\n",
            "Subject: TPS Report\r\n",
            "\r\n",
            "I'm going to need those TPS reports ASAP. ",
            "So, if you could do that, that'd be great.\r\n"
        );
        let empty_message = concat!(
            "From: bill@example.com\r\n",
            "To: jdoe@example.com\r\n",
            "Subject: Empty TPS Report\r\n",
            "\r\n",
            "\r\n"
        );
        let message_multiheader = concat!(
            "X-Duplicate-Header: 4\r\n",
            "From: bill@example.com\r\n",
            "X-Duplicate-Header: 3\r\n",
            "To: jdoe@example.com\r\n",
            "X-Duplicate-Header: 2\r\n",
            "Subject: TPS Report\r\n",
            "X-Duplicate-Header: 1\r\n",
            "To: jane@example.com\r\n",
            "\r\n",
            "I'm going to need those TPS reports ASAP. ",
            "So, if you could do that, that'd be great.\r\n"
        );

        let pk_ed = Ed25519Key::from_seed_and_public_key(
            &base64::LENIENT.decode(ED25519_PRIVATE_KEY).unwrap(),
            &base64::LENIENT
                .decode(ED25519_PUBLIC_KEY.rsplit_once("p=").unwrap().1)
                .unwrap(),
        )
        .unwrap();

        let resolver = MessageAuthenticator::new_system_conf().unwrap();
        let caches = DummyCaches::new()
            .with_txt(
                "default._domainkey.example.com.".to_string(),
                DomainKey::parse(RSA_PUBLIC_KEY.as_bytes()).unwrap(),
                Instant::now() + Duration::new(3600, 0),
            )
            .with_txt(
                "ed._domainkey.example.com.".to_string(),
                DomainKey::parse(ED25519_PUBLIC_KEY.as_bytes()).unwrap(),
                Instant::now() + Duration::new(3600, 0),
            )
            .with_txt(
                "_report._domainkey.example.com.".to_string(),
                DkimReportRecord::parse("ra=dkim-failures; rp=100; rr=x".as_bytes()).unwrap(),
                Instant::now() + Duration::new(3600, 0),
            );

        dbg!("Test RSA-SHA256 relaxed/relaxed");
        let pk_rsa = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
        ))
        .unwrap();
        verify(
            &resolver,
            &caches,
            DkimSigner::from_key(pk_rsa)
                .domain("example.com")
                .selector("default")
                .headers(["From", "To", "Subject"])
                .identity("\"John Doe\"@example.com")
                .sign(message.as_bytes())
                .unwrap(),
            message,
            Ok(()),
        )
        .await;

        dbg!("Test ED25519-SHA256 relaxed/relaxed");
        verify(
            &resolver,
            &caches,
            DkimSigner::from_key(pk_ed)
                .domain("example.com")
                .selector("ed")
                .headers(["From", "To", "Subject"])
                .sign(message.as_bytes())
                .unwrap(),
            message,
            Ok(()),
        )
        .await;

        dbg!("Test RSA-SHA256 relaxed/relaxed with an empty message");
        let pk_rsa = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
        ))
        .unwrap();
        verify(
            &resolver,
            &caches,
            DkimSigner::from_key(pk_rsa)
                .domain("example.com")
                .selector("default")
                .headers(["From", "To", "Subject"])
                .identity("\"John Doe\"@example.com")
                .sign(empty_message.as_bytes())
                .unwrap(),
            empty_message,
            Ok(()),
        )
        .await;

        dbg!("Test RSA-SHA256 simple/simple with an empty message");
        let pk_rsa = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
        ))
        .unwrap();
        verify(
            &resolver,
            &caches,
            DkimSigner::from_key(pk_rsa)
                .domain("example.com")
                .selector("default")
                .headers(["From", "To", "Subject"])
                .header_canonicalization(Canonicalization::Simple)
                .body_canonicalization(Canonicalization::Simple)
                .identity("\"John Doe\"@example.com")
                .sign(empty_message.as_bytes())
                .unwrap(),
            empty_message,
            Ok(()),
        )
        .await;

        dbg!("Test RSA-SHA256 simple/simple with duplicated headers");
        let pk_rsa = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
        ))
        .unwrap();
        verify(
            &resolver,
            &caches,
            DkimSigner::from_key(pk_rsa)
                .domain("example.com")
                .selector("default")
                .headers([
                    "From",
                    "To",
                    "Subject",
                    "X-Duplicate-Header",
                    "X-Does-Not-Exist",
                ])
                .header_canonicalization(Canonicalization::Simple)
                .body_canonicalization(Canonicalization::Simple)
                .sign(message_multiheader.as_bytes())
                .unwrap(),
            message_multiheader,
            Ok(()),
        )
        .await;

        dbg!("Test RSA-SHA256 simple/relaxed with fixed body length (relaxed)");
        let pk_rsa = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
        ))
        .unwrap();
        verify_with_opts(
            &resolver,
            &caches,
            DkimSigner::from_key(pk_rsa)
                .domain("example.com")
                .selector("default")
                .headers(["From", "To", "Subject"])
                .header_canonicalization(Canonicalization::Simple)
                .body_length(true)
                .sign(message.as_bytes())
                .unwrap(),
            &(message.to_string() + "\r\n----- Mailing list"),
            Ok(()),
            false,
        )
        .await;

        dbg!("Test RSA-SHA256 simple/relaxed with fixed body length (strict)");
        let pk_rsa = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
        ))
        .unwrap();
        verify_with_opts(
            &resolver,
            &caches,
            DkimSigner::from_key(pk_rsa)
                .domain("example.com")
                .selector("default")
                .headers(["From", "To", "Subject"])
                .header_canonicalization(Canonicalization::Simple)
                .body_length(true)
                .sign(message.as_bytes())
                .unwrap(),
            &(message.to_string() + "\r\n----- Mailing list"),
            Err(super::Error::Dkim(crate::dkim::DkimError::BodyLengthTag)),
            true,
        )
        .await;

        dbg!("Test ED25519-SHA256 without From in h= and a forged From");
        let pk_ed_unsigned_from = Ed25519Key::from_seed_and_public_key(
            &base64::LENIENT.decode(ED25519_PRIVATE_KEY).unwrap(),
            &base64::LENIENT
                .decode(ED25519_PUBLIC_KEY.rsplit_once("p=").unwrap().1)
                .unwrap(),
        )
        .unwrap();
        verify(
            &resolver,
            &caches,
            DkimSigner::from_key(pk_ed_unsigned_from)
                .domain("example.com")
                .selector("ed")
                .headers(["Subject"])
                .sign(message.as_bytes())
                .unwrap(),
            &message.replace("From: bill@", "From: ceo@"),
            Err(super::Error::Dkim(crate::dkim::DkimError::FromNotSigned)),
        )
        .await;

        let message_whitespace = concat!(
            "From: bill@example.com\r\n",
            "To: jdoe@example.com\r\n",
            "Subject: TPS Report\r\n",
            "\r\n",
            "I'm going to need    those TPS reports ASAP.   \r\n",
            "So,  if you could do that,  that'd be great.  \r\n"
        );

        dbg!("Test RSA-SHA256 relaxed/simple (mismatched header/body canonicalization)");
        let pk_rsa = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
        ))
        .unwrap();
        verify(
            &resolver,
            &caches,
            DkimSigner::from_key(pk_rsa)
                .domain("example.com")
                .selector("default")
                .headers(["From", "To", "Subject"])
                .header_canonicalization(Canonicalization::Relaxed)
                .body_canonicalization(Canonicalization::Simple)
                .sign(message_whitespace.as_bytes())
                .unwrap(),
            message_whitespace,
            Ok(()),
        )
        .await;

        dbg!("Test RSA-SHA256 simple/relaxed (mismatched header/body canonicalization)");
        let pk_rsa = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
        ))
        .unwrap();
        verify(
            &resolver,
            &caches,
            DkimSigner::from_key(pk_rsa)
                .domain("example.com")
                .selector("default")
                .headers(["From", "To", "Subject"])
                .header_canonicalization(Canonicalization::Simple)
                .body_canonicalization(Canonicalization::Relaxed)
                .sign(message_whitespace.as_bytes())
                .unwrap(),
            message_whitespace,
            Ok(()),
        )
        .await;

        dbg!("Test AUID not matching domains");
        let pk_rsa = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
        ))
        .unwrap();
        verify(
            &resolver,
            &caches,
            DkimSigner::from_key(pk_rsa)
                .domain("example.com")
                .selector("default")
                .headers(["From", "To", "Subject"])
                .identity("@wrongdomain.com")
                .sign(message.as_bytes())
                .unwrap(),
            message,
            Err(super::Error::Dkim(crate::dkim::DkimError::AuidMismatch)),
        )
        .await;

        dbg!("Test expired signature and reporting");
        let pk_rsa = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
        ))
        .unwrap();
        let r = verify(
            &resolver,
            &caches,
            DkimSigner::from_key(pk_rsa)
                .domain("example.com")
                .selector("default")
                .headers(["From", "To", "Subject"])
                .expiration(std::time::Duration::from_secs(12345))
                .reporting(true)
                .sign_stream(HeaderIterator::new(message.as_bytes()), 12345)
                .unwrap(),
            message,
            Err(super::Error::Dkim(crate::dkim::DkimError::SignatureExpired)),
        )
        .await
        .pop()
        .unwrap()
        .report;
        assert_eq!(r.as_deref(), Some("dkim-failures@example.com"));

        dbg!("Verify ATPS (failure)");
        let pk_rsa = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
        ))
        .unwrap();
        verify(
            &resolver,
            &caches,
            DkimSigner::from_key(pk_rsa)
                .domain("example.com")
                .selector("default")
                .headers(["From", "To", "Subject"])
                .atps("example.com")
                .atps_hash(HashAlgorithm::Sha256)
                .sign_stream(HeaderIterator::new(message.as_bytes()), 12345)
                .unwrap(),
            message,
            Err(super::Error::Dns(crate::DnsError::RecordNotFound(
                crate::dns::DNS_RCODE_NXDOMAIN,
            ))),
        )
        .await;

        dbg!("Verify ATPS (success)");
        let pk_rsa = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
        ))
        .unwrap();
        caches.txt_add(
            "UN42N5XOV642KXRXRQIYANHCOUPGQL5LT4WTBKYT2IJFLBWODFDQ._atps.example.com.".to_string(),
            AtpsRecord::parse(b"v=ATPS1;").unwrap(),
            Instant::now() + Duration::new(3600, 0),
        );
        verify(
            &resolver,
            &caches,
            DkimSigner::from_key(pk_rsa)
                .domain("example.com")
                .selector("default")
                .headers(["From", "To", "Subject"])
                .atps("example.com")
                .atps_hash(HashAlgorithm::Sha256)
                .sign_stream(HeaderIterator::new(message.as_bytes()), 12345)
                .unwrap(),
            message,
            Ok(()),
        )
        .await;

        dbg!("Verify ATPS (success - no hash)");
        let pk_rsa = RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
        ))
        .unwrap();
        caches.txt_add(
            "example.com._atps.example.com.".to_string(),
            AtpsRecord::parse(b"v=ATPS1;").unwrap(),
            Instant::now() + Duration::new(3600, 0),
        );
        verify(
            &resolver,
            &caches,
            DkimSigner::from_key(pk_rsa)
                .domain("example.com")
                .selector("default")
                .headers(["From", "To", "Subject"])
                .atps("example.com")
                .sign_stream(HeaderIterator::new(message.as_bytes()), 12345)
                .unwrap(),
            message,
            Ok(()),
        )
        .await;
    }

    fn load_rsa_key() -> RsaKey<Sha256> {
        RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from_pem_slice(RSA_PRIVATE_KEY.as_bytes()).unwrap(),
        ))
        .unwrap()
    }

    fn load_ed25519_key() -> Ed25519Key {
        Ed25519Key::from_seed_and_public_key(
            &base64::LENIENT.decode(ED25519_PRIVATE_KEY).unwrap(),
            &base64::LENIENT
                .decode(ED25519_PUBLIC_KEY.rsplit_once("p=").unwrap().1)
                .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn dkim_sign_with_body_hash_matches_sign() {
        let message = concat!(
            "From: hello@stalw.art\r\n",
            "To: dkim@stalw.art\r\n",
            "Subject: Testing  DKIM!\r\n\r\n",
            "Here goes  the test \r\n",
            "\r\n\r\n"
        )
        .as_bytes();

        for cb in [Canonicalization::Relaxed, Canonicalization::Simple] {
            for body_length in [false, true] {
                let rsa = DkimSigner::from_key(load_rsa_key())
                    .domain("stalw.art")
                    .selector("default")
                    .headers(["From", "To", "Subject"])
                    .body_canonicalization(cb)
                    .body_length(body_length)
                    .expiration(Duration::from_secs(60));
                let ed = DkimSigner::from_key(load_ed25519_key())
                    .domain("stalw.art")
                    .selector("ed")
                    .headers(["From", "To", "Subject"])
                    .body_canonicalization(cb)
                    .body_length(body_length);

                let body_hash = rsa.compute_body_hash(message);
                assert_eq!(body_hash, ed.compute_body_hash(message));
                let other_cb = match cb {
                    Canonicalization::Relaxed => Canonicalization::Simple,
                    Canonicalization::Simple => Canonicalization::Relaxed,
                };
                let other_hash = DkimSigner::from_key(load_ed25519_key())
                    .domain("stalw.art")
                    .selector("ed")
                    .headers(["From"])
                    .body_canonicalization(other_cb)
                    .compute_body_hash(message);
                assert_ne!(body_hash.as_bytes(), other_hash.as_bytes());

                for signer_hash in [&body_hash, &other_hash] {
                    for (sign, prehashed) in [
                        (
                            rsa.sign_stream(HeaderIterator::new(message), 311923920),
                            rsa.sign_stream_inner(
                                HeaderIterator::new(message),
                                || Some(signer_hash),
                                311923920,
                            ),
                        ),
                        (
                            ed.sign_stream(HeaderIterator::new(message), 311923920),
                            ed.sign_stream_inner(
                                HeaderIterator::new(message),
                                || Some(signer_hash),
                                311923920,
                            ),
                        ),
                    ] {
                        let sign = sign.unwrap();
                        assert_eq!(sign.bh, body_hash.as_bytes(), "{cb:?} l={body_length}");
                        assert_eq!(
                            sign.to_string(),
                            prehashed.unwrap().to_string(),
                            "{cb:?} l={body_length}"
                        );
                    }
                }
            }
        }
    }

    // Chunks signed with a body hash give what the whole message gives, whatever body hash is passed.
    #[test]
    fn dkim_sign_chained_with_body_hash_matches_whole_message() {
        const NOW: u64 = 311923920;
        let header = "Received: from a.example by b.example\r\n";

        for (message, cb, body_length) in [
            "From: hello@stalw.art\r\nSubject: Test\r\n\r\nHere goes  the test \r\n\r\n",
            "From: hello@stalw.art\r\n",
            "\r\nHere goes  the test \r\n",
            "not a header",
        ]
        .into_iter()
        .flat_map(|message| {
            [Canonicalization::Relaxed, Canonicalization::Simple]
                .into_iter()
                .flat_map(move |cb| [false, true].map(|body_length| (message, cb, body_length)))
        }) {
            let signer = |cb| {
                DkimSigner::from_key(load_ed25519_key())
                    .domain("stalw.art")
                    .selector("ed")
                    .headers(["Received", "From", "Subject"])
                    .body_canonicalization(cb)
                    .body_length(body_length)
            };
            let other_cb = match cb {
                Canonicalization::Relaxed => Canonicalization::Simple,
                Canonicalization::Simple => Canonicalization::Relaxed,
            };
            let ed = signer(cb);
            let whole = [header, message].concat();
            let (start, end) = message.split_at(message.len() - 1);
            let plain = ed.sign_stream(HeaderIterator::new(whole.as_bytes()), NOW);
            let plain = plain.unwrap();

            for (body_hash, is_ignored_or_own) in [
                (ed.compute_body_hash(message.as_bytes()), true),
                (signer(other_cb).compute_body_hash(message.as_bytes()), true),
                (ed.compute_body_hash(b"\r\nanother body\r\n"), false),
            ] {
                let what = format!("{message:?} {cb:?} l={body_length} {body_hash:?}");
                let by_message = ed.sign_stream_inner(
                    HeaderIterator::new(whole.as_bytes()),
                    || Some(&body_hash),
                    NOW,
                );
                let by_message = by_message.unwrap();
                assert_eq!(by_message == plain, is_ignored_or_own, "{what}");

                for (chunks, expected) in [
                    (&[header, message][..], &by_message),
                    (&["", header, "", message, ""], &by_message),
                    (&[&header[..9], &header[9..], message], &plain),
                    (&[header, start, end], &plain),
                ] {
                    let mut signature = ed
                        .sign_chained_with_body_hash(
                            chunks.iter().map(|c| c.as_bytes()),
                            &body_hash,
                        )
                        .unwrap();
                    signature.t = NOW;
                    signature.b.clone_from(&expected.b);
                    assert_eq!(&signature, expected, "{chunks:?} {what}");
                }
            }
        }
    }

    // A message signed in one to five chunks verifies like the message in one piece.
    #[tokio::test]
    async fn dkim_sign_chained_in_any_chunks_verifies() {
        let message = concat!(
            "Received: from a.example by b.example\r\n",
            "From: hello@example.com\r\n",
            "Subject: Test\r\n",
            " folded\r\n",
            "\r\n",
            "Here goes  the test \r\n",
            "\r\n",
            "with lines\r\n\r\n",
        );
        let resolver = MessageAuthenticator::new_system_conf().unwrap();
        let caches = DummyCaches::new().with_txt(
            "ed._domainkey.example.com.".to_string(),
            DomainKey::parse(ED25519_PUBLIC_KEY.as_bytes()).unwrap(),
            Instant::now() + Duration::new(3600, 0),
        );
        let [received, from, subject, folded, blank, body, end] = [
            "Received", "From", "Subject", " folded", "\r\nHere", "Here", "with",
        ]
        .map(|part| message.find(part).unwrap());

        for body_length in [false, true] {
            let ed = DkimSigner::from_key(load_ed25519_key())
                .domain("example.com")
                .selector("ed")
                .headers(["Received", "From", "Subject"])
                .body_length(body_length);
            for cuts in [
                vec![],
                vec![from],
                vec![from, from],
                vec![received, from, subject],
                vec![from, subject, blank, body],
                vec![from + 2, subject + 9],
                vec![folded],
                vec![folded, blank + 1, body],
                vec![blank, body, body, end],
                vec![from, end],
                vec![from, message.len()],
            ] {
                let mut rest = message;
                let mut chunks = Vec::with_capacity(cuts.len() + 1);
                for cut in cuts.iter().rev() {
                    let (head, chunk) = rest.split_at(*cut);
                    chunks.push(chunk.as_bytes());
                    rest = head;
                }
                chunks.push(rest.as_bytes());
                chunks.reverse();

                let signature = ed.sign_chained(chunks.iter().copied()).unwrap();
                assert_eq!(signature.h, ["Subject", "From", "Received"], "{chunks:?}");
                let strict = !body_length;
                verify_with_opts(&resolver, &caches, signature, message, Ok(()), strict).await;
            }
        }
    }

    #[tokio::test]
    async fn dkim_dual_sign_with_shared_body_hash_verifies() {
        let message = concat!(
            "From: bill@example.com\r\n",
            "To: jdoe@example.com\r\n",
            "Subject: TPS Report\r\n",
            "\r\n",
            "I'm going to need those TPS reports ASAP. ",
            "So, if you could do that, that'd be great.\r\n"
        );
        let resolver = MessageAuthenticator::new_system_conf().unwrap();
        let caches = DummyCaches::new()
            .with_txt(
                "default._domainkey.example.com.".to_string(),
                DomainKey::parse(RSA_PUBLIC_KEY.as_bytes()).unwrap(),
                Instant::now() + Duration::new(3600, 0),
            )
            .with_txt(
                "ed._domainkey.example.com.".to_string(),
                DomainKey::parse(ED25519_PUBLIC_KEY.as_bytes()).unwrap(),
                Instant::now() + Duration::new(3600, 0),
            );

        let rsa = DkimSigner::from_key(load_rsa_key())
            .domain("example.com")
            .selector("default")
            .headers(["From", "To", "Subject"]);
        let ed = DkimSigner::from_key(load_ed25519_key())
            .domain("example.com")
            .selector("ed")
            .headers(["From", "To", "Subject"]);

        let body_hash = rsa.compute_body_hash(message.as_bytes());
        for signature in [
            rsa.sign_with_body_hash(message.as_bytes(), &body_hash)
                .unwrap(),
            ed.sign_with_body_hash(message.as_bytes(), &body_hash)
                .unwrap(),
        ] {
            verify(&resolver, &caches, signature, message, Ok(())).await;
        }

        // A body hash that does not match the message fails verification.
        let wrong_hash = rsa.compute_body_hash(b"\r\nanother body\r\n");
        verify(
            &resolver,
            &caches,
            rsa.sign_with_body_hash(message.as_bytes(), &wrong_hash)
                .unwrap(),
            message,
            Err(super::Error::Dkim(crate::dkim::DkimError::BodyHashMismatch)),
        )
        .await;
    }

    pub(crate) async fn verify_with_opts<'x>(
        resolver: &MessageAuthenticator,
        caches: &DummyCaches,
        signature: Signature,
        message_: &'x str,
        expect: Result<(), super::Error>,
        strict: bool,
    ) -> Vec<DkimOutput<'x>> {
        let mut raw_message = Vec::with_capacity(message_.len() + 100);
        signature.write(&mut raw_message, true);
        raw_message.extend_from_slice(message_.as_bytes());

        let message = AuthenticatedMessage::parse_with_opts(&raw_message, None, strict).unwrap();
        assert_eq!(
            message,
            AuthenticatedMessage::from_parsed(
                &MessageParser::new().parse(&raw_message).unwrap(),
                &raw_message,
                strict
            )
        );
        let dkim = resolver.verify_dkim(caches.parameters(&message)).await;

        match (dkim.last().unwrap().result(), &expect) {
            (DkimResult::Pass, Ok(_)) => (),
            (
                DkimResult::Fail(hdr) | DkimResult::PermError(hdr) | DkimResult::Neutral(hdr),
                Err(err),
            ) if hdr == err => (),
            (result, expect) => panic!("Expected {expect:?} but got {result:?}."),
        }

        dkim.into_iter()
            .map(|d| DkimOutput {
                result: d.result,
                signature: None,
                report: d.report,
                is_atps: d.is_atps,
            })
            .collect()
    }

    pub(crate) async fn verify<'x>(
        resolver: &MessageAuthenticator,
        caches: &DummyCaches,
        signature: Signature,
        message_: &'x str,
        expect: Result<(), super::Error>,
    ) -> Vec<DkimOutput<'x>> {
        verify_with_opts(resolver, caches, signature, message_, expect, true).await
    }
}
