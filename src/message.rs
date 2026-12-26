/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

//! Parsed view of an RFC 5322 message for authentication.
//!
//! [`AuthenticatedMessage`] splits a raw message into headers and body,
//! parses the authentication headers it contains (`DKIM-Signature` from
//! RFC 6376, `ARC-Seal`, `ARC-Message-Signature` and
//! `ARC-Authentication-Results` from RFC 8617, `DKIM2-Signature` and
//! `Message-Instance` from draft-ietf-dkim-dkim2-spec). The verifiers on
//! [`MessageAuthenticator`](crate::MessageAuthenticator) take it as input.
//! They compute the body hashes they need once and keep them in it.

#[cfg(feature = "arc")]
use crate::arc;
use crate::{
    Error,
    crypto::HashOutput,
    digests::{BodyHashKey, DigestCache, DigestKey, UnsharedDigests},
    dkim,
    dkim2::{
        self, Dkim2Hash,
        canonicalize::{DigestRefs, Digests, SignedHeaders, body_digests, header_digests},
    },
    headers::{AuthenticatedHeader, Header, HeaderParser},
};
use mail_parser::{AddressList, HeaderForm, HeaderName, Message};
use std::ptr;

const EXPECTED_HEADER_COUNT: usize = 32;
const MAX_DKIM_SIGNATURES: usize = 16;

/// An RFC 5322 message prepared for DKIM, DKIM2, ARC and DMARC verification.
///
/// The message borrows the raw bytes it was parsed from. Parsing records the
/// position of every header, the `From` addresses (used for DMARC, RFC 9989),
/// the number of `Received` headers and the presence of `Date` and
/// `Message-ID`. Authentication headers that fail to parse do not abort
/// parsing: they are recorded in [`errors`](Self::errors) and flagged by
/// [`has_dkim_errors`](Self::has_dkim_errors),
/// [`has_dkim2_errors`](Self::has_dkim2_errors) and `has_arc_errors`.
///
/// # Example
///
/// ```rust,no_run
/// use mail_auth::AuthenticatedMessage;
///
/// let raw = b"From: jdoe@example.org\r\nSubject: Hi\r\n\r\nHello\r\n";
/// let message = AuthenticatedMessage::parse(raw).unwrap();
/// assert_eq!(message.first_from_address(), "jdoe@example.org");
/// assert_eq!(message.raw_body(), b"Hello\r\n");
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthenticatedMessage<'x> {
    pub(crate) headers: Vec<(&'x [u8], &'x [u8])>,
    pub(crate) from: Vec<String>,
    pub(crate) has_invalid_from: bool,
    pub(crate) raw_message: &'x [u8],
    pub(crate) body_offset: u32,
    pub(crate) digests: DigestCache,
    pub(crate) streamed_body: Option<Box<StreamedBody>>,
    pub(crate) dkim_headers: Vec<Header<'x, dkim::Signature>>,
    pub(crate) dkim2_signatures: Vec<Header<'x, dkim2::Signature>>,
    pub(crate) dkim2_instances: Vec<Header<'x, dkim2::MessageInstance>>,
    #[cfg(feature = "arc")]
    pub(crate) ams_headers: Vec<Header<'x, arc::Signature>>,
    #[cfg(feature = "arc")]
    pub(crate) as_headers: Vec<Header<'x, arc::Seal>>,
    #[cfg(feature = "arc")]
    pub(crate) aar_headers: Vec<Header<'x, arc::ArcAuthResults>>,
    pub(crate) received_headers_count: usize,
    pub(crate) date_header_present: bool,
    pub(crate) message_id_header_present: bool,
    pub(crate) errors: Vec<Header<'x, Error>>,
    pub(crate) has_dkim_errors: bool,
    #[cfg(feature = "arc")]
    pub(crate) has_arc_errors: bool,
    pub(crate) has_dkim2_errors: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct StreamedBody {
    pub(crate) len: u64,
    pub(crate) hashes: Vec<(BodyHashKey, HashOutput)>,
    pub(crate) dkim2: Digests,
}

impl StreamedBody {
    pub(crate) fn has_dkim2_digests(&self, wanted: impl IntoIterator<Item = Dkim2Hash>) -> bool {
        wanted
            .into_iter()
            .all(|hash| matches!(self.dkim2.get(hash.index()), Some(Some(_))))
    }

    pub(crate) fn same_as(&self, other: &Self) -> bool {
        self.len == other.len
            && self.dkim2.iter().zip(&other.dkim2).any(|pair| match pair {
                (Some(a), Some(b)) => a.as_ref() == b.as_ref(),
                _ => false,
            })
    }
}

impl<'x> AsRef<AuthenticatedMessage<'x>> for AuthenticatedMessage<'x> {
    fn as_ref(&self) -> &AuthenticatedMessage<'x> {
        self
    }
}

impl<'x> TryFrom<&'x [u8]> for AuthenticatedMessage<'x> {
    type Error = Error;

    fn try_from(value: &'x [u8]) -> Result<Self, Self::Error> {
        AuthenticatedMessage::parse(value).ok_or(Error::Parse)
    }
}

impl<'x> TryFrom<&'x Vec<u8>> for AuthenticatedMessage<'x> {
    type Error = Error;

    fn try_from(value: &'x Vec<u8>) -> Result<Self, Self::Error> {
        AuthenticatedMessage::parse(value).ok_or(Error::Parse)
    }
}

impl<'x> AuthenticatedMessage<'x> {
    /// Parses a raw RFC 5322 message in strict mode.
    ///
    /// Equivalent to [`parse_with_opts(raw_message, None, true)`](Self::parse_with_opts).
    /// Returns `None` when no header could be parsed.
    pub fn parse(raw_message: &'x [u8]) -> Option<Self> {
        Self::parse_with_opts(raw_message, None, true)
    }

    /// Builds an `AuthenticatedMessage` from a message already parsed by
    /// [`mail_parser`], reusing its header offsets instead of parsing again.
    ///
    /// `raw_message` must be the exact bytes `parsed` was parsed from. Only the
    /// headers of the root part are read. `strict` has the same meaning as in
    /// [`parse_with_opts`](Self::parse_with_opts).
    pub fn from_parsed<'y>(parsed: &'y Message<'x>, raw_message: &'x [u8], strict: bool) -> Self {
        let root = parsed.root_part();
        let headers = root.headers();
        let mut message = AuthenticatedMessage {
            raw_message,
            body_offset: root.offset_body(),
            headers: Vec::with_capacity(headers.len()),
            ..Default::default()
        };
        let raw_range = |from: u32, to: u32| {
            raw_message
                .get(from as usize..to as usize)
                .unwrap_or_default()
        };

        for header in headers {
            let name = raw_range(
                header.offset_field(),
                header.offset_start().saturating_sub(1),
            );
            let value = raw_range(header.offset_start(), header.offset_end());

            match header.name() {
                HeaderName::From => {
                    message.parse_from(header.value().as_address());
                }
                HeaderName::Date => {
                    message.date_header_present = true;
                }
                HeaderName::Received => {
                    message.received_headers_count += 1;
                }
                HeaderName::MessageId => {
                    message.message_id_header_present = true;
                }
                HeaderName::DkimSignature => {
                    message.parse_dkim(name, value, strict);
                }
                #[cfg(feature = "arc")]
                HeaderName::ArcAuthenticationResults => {
                    message.parse_aar(name, value);
                }
                #[cfg(feature = "arc")]
                HeaderName::ArcSeal => {
                    message.parse_as(name, value);
                }
                #[cfg(feature = "arc")]
                HeaderName::ArcMessageSignature => {
                    message.parse_ams(name, value, strict);
                }
                HeaderName::Dkim2Signature => {
                    message.parse_dkim2_signature(name, value);
                }
                HeaderName::MessageInstance => {
                    message.parse_dkim2_instance(name, value);
                }
                _ => (),
            }

            message.headers.push((name, value))
        }

        message.finalize()
    }

    /// Parses a raw RFC 5322 message.
    ///
    /// `prepend_headers`, when set, holds header lines that are parsed as if
    /// they appeared before the headers of `raw_message` (for example,
    /// headers added by the receiving MTA but not yet written to the message).
    ///
    /// When `strict` is `true`, `DKIM-Signature` and `ARC-Message-Signature`
    /// headers that carry a body length tag (`l=`) are rejected and recorded
    /// as errors ([`DkimError::BodyLengthTag`](crate::dkim::DkimError::BodyLengthTag)
    /// for DKIM, `ArcError::BodyLengthTag` for ARC),
    /// because a length limit lets an attacker append content to a signed
    /// body (RFC 6376 Section 8.2). When `false`, such signatures are kept.
    ///
    /// Returns `None` when no header could be parsed.
    pub fn parse_with_opts(
        raw_message: &'x [u8],
        prepend_headers: Option<&'x [u8]>,
        strict: bool,
    ) -> Option<Self> {
        let mut message = AuthenticatedMessage {
            raw_message,
            headers: Vec::with_capacity(EXPECTED_HEADER_COUNT),
            ..Default::default()
        };

        if let Some(headers) = prepend_headers {
            message.parse_headers(headers, strict);
        }

        let body_offset = message.parse_headers(raw_message, strict);

        if !message.headers.is_empty() {
            if let Some(offset) = body_offset {
                message.body_offset = offset as u32;
            } else {
                message.body_offset = raw_message.len() as u32;
            }
            Some(message.finalize())
        } else {
            None
        }
    }

    pub(crate) fn parse_streamed(
        header_section: &'x [u8],
        prepend_headers: Option<&'x [u8]>,
        strict: bool,
        body: StreamedBody,
    ) -> crate::Result<Self> {
        let mut message = AuthenticatedMessage {
            raw_message: header_section,
            headers: Vec::with_capacity(EXPECTED_HEADER_COUNT),
            ..Default::default()
        };

        if let Some(headers) = prepend_headers {
            message.parse_headers(headers, strict);
        }
        message.parse_headers(header_section, strict);
        if message.headers.is_empty() {
            return Err(Error::Parse);
        }
        message.body_offset = header_section.len() as u32;
        let mut message = message.finalize();
        if !message
            .body_hash_keys()
            .all(|key| body.hashes.iter().any(|(k, _)| *k == key))
        {
            return Err(Error::BodyNotAvailable);
        }
        let named = message
            .dkim2_instances
            .iter()
            .flat_map(|header| &header.header.hashes)
            .filter_map(|hash| hash.name.known());
        if !body.has_dkim2_digests(named) {
            return Err(Error::BodyNotAvailable);
        }
        message.streamed_body = Some(Box::new(body));
        Ok(message)
    }

    /// Returns `true` when the message came from a
    /// [`MessageStream`](crate::stream::MessageStream): its body was hashed
    /// and is not held, so [`raw_body`](Self::raw_body) is empty and
    /// [`raw_message`](Self::raw_message) is the header section.
    pub fn is_streamed(&self) -> bool {
        self.streamed_body.is_some()
    }

    pub(crate) fn body_hash_keys(&self) -> impl Iterator<Item = BodyHashKey> {
        let keys = self
            .dkim_headers
            .iter()
            .map(|header| BodyHashKey::from(&header.header));
        #[cfg(feature = "arc")]
        let keys = {
            let within_limit = self.ams_headers.len() <= arc::MAX_ARC_SETS;
            keys.chain(
                self.ams_headers
                    .iter()
                    .map(|header| BodyHashKey::from(&header.header))
                    .filter(move |key| key.limit == 0 || within_limit),
            )
        };
        keys
    }

    pub(crate) fn body_hash(&self, mut key: BodyHashKey) -> crate::Result<&HashOutput> {
        if let Some(body) = self.streamed_body.as_deref() {
            return body
                .hashes
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, digest)| digest)
                .ok_or(Error::BodyNotAvailable);
        }

        let body = self.raw_body();
        if key.limit >= body.len() as u64 {
            key.limit = 0;
        }
        Ok(self.digests.get_or_compute(key, || {
            key.algorithm
                .hash(key.canonicalization.canonical_body(body, key.limit))
        }))
    }

    pub(crate) fn dkim2_digests<'y>(
        &'y self,
        wanted: [bool; Dkim2Hash::COUNT],
        unshared: Option<&'y mut UnsharedDigests>,
    ) -> crate::Result<(DigestRefs<'y>, DigestRefs<'y>)> {
        let (headers, body) = unshared
            .map(|unshared| (&mut unshared.headers, &mut unshared.body))
            .unzip();
        let body = self.dkim2_body_digests(wanted, body)?;
        let headers = self
            .digests
            .dkim2(wanted, headers, DigestKey::Dkim2Headers, |missing| {
                header_digests(&SignedHeaders::new(&self.headers), missing)
            });
        Ok((headers, body))
    }

    pub(crate) fn dkim2_body_digests<'y>(
        &'y self,
        wanted: [bool; Dkim2Hash::COUNT],
        unshared: Option<&'y mut Digests>,
    ) -> crate::Result<DigestRefs<'y>> {
        let Some(body) = self.streamed_body.as_deref() else {
            return Ok(self
                .digests
                .dkim2(wanted, unshared, DigestKey::dkim2_body, |missing| {
                    body_digests(self.raw_body(), missing)
                }));
        };
        let mut digests = [None; Dkim2Hash::COUNT];
        for ((digest, streamed), wanted) in digests.iter_mut().zip(&body.dkim2).zip(wanted) {
            if wanted {
                *digest = Some(streamed.as_ref().ok_or(Error::BodyNotAvailable)?.as_ref());
            }
        }
        Ok(digests)
    }

    pub(crate) fn reuse_dkim2_body_digests(&self, other: &AuthenticatedMessage<'_>) {
        if ptr::eq(self.raw_body(), other.raw_body()) {
            self.digests.copy_dkim2_bodies(&other.digests);
        }
    }

    fn parse_headers(&mut self, headers: &'x [u8], strict: bool) -> Option<usize> {
        let mut headers = HeaderParser::new(headers);

        for (header, value) in &mut headers {
            let name = match header {
                AuthenticatedHeader::Ds(name) => {
                    self.parse_dkim(name, value, strict);
                    name
                }
                AuthenticatedHeader::D2s(name) => {
                    self.parse_dkim2_signature(name, value);
                    name
                }
                AuthenticatedHeader::D2i(name) => {
                    self.parse_dkim2_instance(name, value);
                    name
                }
                #[cfg(feature = "arc")]
                AuthenticatedHeader::Aar(name) => {
                    self.parse_aar(name, value);
                    name
                }
                #[cfg(feature = "arc")]
                AuthenticatedHeader::Ams(name) => {
                    self.parse_ams(name, value, strict);
                    name
                }
                #[cfg(feature = "arc")]
                AuthenticatedHeader::As(name) => {
                    self.parse_as(name, value);
                    name
                }
                AuthenticatedHeader::From(name) => {
                    self.parse_from(HeaderForm::Addresses.parse(value).value().as_address());
                    name
                }
                AuthenticatedHeader::Other(name) => name,
            };

            self.headers.push((name, value));
        }

        self.received_headers_count += headers.num_received;
        self.message_id_header_present |= headers.has_message_id;
        self.date_header_present |= headers.has_date;

        headers.body_offset()
    }

    fn parse_dkim(&mut self, name: &'x [u8], value: &'x [u8], strict: bool) {
        if self.dkim_headers.len() >= MAX_DKIM_SIGNATURES {
            return;
        }
        match dkim::Signature::parse(value) {
            Ok(signature) if signature.l == 0 || !strict => {
                self.dkim_headers.push(Header::new(name, value, signature));
            }
            Ok(_) => {
                self.push_dkim_error(name, value, Error::Dkim(dkim::DkimError::BodyLengthTag));
            }
            Err(err) => self.push_dkim_error(name, value, err),
        }
    }

    fn parse_dkim2_signature(&mut self, name: &'x [u8], value: &'x [u8]) {
        match dkim2::Signature::parse(value) {
            Ok(signature) => self
                .dkim2_signatures
                .push(Header::new(name, value, signature)),
            Err(err) => self.push_dkim2_error(name, value, err),
        }
    }

    fn parse_dkim2_instance(&mut self, name: &'x [u8], value: &'x [u8]) {
        match dkim2::MessageInstance::parse(value) {
            Ok(instance) => self
                .dkim2_instances
                .push(Header::new(name, value, instance)),
            Err(err) => self.push_dkim2_error(name, value, err),
        }
    }

    #[cfg(feature = "arc")]
    fn parse_aar(&mut self, name: &'x [u8], value: &'x [u8]) {
        match arc::ArcAuthResults::parse(value) {
            Ok(results) => self.aar_headers.push(Header::new(name, value, results)),
            Err(err) => self.push_arc_error(name, value, err),
        }
    }

    #[cfg(feature = "arc")]
    fn parse_ams(&mut self, name: &'x [u8], value: &'x [u8], strict: bool) {
        match arc::Signature::parse(value) {
            Ok(signature) if signature.l == 0 || !strict => {
                self.ams_headers.push(Header::new(name, value, signature));
            }
            Ok(_) => {
                self.push_arc_error(name, value, Error::Arc(arc::ArcError::BodyLengthTag));
            }
            Err(err) => self.push_arc_error(name, value, err),
        }
    }

    #[cfg(feature = "arc")]
    fn parse_as(&mut self, name: &'x [u8], value: &'x [u8]) {
        match arc::Seal::parse(value) {
            Ok(seal) => self.as_headers.push(Header::new(name, value, seal)),
            Err(err) => self.push_arc_error(name, value, err),
        }
    }

    fn push_dkim_error(&mut self, name: &'x [u8], value: &'x [u8], err: Error) {
        self.has_dkim_errors = true;
        self.errors.push(Header::new(name, value, err));
    }

    fn push_dkim2_error(&mut self, name: &'x [u8], value: &'x [u8], err: Error) {
        self.has_dkim2_errors = true;
        self.errors.push(Header::new(name, value, err));
    }

    #[cfg(feature = "arc")]
    fn push_arc_error(&mut self, name: &'x [u8], value: &'x [u8], err: Error) {
        self.has_arc_errors = true;
        self.errors.push(Header::new(name, value, err));
    }

    fn parse_from(&mut self, addresses: Option<AddressList<'_>>) {
        if let Some(addresses) = addresses {
            for mailbox in addresses.mailboxes() {
                match (mailbox.address(), mailbox.name()) {
                    (Some(address), _) => self.from.push(address.to_lowercase()),
                    (None, None) => self.has_invalid_from = true,
                    (None, Some(_)) => {}
                }
            }
        }
    }

    fn finalize(mut self) -> Self {
        #[cfg(feature = "arc")]
        if !self.as_headers.is_empty() && !self.has_arc_errors {
            self.as_headers.sort_unstable_by_key(|h| h.header.i);
            self.ams_headers.sort_unstable_by_key(|h| h.header.i);
            self.aar_headers.sort_unstable_by_key(|h| h.header.i);
        }

        self.dkim2_signatures.sort_unstable_by_key(|h| h.header.i);
        self.dkim2_instances.sort_unstable_by_key(|h| h.header.m);

        self
    }

    /// Returns the number of `Received` headers in the message.
    pub fn received_headers_count(&self) -> usize {
        self.received_headers_count
    }

    /// Returns `true` if the message has a `Message-ID` header.
    pub fn has_message_id_header(&self) -> bool {
        self.message_id_header_present
    }

    /// Returns `true` if the message has a `Date` header.
    pub fn has_date_header(&self) -> bool {
        self.date_header_present
    }

    /// Returns the raw message bytes, headers and body.
    pub fn raw_message(&self) -> &[u8] {
        self.raw_message
    }

    /// Returns the raw header section of the message, including the blank
    /// line that separates it from the body when one is present. Prepended
    /// headers are not included.
    pub fn raw_headers(&self) -> &[u8] {
        self.raw_message
            .get(..self.body_offset as usize)
            .unwrap_or_default()
    }

    /// Returns every header as a `(name, value)` pair of raw bytes, in message
    /// order. Prepended headers come first. The name excludes the colon; the
    /// value keeps its folding and the trailing line ending.
    pub fn headers(&self) -> &[(&'x [u8], &'x [u8])] {
        &self.headers
    }

    /// Returns the raw message body. Empty when the message has no body.
    pub fn raw_body(&self) -> &[u8] {
        self.raw_message
            .get(self.body_offset as usize..)
            .unwrap_or_default()
    }

    /// Returns the byte offset of the body within
    /// [`raw_message`](Self::raw_message).
    pub fn body_offset(&self) -> usize {
        self.body_offset as usize
    }

    /// Returns the lowercased addresses found in the `From` header, including
    /// the members of address groups.
    pub fn from_addresses(&self) -> &[String] {
        &self.from
    }

    /// Returns the first `From` address, or an empty string if there is none.
    /// This is the author address used for DMARC (RFC 9989).
    pub fn first_from_address(&self) -> &str {
        self.from.first().map_or("", |f| f.as_str())
    }

    /// Returns the `DKIM-Signature` headers (RFC 6376) that parsed
    /// successfully, in message order.
    ///
    /// Only the first 16 signatures that parse are kept; later
    /// `DKIM-Signature` headers are ignored, as RFC 6376, Section 6.1 allows
    /// to limit denial-of-service attacks.
    pub fn dkim_signatures(&self) -> &[Header<'x, dkim::Signature>] {
        &self.dkim_headers
    }

    /// Returns the `DKIM2-Signature` headers that parsed successfully, sorted
    /// by signature sequence number (`i=` tag).
    pub fn dkim2_signatures(&self) -> &[Header<'x, dkim2::Signature>] {
        &self.dkim2_signatures
    }

    /// Returns the `Message-Instance` headers that parsed successfully,
    /// sorted by revision number (`m=` tag).
    pub fn dkim2_instances(&self) -> &[Header<'x, dkim2::MessageInstance>] {
        &self.dkim2_instances
    }

    /// Returns the `ARC-Message-Signature` headers that parsed successfully
    /// (feature `arc`). They are sorted by instance number (`i=` tag) unless
    /// an ARC header failed to parse.
    #[cfg(feature = "arc")]
    pub fn arc_message_signatures(&self) -> &[Header<'x, arc::Signature>] {
        &self.ams_headers
    }

    /// Returns the `ARC-Seal` headers that parsed successfully (feature
    /// `arc`), sorted like [`arc_message_signatures`](Self::arc_message_signatures).
    #[cfg(feature = "arc")]
    pub fn arc_seals(&self) -> &[Header<'x, arc::Seal>] {
        &self.as_headers
    }

    /// Returns the `ARC-Authentication-Results` headers that parsed
    /// successfully (feature `arc`), sorted like
    /// [`arc_message_signatures`](Self::arc_message_signatures).
    #[cfg(feature = "arc")]
    pub fn arc_authentication_results(&self) -> &[Header<'x, arc::ArcAuthResults>] {
        &self.aar_headers
    }

    /// Returns the authentication headers that could not be parsed or were
    /// rejected, each paired with the reason.
    pub fn errors(&self) -> &[Header<'x, Error>] {
        &self.errors
    }

    /// Returns `true` if a `DKIM-Signature` header failed to parse or was
    /// rejected (including by
    /// [`retain_dkim_signatures`](Self::retain_dkim_signatures)).
    pub fn has_dkim_errors(&self) -> bool {
        self.has_dkim_errors
    }

    /// Returns `true` if a `DKIM2-Signature` or `Message-Instance` header
    /// failed to parse.
    pub fn has_dkim2_errors(&self) -> bool {
        self.has_dkim2_errors
    }

    /// Returns `true` if an ARC header failed to parse or was rejected. The
    /// ARC verifier reports a broken chain in that case.
    #[cfg(feature = "arc")]
    pub fn has_arc_errors(&self) -> bool {
        self.has_arc_errors
    }

    /// Keeps only the DKIM signatures accepted by `accept`.
    ///
    /// `accept` is called once for every parsed `DKIM-Signature`. Signatures
    /// for which it returns `Err` are removed from
    /// [`dkim_signatures`](Self::dkim_signatures); the error is added to
    /// [`errors`](Self::errors) as [`Error::Dkim`] and
    /// [`has_dkim_errors`](Self::has_dkim_errors) becomes `true`, so
    /// `verify_dkim` reports each rejected signature as `neutral` with that
    /// error. Use it to apply a local policy, such as rejecting RSA keys
    /// shorter than 1024 bits, before verification.
    pub fn retain_dkim_signatures(
        &mut self,
        mut accept: impl FnMut(&dkim::Signature) -> Result<(), dkim::DkimError>,
    ) {
        let errors = &mut self.errors;
        let mut rejected = false;
        self.dkim_headers
            .retain(|header| match accept(&header.header) {
                Ok(()) => true,
                Err(err) => {
                    errors.push(Header::new(header.name, header.value, Error::Dkim(err)));
                    rejected = true;
                    false
                }
            });
        self.has_dkim_errors |= rejected;
    }
}

#[cfg(test)]
mod test {
    use super::{AuthenticatedMessage, MAX_DKIM_SIGNATURES};
    #[cfg(feature = "arc")]
    use crate::{
        DkimResult, MessageAuthenticator,
        arc::{ArcError, MAX_ARC_SETS},
        dns::cache::test::DummyCaches,
    };
    use crate::{
        Error,
        crypto::HashAlgorithm,
        digests::{BodyHashKey, DigestCache, UnsharedDigests},
        dkim::Canonicalization,
        dkim2::{
            Dkim2Hash,
            canonicalize::{Digests, SignedHeaders, body_digests, header_digests},
        },
        stream::MessageStream,
    };
    #[cfg(feature = "arc")]
    use mail_parser::MessageParser;
    use std::{
        panic::{RefUnwindSafe, UnwindSafe},
        thread,
    };

    // Only the first MAX_DKIM_SIGNATURES DKIM-Signature headers are parsed and verified.
    #[test]
    fn dkim_signature_count_limit() {
        let mut raw = String::new();
        for i in 0..MAX_DKIM_SIGNATURES + 4 {
            raw.push_str(&format!(
                "DKIM-Signature: v=1; a=ed25519-sha256; d=example{i}.org; s=sel; h=from; bh=MTIz; b=dzdV\r\n"
            ));
        }
        raw.push_str("From: jdoe@example.org\r\n\r\nHello\r\n");
        let message = AuthenticatedMessage::parse(raw.as_bytes()).unwrap();
        let signatures = message.dkim_signatures();
        assert_eq!(signatures.len(), MAX_DKIM_SIGNATURES);
        assert_eq!(signatures[0].header.d, "example0.org");
        assert_eq!(
            signatures[MAX_DKIM_SIGNATURES - 1].header.d,
            format!("example{}.org", MAX_DKIM_SIGNATURES - 1)
        );
        assert!(!message.has_dkim_errors());
    }

    #[cfg(feature = "arc")]
    fn arc_chain(sets: usize) -> String {
        let mut raw = String::new();
        for i in 1..=sets {
            let instance = i.min(MAX_ARC_SETS);
            let cv = if i == 1 { "none" } else { "pass" };
            raw.push_str(&format!(
                "ARC-Seal: i={instance}; a=rsa-sha256; d=example.org; s=sel; cv={cv}; b=dzdV\r\n\
                 ARC-Message-Signature: i={instance}; a=rsa-sha256; c=simple/simple; d=example.org; s=sel; h=from; l={i}; bh=MTIz; b=dzdV\r\n\
                 ARC-Authentication-Results: i={instance}; mx.example.org; spf=pass\r\n"
            ));
        }
        raw.push_str("From: jdoe@example.org\r\n\r\n");
        raw.push_str(&"Hello\r\n".repeat(200));
        raw
    }

    // Only the newest set is hashed, or up to MAX_ARC_SETS when streaming; a longer chain is not hashed.
    #[cfg(feature = "arc")]
    #[tokio::test]
    async fn arc_body_hash_count_limit() {
        let resolver = MessageAuthenticator::new_system_conf().unwrap();
        for (sets, hashes, streamed_hashes, expected) in [
            (
                MAX_ARC_SETS,
                1,
                MAX_ARC_SETS,
                DkimResult::Neutral(Error::Arc(ArcError::BodyHashMismatch)),
            ),
            (
                MAX_ARC_SETS + 1,
                0,
                0,
                DkimResult::Fail(Error::Arc(ArcError::ChainTooLong)),
            ),
            (
                MAX_ARC_SETS * 10,
                0,
                0,
                DkimResult::Fail(Error::Arc(ArcError::ChainTooLong)),
            ),
        ] {
            let raw = arc_chain(sets);
            let parsed = MessageParser::new().parse(&raw).unwrap();
            let mut stream = MessageStream::new().strict(false);
            stream.write(raw.as_bytes());
            let streamed = stream.finish().unwrap();
            for message in [
                AuthenticatedMessage::parse_with_opts(raw.as_bytes(), None, false).unwrap(),
                AuthenticatedMessage::from_parsed(&parsed, raw.as_bytes(), false),
                streamed.message(),
            ] {
                assert!(!message.has_arc_errors());
                assert_eq!(message.arc_message_signatures().len(), sets);
                assert_eq!(message.digests.len(), 0);
                let caches = DummyCaches::new();
                let output = resolver.verify_arc(caches.parameters(&message)).await;
                assert_eq!(output.result(), &expected);
                match message.streamed_body.as_deref() {
                    Some(body) => assert_eq!(body.hashes.len(), streamed_hashes),
                    None => assert_eq!(message.digests.len(), hashes),
                }
            }
        }
    }

    // An unparsable ARC header behind too many sets is still the reported error.
    #[cfg(feature = "arc")]
    #[tokio::test]
    async fn arc_error_after_too_many_sets() {
        let resolver = MessageAuthenticator::new_system_conf().unwrap();
        let raw = format!(
            "{}{}",
            arc_chain(MAX_ARC_SETS + 1).split_once("From:").unwrap().0,
            "ARC-Message-Signature: i=51; a=rsa-sha256; d=example.org; s=sel; h=from; bh=MTIz; b=dzdV\r\n\
             From: jdoe@example.org\r\n\r\nHello\r\n"
        );
        let message = AuthenticatedMessage::parse_with_opts(raw.as_bytes(), None, false).unwrap();
        let caches = DummyCaches::new();
        let output = resolver.verify_arc(caches.parameters(&message)).await;
        assert_eq!(
            output.result(),
            &DkimResult::Neutral(Error::Arc(ArcError::InvalidInstance(51)))
        );
    }

    // DKIM signatures and full-body ARC hashes are wanted whatever the number of ARC sets.
    #[cfg(feature = "arc")]
    #[test]
    fn arc_limit_keeps_other_body_hashes() {
        let raw = format!(
            "{}{}",
            arc_chain(MAX_ARC_SETS + 1).split_once("From:").unwrap().0,
            "ARC-Message-Signature: i=50; a=rsa-sha256; c=relaxed/relaxed; d=example.org; s=sel; h=from; bh=MTIz; b=dzdV\r\n\
             DKIM-Signature: v=1; a=ed25519-sha256; c=simple/simple; d=example.org; s=sel; h=from; l=3; bh=MTIz; b=dzdV\r\n\
             DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.org; s=sel; h=from; l=3; bh=MTIz; b=dzdV\r\n\
             From: jdoe@example.org\r\n\r\nHello\r\n"
        );
        let message = AuthenticatedMessage::parse_with_opts(raw.as_bytes(), None, false).unwrap();
        assert_eq!(message.dkim_signatures().len(), 2);
        let lengths: Vec<_> = message
            .body_hash_keys()
            .map(|key| (key.canonicalization, key.limit))
            .collect();
        assert_eq!(
            lengths,
            [
                (Canonicalization::Simple, 3),
                (Canonicalization::Relaxed, 3),
                (Canonicalization::Relaxed, 0),
            ]
        );
    }

    // Cached digests equal direct ones, in any order and for limits around the body length.
    #[test]
    fn body_hash_matches_direct_hash() {
        let raw = b"From: jdoe@example.org\r\n\r\nHello  world \r\n\r\nbye\r\n\r\n\r\n";
        let message = AuthenticatedMessage::parse(raw).unwrap();
        let body = message.raw_body();
        for _ in 0..2 {
            for limit in 0..body.len() as u64 + 3 {
                for canonicalization in [Canonicalization::Relaxed, Canonicalization::Simple] {
                    for algorithm in [
                        HashAlgorithm::Sha1,
                        HashAlgorithm::Sha256,
                        HashAlgorithm::Sha512,
                    ] {
                        let key = BodyHashKey {
                            canonicalization,
                            algorithm,
                            limit,
                        };
                        assert_eq!(
                            message.body_hash(key),
                            Ok(&algorithm.hash(canonicalization.canonical_body(body, limit))),
                            "{key:?}"
                        );
                    }
                }
            }
        }
        assert_eq!(message.digests.len(), body.len() * 6);
        let copy = message.clone();
        assert_eq!(copy.digests.len(), body.len() * 6);
        assert_eq!(copy, AuthenticatedMessage::parse(raw).unwrap());
    }

    // A streamed message has no body to hash: an undeclared key is an error, not the hash of nothing.
    #[test]
    fn undeclared_streamed_body_hash_is_an_error() {
        let raw = b"From: jdoe@example.org\r\n\r\nHello\r\n";
        let mut stream =
            MessageStream::new().also_hash(Canonicalization::Relaxed, HashAlgorithm::Sha256);
        stream.write(raw);
        let streamed = stream.finish().unwrap();
        let message = streamed.message();
        for canonicalization in [Canonicalization::Relaxed, Canonicalization::Simple] {
            for algorithm in [HashAlgorithm::Sha1, HashAlgorithm::Sha256] {
                for limit in [0, 3, 100] {
                    let key = BodyHashKey {
                        canonicalization,
                        algorithm,
                        limit,
                    };
                    let declared = (canonicalization, algorithm, limit)
                        == (Canonicalization::Relaxed, HashAlgorithm::Sha256, 0);
                    let expected = algorithm.hash(canonicalization.canonical_body(b"Hello\r\n", 0));
                    assert_eq!(
                        message.body_hash(key),
                        if declared {
                            Ok(&expected)
                        } else {
                            Err(Error::BodyNotAvailable)
                        },
                        "{key:?}"
                    );
                }
            }
        }
        assert_eq!(message.digests.len(), 0);
    }

    // Concurrent readers get the right digests and leave one entry per key.
    #[test]
    fn digest_cache_is_consistent_across_threads() {
        for _ in 0..50 {
            let cache = DigestCache::default();
            thread::scope(|scope| {
                for offset in 0..4 {
                    let cache = &cache;
                    scope.spawn(move || {
                        for step in 0..8 {
                            let limit = (offset * 3 + step) % 8;
                            let key = BodyHashKey {
                                canonicalization: Canonicalization::Relaxed,
                                algorithm: HashAlgorithm::Sha256,
                                limit,
                            };
                            let digest = || HashAlgorithm::Sha256.hash(&limit.to_be_bytes()[..]);
                            assert_eq!(cache.get_or_compute(key, digest), &digest());
                        }
                    });
                }
            });
            assert_eq!(cache.len(), 8);
        }
    }

    // The digest store keeps the message usable across threads and tasks.
    #[test]
    fn message_is_send_and_sync() {
        fn check<T: Send + Sync + Unpin + UnwindSafe + RefUnwindSafe>() {}
        check::<AuthenticatedMessage<'static>>();
    }

    // DKIM2 digests equal direct ones for every request order, only shared ones are stored, and a
    // DKIM body hash is shared.
    #[test]
    fn dkim2_digests_match_direct_digests() {
        let raw = b"Subject: b\r\nFrom: jdoe@example.org\r\nsubject: a\r\n\r\nHello \r\n\r\n";
        let reference = AuthenticatedMessage::parse(raw).unwrap();
        let all = [true; Dkim2Hash::COUNT];
        let headers = header_digests(&SignedHeaders::new(&reference.headers), all);
        let body = body_digests(reference.raw_body(), all);
        let expected = |digests: &Digests, wanted: [bool; Dkim2Hash::COUNT]| {
            let mut expected = [None, None];
            for ((expected, digest), wanted) in expected.iter_mut().zip(digests).zip(wanted) {
                *expected = digest
                    .as_ref()
                    .filter(|_| wanted)
                    .map(|d| d.as_ref().to_vec());
            }
            expected
        };
        let requests = [[false, false], [true, false], [false, true], [true, true]];
        for first in requests {
            for second in requests {
                let message = AuthenticatedMessage::parse(raw).unwrap();
                let mut seen = [false; Dkim2Hash::COUNT];
                for wanted in [first, second] {
                    let stored = message.digests.len();
                    let mut unshared = UnsharedDigests::default();
                    for unshared in [Some(&mut unshared), None] {
                        assert_eq!(message.digests.len(), stored);
                        let digests = message.dkim2_digests(wanted, unshared).unwrap();
                        assert_eq!(
                            [digests.0, digests.1].map(|d| d.map(|d| d.map(<[u8]>::to_vec))),
                            [expected(&headers, wanted), expected(&body, wanted)]
                        );
                    }
                    for (seen, wanted) in seen.iter_mut().zip(wanted) {
                        *seen |= wanted;
                    }
                }
                let entries = 2 * seen.iter().filter(|seen| **seen).count();
                assert_eq!(message.digests.len(), entries);
                let key = BodyHashKey {
                    canonicalization: Canonicalization::Simple,
                    algorithm: HashAlgorithm::Sha256,
                    limit: 0,
                };
                assert_eq!(message.body_hash(key).unwrap(), body[0].as_ref().unwrap());
                let entries = entries + usize::from(!seen[0]);
                assert_eq!(message.digests.len(), entries);
            }
        }
    }

    // Body digests are taken from another message only if both hold the same bytes in memory.
    #[test]
    fn dkim2_body_digests_are_reused() {
        let raw = b"From: jdoe@example.org\r\n\r\nHello\r\n".to_vec();
        let copy = raw.clone();
        let edited = b"From: jdoe@example.org\r\n\r\nHullo\r\n";
        let verified = AuthenticatedMessage::parse(&raw).unwrap();
        verified
            .dkim2_digests([true; Dkim2Hash::COUNT], None)
            .unwrap();
        for (raw, reused) in [
            (raw.as_slice(), 2),
            (copy.as_slice(), 0),
            (edited.as_slice(), 0),
        ] {
            let message =
                AuthenticatedMessage::parse_with_opts(raw, Some(b"Subject: added\r\n"), true)
                    .unwrap();
            message.reuse_dkim2_body_digests(&verified);
            assert_eq!(message.digests.len(), reused);
            let expected = body_digests(message.raw_body(), [true; Dkim2Hash::COUNT]);
            let digests = message.dkim2_body_digests([true; Dkim2Hash::COUNT], None);
            assert_eq!(
                digests,
                Ok(expected.each_ref().map(|d| d.as_ref().map(AsRef::as_ref)))
            );
        }
    }

    // A streamed message returns the body digests it has and an error for the others.
    #[test]
    fn dkim2_digests_of_streamed_message() {
        let raw = b"From: jdoe@example.org\r\n\r\nHello\r\n";
        let mut stream = MessageStream::new().also_hash_dkim2(Dkim2Hash::Sha512);
        stream.write(raw);
        let streamed = stream.finish().unwrap();
        let message = streamed.message();
        let expected = body_digests(b"Hello\r\n", [false, true]);
        assert_eq!(
            message.dkim2_body_digests([false, true], None),
            Ok([None, expected[1].as_ref().map(AsRef::as_ref)])
        );
        assert_eq!(
            message.dkim2_body_digests([false, false], None),
            Ok([None, None])
        );
        for wanted in [[true, false], [true, true]] {
            assert_eq!(
                message.dkim2_body_digests(wanted, None),
                Err(Error::BodyNotAvailable)
            );
        }
    }
}
