# Change Log

All notable changes to this project will be documented in this file. This project adheres to [Semantic Versioning](https://semver.org/).

## [0.17.7] - 2026-12-29

### Added
- DKIM: `MessageAuthenticator::verify_dkim_tls_report` verifies mailed SMTP TLS reports and also accepts keys with `s=tlsrpt`, which RFC 8460 Section 3 recommends for them. `verify_dkim` still refuses such keys.

## [0.17.6] - 2026-12-29

### Fixed
- DKIM and ARC:
    - `DKIM-Signature` and `ARC-Message-Signature` headers are no longer folded between `b=` and the signature; before, verifiers that keep that whitespace when they remove the signature, such as Gmail, failed the signature (#84).
    - Signatures made with relaxed header canonicalization verify when the first name in `h=` has 74 or more characters; before, the header was folded twice in front of `h=`, but the signed text had two spaces there.
    - An `ARC-Seal` added with simple header canonicalization for the `ARC-Message-Signature` verifies; before, the seal covered the simple form of that header, not the relaxed form that RFC 8617 Section 4.1.3 requires.
    - The `s=` and `h=` tags of key records are honoured when verifying (RFC 6376 Sections 3.6.1 and 6.1.2): a key whose `s=` lists neither `email` nor `*`, or whose `h=` does not list the hash algorithm of the signature, gives `permerror`.
    - With the `rust-crypto` feature, RSA keys of less than 1024 bits verify no signature (RFC 8301 Section 3.2), as with `aws-lc-rs`.

## [0.17.5] - 2026-12-27

### Fixed
- SPF:
    - An `exists` mechanism matches only when the name has an A record, also for IPv6 clients (RFC 7208 Section 5.7); before, a name with only AAAA records matched too, so a sender could get `pass` instead of `fail` (#83).

## [0.17.4] - 2026-12-26

### Added
- DKIM2:
    - `MessageAuthenticator::with_max_dkim2_recreated_body` sets how many bytes of earlier bodies a verification recreates from the recipes of one message.
    - `MessageAuthenticator::with_max_dkim2_lookup_time` sets how long a verification keeps starting DNS lookups.
- DKIM:
    - `DkimSigner::sign_chained_with_body_hash` signs a message in chunks with a body hash computed earlier, so that several signers hash the body once also when headers are prepended to the message.

### Changed
- DKIM2:
    - Signatures are now checked before hashes (draft-ietf-dkim-dkim2-spec-12 Sections 14.5 to 14.7), so a message without valid signatures no longer causes the work of recreating its earlier revisions. When both are wrong, the signature error is reported; when a public key cannot be fetched for the moment, the result is `temperror` even if a hash is wrong or a strict Domain Policy Record is not met.
    - The earlier bodies recreated for one message are limited to 256 MiB in total. Above the limit the result is `permerror` with `Dkim2Error::BodyNotAvailable`, whose text no longer mentions streamed messages.
    - Once a verification has taken 20 seconds, it starts no more lookups of public keys and Domain Policy Records, and the result is `temperror`; before, a message with many signatures and unresponsive name servers could keep a verification waiting for a very long time.
- SPF:
    - An evaluation ends in `permerror` at the third mechanism whose DNS queries find no record (RFC 7208 Section 4.6.4, "void lookups"); before, only the limit of 10 terms applied. An `a` or `mx` without addresses of the client's IP family counts, and so do a `ptr` whose client has no PTR record and an `exists` that does not match.
    - An evaluation that takes longer than 20 seconds ends in `temperror` instead of `permerror` (RFC 7208 Section 4.6.4). The time now starts at the first lookup that has to wait for an answer.

### Performance
- General:
    - Checking an inbound message (DKIM, ARC, SPF and DMARC together) takes about 20% less time on x86_64 and 13.5% less on aarch64, measured with fat LTO, one codegen unit and the `aws-lc-rs` backend.
    - Body hashes are computed when a verifier or signer first needs them instead of while the message is parsed, and DKIM, ARC and DKIM2 share them. The time of `AuthenticatedMessage::parse` therefore moves to the first verification.
- DKIM and ARC:
    - The body is scanned 32 bytes at a time, and `aws-lc-rs` parses an RSA key once, when its DNS record is read, instead of for each signature. The first parse of a key record takes longer, and a cached 2048-bit key takes about 1.7 KB more memory, which `heap_size` now counts.
- DKIM2:
    - Earlier revisions are hashed without writing them out in full, and body recipes are computed only for the lines between the equal start and end of both bodies.
- SPF, DMARC and DNS:
    - Lookups answered by the cache allocate less, and a cached DMARC record reserves only the memory it needs.

### Fixed
- SPF:
    - The result of a nested `include` is now applied at every level (RFC 7208 Section 5.2). Before, when an included record passed, the qualifier of the innermost `include` became the final result: with two or more levels and a qualifier other than `+`, a sender could get `pass` instead of `fail` or the reverse. The `exp=` explanation of a failed `include` is now expanded with the domain of the including record instead of the included one (Sections 5.2 and 6.2).
    - When the check of an included record ends in `temperror` or `permerror`, `SpfOutput::report_address` now follows the `ra=`, `rp=` and `rr=` of the checked domain's record, or of its redirect target; before, those of the included record were used, which RFC 6652 Section 3 forbids.
    - The `%{p}` macro is resolved again when an `include` or `redirect` changes the domain being evaluated, so that a validated name of the current domain is preferred (RFC 7208 Section 7.3); before, the name found for the first domain that used it was kept. Every time it is resolved counts as one lookup towards the limit of 10.
    - An `ip6` mechanism no longer matches IPv4 clients (RFC 7208 Section 5); before, they were compared as IPv4-mapped IPv6 addresses, so `ip6:::/0` matched every IPv4 client. Thanks to Zhaoyang Li and Xiang Li (AOSP Lab, Nankai University) for reporting.
- `dns-doh`:
    - The `reqwest` dependency no longer asks for its `webpki-roots` feature, which `reqwest` 0.13.2 removed; before, Cargo held `reqwest` at 0.13.1, or failed when another dependency needed a newer one (#79).
- DMARC:
    - A record whose version is not exactly `DMARC1` (such as `v=dmarc1`) is ignored, and so are all the records of a name that publishes several (RFC 9989 Sections 4.7 and 4.10); before, the first one in the DNS answer was applied (#81).
    - An invalid tag value no longer makes the result `permerror` (RFC 9989 Sections 4.8 and 4.10.1). A record with an invalid `p`, `sp` or `np` counts as `p=none` if it has a valid `rua`, otherwise DMARC does not apply; other invalid tags take their default, and invalid URIs are left out. A record that repeats a tag is skipped, so it no longer hides a valid record at another name (#82). For the records that authorize external report destinations, the version must also be exactly `DMARC1`, an invalid tag value no longer prevents the authorization, and several records still authorize.
- ARC:
    - With strict parsing off, the body is hashed for at most 50 `ARC-Message-Signature` headers with a body length tag (`l=`); before, there was no limit, so a message with thousands of them took CPU time proportional to their number times the body size. The result of verifying a message does not change: a chain of more than 50 sets still fails with `ArcError::ChainTooLong`. When a streamed message has more than 50 of these headers, sealing it with `ArcSealer::body_length`, or adding a DKIM signature with a body length to it, can fail with `Error::BodyNotAvailable`, because the hash may no longer be there.
    - `ArcOutput::can_be_sealed` is now `false` when validation failed before the chain could be read (more than 50 sets, an ARC header that does not parse, or `ARC-Message-Signature` headers without the same number of the other two), and `ArcSealer::seal` returns `ArcError::InvalidChainValidation`; before, it added a set with `i=1` and `cv=none` on top of the failed chain (RFC 8617 Section 5.2).
    - `ArcOutput::can_be_sealed` is now `false` for a chain that has 50 sets or a set numbered 50, and `ArcSealer::seal` returns `ArcError::InvalidChainValidation`; before, it added a set with `i=51`, which RFC 8617 Section 4.2.1 does not allow and which made every validator fail the chain.
    - An `ARC-Seal` with `cv=fail` now signs only its own ARC set, as RFC 8617 Section 5.1.2 requires; before, it also signed the earlier sets.
- DKIM:
    - `DkimSigner::sign_chained` now reads its chunks as one message wherever they are cut. Before, header reading stopped at an empty chunk between two others, and a header field, or the body, divided between chunks was read as something else; in these cases the signature did not verify.
- `dns-hickory`:
    - A program that uses the `rust-crypto` backend without `rustls-platform-verifier` now links; before, the linker did not find `_critical_section_1_0_acquire`, because nothing enabled the `std` feature of `once_cell`, which `hickory-proto` needs.

## [0.17.3] - 2026-12-20

### Changed
- ML-DSA-44 on the `aws-lc-rs` backend now goes through the `aws-lc-rs` 1.20 context-string API (`PqdsaKeyPair::sign_with_context`, `PqdsaVerifier::verify_with_context`, behind its `unstable` feature) instead of calling `aws-lc-sys` directly; the `aws-lc-sys` dependency is gone.
- Dependencies: `aws-lc-rs` 1.20, `rsa` 0.10, `memchr` 2.8, `testcontainers` 0.29 (dev). The `getrandom` 0.2 dependency on wasm32 is no longer needed and was removed.

### Fixed
- SPF: a macro with a zero digit transformer (`%{d0}`), with transformers or delimiters repeated or out of order (`%{dr2}`, `%{d.2}`, `%{drr}`), or without its closing `}` is a syntax error, so the record returns `permerror` (RFC 7208 Section 7); before, such macros were expanded (#78).

## [0.17.2] - 2026-12-13

### Fixed
- DMARC: the Author Domain now comes only from well-formed `From` addresses. There is none, as with several author domains, when a `From` mailbox has neither an address nor a display name (mail-parser leaves such a mailbox for an address it rejected), when an unquoted local part has blanks, control characters or specials, or when the domain is not a valid DNS name. Before, such mailboxes were skipped, or the text after the last `@` was used. An obsolete source route (`@relay:user@example.com`) is skipped.

## [0.17.1] - 2026-12-07

### Fixed
- DKIM and ARC: a `DKIM-Signature` or `ARC-Message-Signature` whose `h=` lists more than 256 header fields fails to parse with `Error::Parse`, and only the first 16 `DKIM-Signature` headers of a message are parsed and verified (RFC 6376 Section 6.1); before, a signature with tens of thousands of `h=` entries took seconds of CPU to verify, quadratic in their number. Thanks to @MaxRink for reporting.

## [0.17.0] - 2026-12-03

### Added
- DKIM: `DkimSigner::compute_body_hash` returns a message's body hash as a `BodyHash`, and `DkimSigner::sign_with_body_hash` signs with it, so a message signed by several signers (for example a sender domain and a feedback-loop domain) has its body canonicalized and hashed once. A `BodyHash` computed with another body canonicalization or hash algorithm is ignored and the body hashed again (#75).

### Changed
- DKIM and ARC: `rsa-sha1` signatures are rejected as RFC 8301 requires: `DKIM-Signature`, `ARC-Message-Signature` and `ARC-Seal` headers using it fail to parse with `DkimError::UnsupportedAlgorithm`, so `verify_dkim` reports them as `neutral` and `verify_arc` fails the chain. Thanks to UCSB PLSE for reporting.
- DKIM: new `DkimError::FromNotSigned`. `DkimError` is not `#[non_exhaustive]`, so exhaustive matches on it need the new variant.

### Fixed
- DKIM: a `DKIM-Signature` whose `h=` does not list `From` is rejected with `DkimError::FromNotSigned`, and one without `v=` with `Error::MissingParameters` (RFC 6376 Section 6.1.1); before, a signature not covering `From` verified after the `From` header was replaced. Thanks to UCSB PLSE for reporting.
- DKIM2: the `dkim2` Authentication-Results comment for a `MailFromMismatch` or `RcptToMismatch` no longer includes the envelope address, so one header added to a message for several recipients does not show one recipient's address to the others. The error's `Display` still includes it.
- SPF: cases of the RFC 7208 test suite: a malformed domain (empty label, domain literal, numeric top label) returns `none` instead of `permerror`; `%{l}` expands to `postmaster` for a sender without a local part; `%{p}` expands to a validated PTR name, without its trailing dot and preferring the domain or a subdomain of it, or to `unknown`, also in `exp=` text and `redirect=`; a `/` in an `a` or `mx` domain-spec is no longer read as a CIDR length; an IPv4-mapped IPv6 client is checked as IPv4 (#76).
- DKIM, ARC and DMARC: a tag repeated in a `DKIM-Signature`, `ARC-Message-Signature` or `ARC-Seal` header, or in a DKIM key, DKIM report, ATPS or DMARC record, invalidates it with `Error::Parse` (RFC 6376 Section 3.2) instead of the last value replacing the earlier ones. Thanks to UCSB PLSE for reporting.

## [0.16.1] - 2026-11-28

### Fixed
- SPF: the `ptr` mechanism counted each PTR name it validated against the limit of 10 DNS lookups, so a record with 9 or 10 DNS terms including `ptr` returned `permerror`, and only 9 PTR names were validated. It now counts as one term, and validates up to 10 names (#72).
- DKIM2: applying a body recipe, in `verify_dkim2` or `Recipe::apply`, no longer builds an index of the body's lines, which took 16 bytes per line: about 210 MB for a 25 MiB body of empty lines (#73).

## [0.16.0] - 2026-11-22

### Added
- DKIM2: updated to [draft-ietf-dkim-dkim2-spec-09](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09) (from -08) and [draft-ietf-dkim-dkim2-dns-03](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-dns-03).
- DKIM2: the Domain Policy Record (`dkim2::DomainPolicy`, cached as `TxtRecord::Dkim2Policy`). A `From` domain is now also Authentic when `d=` is one of its subdomains, unless `_domainkey.<from domain>` has `f=strict` (§3.8, §11.1); the verifier looks the record up only in that case. The signer refuses such a `d=` unless built with `Dkim2Signer::allow_from_subdomain`; it then names the `From` domain in `Dkim2Signed::policy_domain()`, and the caller must check it with `MessageAuthenticator::dkim2_check_policy` before using the signature (§12.4). `MessageAuthenticator::dkim2_domain_policy` fetches a domain's record.
- DKIM2: new errors `FromSubdomainForbidden`, `FromMultipleAddresses`, `FromDomainLiteral`, `PolicyFetch`, `PolicyMultiple`, `PublicKeyTooShort`, `SignatureDuplicated`, `InstanceDuplicated`, `ExplodedFirstSignature` and `UnexpectedNextDomain` (§14.2, §14.4, §14.6, §14.8).
- `DnsError::MultipleRecords`. `TxtRecord`, `DnsError` and `Dkim2Error` are not `#[non_exhaustive]`, so exhaustive matches on them need the new variants.
- `webpki-roots` feature: TLS resolvers verify against Mozilla's root certificates compiled into the binary (#65).
- DKIM2: `Dkim2Signer::sign_streaming` returns a `Dkim2SigningStream`, which signs a message fed in chunks while buffering only its header section, as `DkimSigningStream` does for DKIM1 (#66).
- `stream::MessageStream` parses a message fed in chunks into a `StreamedMessage`, which buffers only the header section and keeps the body as the hashes that DKIM, ARC and DKIM2 need. Its `message()` works with `verify_dkim`, `verify_arc`, `verify_dkim2`, DMARC and `ArcSealer::seal`; an operation that needs the body, or a hash the stream did not compute, fails with `Error::BodyNotAvailable` or `Dkim2Error::BodyNotAvailable` (#68).
- DKIM2: `Dkim2Signer::sign_message` and `sign_revised_message` sign already parsed messages, including streamed ones (#68).

### Changed
- DKIM2: a null body recipe is now a `PermError` instead of a `Fail` (§14.2), and an RSA key shorter than 1024 bits is reported as `PublicKeyTooShort` instead of `PublicKeyMalformed` (§14.6).
- DKIM2 and DKIM1: TXT records at a selector that begin with a `v=` tag other than `DKIM1` are discarded before checking for multiple key records (draft-ietf-dkim-dkim2-dns Section 3), so an unrelated record no longer makes a DKIM2 key `PublicKeyMultiple`.
- DKIM2: `Dkim2Signed` has a private field, so it can no longer be built or destructured with a struct literal outside the crate.
- DKIM2: duplicated `i=` and `m=` values are reported as `SignatureDuplicated` and `InstanceDuplicated` instead of `SequenceGap` and `InstanceMissing`; an `nd=` on the most recent signature is `UnexpectedNextDomain` instead of `SignatureTagUnexpected`; the `exploded` flag on `i=1` is `ExplodedFirstSignature` for both the signer and the verifier.
- DKIM2: the signer and the verifier report a `From` with more than one address or with a domain literal as `FromMultipleAddresses` or `FromDomainLiteral` instead of `FromNotAuthentic`.
- DKIM2: the `mf=`/`d=` mismatch and invalid recipe error texts follow -09.
- DKIM1: when no key record at a selector parses, the error returned (and cached) is that of the last record not discarded for its `v=` tag, so `["v=DKIM1; p=", "v=spf1 -all"]` now gives `PublicKeyRevoked` instead of `InvalidRecordType`.
- The `aws-lc-rs` feature no longer enables the operating system's certificate store for TLS resolvers; it moved to the new `rustls-platform-verifier` feature, enabled by default. Builds with `default-features = false` that use TLS resolvers must enable `rustls-platform-verifier` or `webpki-roots` (#65).
- DKIM2: `MessageInstance::from_recipe` returns `Result<Option<MessageInstance>>`: it and `from_message` fail with `Error::BodyNotAvailable` for a streamed message without the body digest a new instance needs (#68).

### Fixed
- DNS: the TXT cache is keyed by name only, and a parse failure or record cached by one record type was returned to lookups of another. An SPF `include:` or `exp=` of a name such as `_dmarc.<domain>`, `_domainkey.<domain>` or a DKIM selector could make the DMARC policy, the DKIM2 Domain Policy Record or a DKIM key look absent or broken (for example bypassing `p=reject`). Parse failures are now cached as `TxtRecord::Invalid`, tagged with a `TxtRecordKind`, and an entry of another record type is treated as a cache miss; `TxtRecord::Error` now only holds negative answers, which apply to every type.
- DKIM1: `DkimSigningStream` hashed the body from the first `\r\n\r\n` instead of where the header section ends, so a header line without a colon or a bare LF empty line produced a body hash that did not verify.
- DKIM2: a verification proof was accepted as covering a message parsed with `prepend_headers` it was not made for, so `Dkim2Signer` signed it without a new `Message-Instance` and the chain failed at the next hop (#69).
- SPF: the `ptr` mechanism did not match a PTR name equal to `<target-name>`, or a subdomain of a macro-expanded `<target-name>`, because the trailing dot of the PTR record or of the expanded name was compared (#71).
- SPF: an unknown modifier whose value contains `/` made the record a permerror; unknown modifiers are now ignored whatever their value, while unknown mechanisms and a trailing `%` in a macro string are a permerror as RFC 7208 requires.

## [0.15.1] - 2026-10-30

### Added
- DKIM2: `AuthenticatedMessage::dkim2_dsn_domains` and `dkim2_dsn_aligned` choose and check the `d=` of an outbound DSN (§16.2).
- DKIM2: `AuthenticatedMessage::dkim2_arrival_headers` rebuilds the returned header block of a DSN as it was before the last hops (§16.3).

## [0.15.0] - 2026-10-30

### Added
- DKIM2: updated to [draft-ietf-dkim-dkim2-spec-08](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-08) (from -07).
- DKIM2: pure ML-DSA-44 (`mldsa44`) signatures, published as `k=mldsa44` with the raw public key (`crypto::MlDsa44Key`, `DkimKeyPair::generate_mldsa44`).
- DKIM2: AND (`,`) and OR (`|`) groups in `s=` and `h=`; `Dkim2Signer::additional_key` adds an alternative key and the new `hybrid_key` a key that must also verify.

### Changed
- DKIM2: timestamp, envelope, chain of custody and `From` errors are now `Fail` instead of `PermError`, and a null body recipe fails full verification.
- DKIM2: `Dkim2Error::NotValidlySigned` is renamed `NotFullyVerified`, and several errors were added or replaced to match the -08 result texts.

### Removed
- DKIM2: the `mldsa44-ed25519-sha512` composite algorithm.

### Fixed
- DKIM: relaxed body canonicalization now ignores whitespace-only lines at the end of the body (RFC 6376, Section 3.4.4), which produced a `bh=` that other implementations rejected (#62).

## [0.14.1] - 2026-10-26

### Fixed
- Disable the default features of `aws-lc-sys`, which enabled `all-bindings` and required CMake and bindgen on targets without pregenerated bindings (such as FreeBSD).

## [0.14.0] - 2026-10-24

This release reorganizes the public API and updates DKIM2 to draft-ietf-dkim-dkim2-spec-07. Most API changes are renames and moves; see the [crate documentation](https://docs.rs/mail-auth) for the new names and the README (sections "Backends", "DKIM2 Signing", "DKIM2 Chain Verification" and "DNS Caching") for usage.

### Added
- DKIM2: updated to [draft-ietf-dkim-dkim2-spec-07](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-07) (from -04), with stricter parsing, chain of custody and `From` checks, and more detailed errors.
- DKIM2: `mldsa44-ed25519-sha512` post-quantum composite algorithm (`crypto::MlDsa44Ed25519Key`, `DkimKeyPair::generate_mldsa44_ed25519`).
- DKIM2: SHA-512 `Message-Instance` hashes (`Dkim2Signer::hashes`), `MessageAuthenticator::verify_dkim2_provisionally`, `Dkim2Signer::out_of_band_arrangement` and `Hop::exploded` (new `Hop::Exploded` variant) to flag single-recipient copies of an exploded message.
- `DnsCache` trait: one implementation supplies all record caches to every verifier through `Parameters::with_cache`.
- Negative DNS caching (RFC 2308), capped by `MessageAuthenticator::with_max_negative_ttl`.
- `AuthenticatedMessage` accessor methods.
- Documentation on every public item.

### Changed
- Bump `mail-parser` to 1.0.
- The `common` module is gone; its contents moved to `dns`, `crypto`, `headers`, `message`, `auth_results`, `iprev` and `dkim`.
- Verifiers take `Parameters<'x, P, C: DnsCache>`; `Parameters::params` is now `input` and the `cache_*` fields are replaced by `cache`. MX, A, AAAA and PTR caches hold `Result<RecordSet<T>, Negative>`.
- Renamed types and variants, including the `Record` suffix on parsed DNS record types (`SpfRecord`, `DmarcRecord`, ...), `Txt` to `TxtRecord`, `MX` to `Mx`, `Error::ParseError` to `Error::Parse`.
- SPF: `SpfParameters::{verify_ehlo, verify_mail_from, verify}` are now `{helo, mail_from, helo_and_mail_from}`, `with_spf_result` and `ReceivedSpf::new` take `SpfParameters`, and `SpfResult` displays lowercase tokens.
- `verify_dmarc_report_address` is now `authorized_report_addresses` and returns a `Result`.
- `DkimSigner` and `ArcSealer` no longer implement `Default`, `expiration` takes a `Duration`, and the signer typestate markers moved to the `signer` module (`Done` is now `Ready`).
- DKIM2 signing methods take a new `verified: Option<&Dkim2Output>` argument, `sign_with_message_instance` returns `Dkim2Signed`, and `MessageInstance::from_message`, `from_recipe` and `Recipe::diff` changed signature.
- DKIM2: the exhaustive enums `Dkim2Error`, `crypto::Algorithm`, `crypto::HashAlgorithm`, `crypto::DkimKey` and `crypto::HashOutput` gained variants (and `Dkim2Error` lost some), so `match` expressions need updating.

### Removed
- The `ring` feature and backend; the backends are `aws-lc-rs` (default) and `rust-crypto`.
- The `rkyv` feature.
- The `donotmodify` and `donotexplode` DKIM2 flags.
- The `Version` enum and `version` fields of `SpfRecord`, `DmarcRecord` and `AtpsRecord`.
- The `report` module and feature (DMARC aggregate, ARF and TLS-RPT report parsing and generation), together with the `flate2` and `zip` re-exports.
- Public constructors of `DkimOutput`, `ArcOutput` and `DmarcOutput` (use `From<DkimResult>` and `From<ArcResult>`).
- Public fields of `AuthenticatedMessage`, `MessageAuthenticator`, `DkimSigner`, `Dkim2Signer` and `DomainKey`; use the accessors, and `retain_dkim_signatures` to filter signatures before verification.

### Fixed

## [0.13.3] - 2026-09-18

### Fixed
- DMARC: Aggregate reports serialise at most one `spf` element per record, dropping `helo` scoped results, as RFC 9990 Appendix A caps `AuthResultType/spf` at `maxOccurs="1"` and Section 3.1.1.13 restricts it to the `MAIL FROM` identity with `mfrom` as the only valid scope.
- DMARC: The aggregate report `version` element is written as `1.0` rather than `1`, per RFC 9990 Section 3.1.1.2.

## [0.13.2] - 2026-09-13

### Added
- DMARC: New `DmarcOutput::result` returns the overall DMARC result: `fail` when a policy record exists but no Authenticated Identifier aligns (RFC 9989 Section 5.3.5).

### Fixed
- SPF: `SpfParameters::verify` now checks the `MAIL FROM` identity whenever the `HELO` check does not return `fail`, instead of only when it returns `pass` (#61).
- DMARC: A `temperror` SPF result or DKIM signature whose identifier aligns with the Author Domain, or a DNS error while resolving an Organizational Domain for relaxed alignment, yields `temperror` instead of `fail` (RFC 9989 Section 5.3.6).
- DMARC: A policy record without a `p` tag is treated as `p=none` when it has a `rua` tag and ignored otherwise, regardless of its `sp` and `np` tags (RFC 9989 Section 4.10.1).
- DNS: A name that cannot be encoded as a DNS name, such as one with a label longer than 63 bytes, is reported as `Error::ParseError` instead of a resolver error.

## [0.13.1] - 2026-09-12

### Changed
- Bump `mail-builder` to 1.0.0.

## [0.13.0] - 2026-09-09

### Changed
- Performance enhancements.

## [0.12.2] - 2026-08-18

### Changed
- Bump `mail-builder` dependency to 0.5.

## [0.12.1] - 2026-08-16

### Changed
- MX and PTR records are now returned as A-labels.

### Fixed
- DMARC: Identifiers are converted to their A-label form before alignment, and alignment is no longer case sensitive.
- DMARC: External reporting addresses are compared to the policy domain in their A-label form.

## [0.12.0] - 2026-08-12

### Added
- DKIM2: Cap the signature chain at 50 `DKIM2-Signature` / `Message-Instance` header fields, reported as `Dkim2Error::ChainTooLong`.
- DKIM2: Accept an imaginary hop (`nd=`) that follows a real hop, provided its `d=` matches a recipient of the previous hop ([draft-ietf-dkim-dkim2-spec-04](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-04) §9.3).

### Changed
- `Report::parse_rfc5322` and `TlsReport::parse_rfc5322` now take a `max_size` argument, which bounds the size of a decompressed report.

### Fixed
- Report parsing: Reject `.gz` and `.zip` attachments that decompress beyond `max_size`, and stop sizing the output buffer from the attacker-controlled ZIP size fields.

## [0.11.2] - 2026-07-12

### Changed
- Bump `mail-parser` to 0.11.5.

## [0.11.1] - 2026-07-05

### Added
- [RFC 9989 - Domain-based Message Authentication, Reporting, and Conformance (DMARC)](https://datatracker.ietf.org/doc/html/rfc9989) support.
- [RFC 9990 - DMARC Aggregate Reporting](https://datatracker.ietf.org/doc/html/rfc9990) support.
- [RFC 9991 - DMARC Failure Reporting](https://datatracker.ietf.org/doc/html/rfc9991) support.

## [0.11.0] - 2026-07-03

### Added
- DKIM2 support ([draft-ietf-dkim-dkim2-spec-03](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-03)).
- WASM support (#18).

### Changed
- ARC is now gated under the `arc` feature. The ARC implementation is now considered historic, see [Reclassifying ARC as Historic](https://datatracker.ietf.org/doc/draft-ietf-dmarc-arc-to-historic/).

## [0.10.0] - 2026-06-25

### Added
- Include DNSSEC status in cache entries.

## [0.9.2] - 2026-06-24

### Changed
- Use `rustls-platform-verifier` in `hickory-resolver`.

### Fixed
- Body canonicalization uses header canonicalization settings.

## [0.9.1] - 2026-06-19

### Fixed
- Security: Header injection in `Authentication-Results`.

## [0.9.0] - 2026-05-05

### Changed
- Bump `hickory-resolver` to 0.26.

## [0.8.0] - 2026-04-13

### Added
- `aws-lc-rs` backend.

### Changed
- Use boxed slices in caches to slightly reduce memory usage.

### Removed
- `rust-crypto` backend.

## [0.7.5] - 2025-12-21

### Added
- Streaming DKIM signing API to reduce memory usage for large emails (#47).

### Fixed
- PKCS#8 key DER decoding regression (#51).

## [0.7.4] - 2025-12-19

### Changed
- Parse PEM with `rustls-pki-types` (#49).

## [0.7.3] - 2025-12-02

### Changed
- Bump `zip` to 6.0.

### Fixed
- SPF verification with mixed `redirect` and `include` mechanisms.

## [0.7.2] - 2025-09-14

### Changed
- Bump `quick-xml` to 0.38.
- Bump `zip` to 5.1.

## [0.7.1] - 2025-06-03

### Changed
- Bump `hickory-resolver` to 0.26.0-alpha.1.
- Bump `zip` to 4.0.

## [0.7.0] - 2025-05-11

### Added
- `rkyv` support.

### Changed
- Bump `mail-parser` to 0.11.
- Bump `hickory-resolver` to 0.25.
- Make `zip` dependency optional.

## [0.6.1] - 2025-01-26

### Changed
- Bump `mail-parser` to 0.10.0.

## [0.6.0] - 2024-12-29

### Changed
- `Resolver` is now `MessageAuthenticator`.
- Bring your own cache (or none at all): All validation functions can now take a `Parameters` struct that allows you to provide custom caches implementing the `ResolverCache` trait. By default no cache is used.

## [0.5.1] - 2024-12-18

### Added
- Build `AuthenticatedMessage` from `mail-parser::Message`.

## [0.5.0] - 2024-08-11

### Fixed
- Use public suffix list for DMARC relaxed alignment verification (#37).
- Increase DNS lookup limit to 10 during SPF verification (#35).

## [0.4.3] - 2024-06-19

### Added
- `TlsReport` is now clonable.

### Changed
- Bump `quick-xml` dependency to 0.3.2.

### Fixed
- Domain name length check in SPF verification (#34).
- DNS lookup limit being hit too early during SPF verification (#35).

## [0.4.2] - 2024-05-29

### Fixed
- IPv6 parsing bug in SPF parser (#32).

## [0.4.1] - 2024-05-28

### Changed
- Bump `zip` dependency to 2.1.1.

## [0.4.0] - 2024-05-18

### Changed
- DKIM verification defaults to `strict` mode and ignores signatures with a `l=` tag to avoid exploits (see https://stalw.art/blog/dkim-exploit). Use `AuthenticatedMessage::parse_with_opts(&message, false)` to enable `relaxed` mode.
- Parsed fields are now public.

## [0.3.11] - 2024-04-03

### Added
- DKIM keypair generation for both RSA and Ed25519.

### Fixed
- Check PTR against FQDN, including the dot at the end (#28).

## [0.3.10] - 2024-03-28

### Added
- `Resolver` is now cloneable.

## [0.3.9] - 2024-03-14

### Changed
- Use relaxed parsing for DNS names (#25).

## [0.3.8] - 2024-03-01

### Changed
- Made `pct` field accessible.
- ARF Feedback storage of messages of headers as strings.

## [0.3.7] - 2023-12-28

### Changed
- Bump `rustls-pemfile` dependency to 2.

### Fixed
- Incorrect body hash when content is empty (#22).

## [0.3.6] - 2023-10-21

### Changed
- Bump `hickory-resolver` dependency to 0.24.

## [0.3.5] - 2023-10-04

### Changed
- Bump `ring` dependency to 0.17.

## [0.3.4] - 2023-10-04

### Added
- `to_reverse_name` method on `IpAddr` to convert an IP address to a reverse DNS domain name.
- `txt_raw_lookup` method on `Resolver` to perform a raw TXT lookup.

## [0.3.3] - 2023-09-05

### Changed
- Bump `mail-parser` dependency to 0.9.
- Bump `trust-dns-resolver` dependency to 0.23.

## [0.3.2] - 2023-06-02

### Changed
- Bump `mail-builder` dependency to 0.3.
- Bump `quick-xml` dependency to 0.28.

## [0.3.1] - 2023-04-14

### Fixed
- Avoid panicking on invalid RSA key input (#17).

## [0.3.0] - 2023-01-27

### Added
- `ring` backend support.
- Reverse IP authentication (iprev).
- MTA-STS lookup.
- SMTP TLS Report generation and parsing.

### Changed
- API improvements: `DkimSigner` and `ArcSealer` builders.

### Fixed
- Bug fixes.

## [0.2.0] - 2022-12-05

### Fixed
- Acronyms in type names do not match the recommended spelling from RFC 430 (#31).
- Inconsistent use of '.' at the end of strings on fmt::Display impl for Error (#31).

## [0.1.0] - 2022-12-01

### Added
- Initial release.
