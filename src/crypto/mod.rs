/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

//! Signing keys, verification keys and hash functions.
//!
//! Implements the signature algorithms used by DKIM (RFC 6376 Section 3.3),
//! ARC (RFC 8617) and DKIM2 (draft-ietf-dkim-dkim2-spec): `rsa-sha256`,
//! `rsa-sha1` (key level verification only; the DKIM and ARC verifiers
//! reject it, as RFC 8301 requires), `ed25519-sha256`
//! (RFC 8463, built on the EdDSA scheme of RFC 8032) and, for DKIM2 only,
//! the post-quantum `mldsa44` ("pure" ML-DSA-44, FIPS 204).
//!
//! The backend is chosen at compile time: `aws-lc-rs`, or `rust-crypto` (the
//! pure Rust `rsa`, `ed25519-dalek`, `ml-dsa`, `sha1` and `sha2` crates) when
//! `aws-lc-rs` is not enabled. [`RsaKey`], [`Ed25519Key`] and
//! [`MlDsa44Key`] have the same interface on every backend.

use super::headers::{Writable, Writer};
use crate::{Result, dkim::Canonicalization};

#[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
pub(crate) mod mldsa;

#[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
pub(crate) const ED25519_PUBLIC_KEY_LEN: usize = 32;
#[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
pub(crate) const MLDSA44_MESSAGE_CAPACITY: usize = 1024;

/// A failure reported by the cryptography layer, carried by
/// [`Error::Crypto`](crate::Error::Crypto).
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum CryptoError {
    /// The backend rejected an operation (malformed or unsupported key,
    /// signing failure). The string holds the backend's error message.
    Library(String),
    /// The signature does not match the signed data.
    FailedVerification,
    /// The signature algorithm does not match the public key type (for
    /// example, an `ed25519-sha256` signature checked against an RSA key
    /// published with `k=rsa`), or the `h=` tag of the key record does not list
    /// its hash algorithm.
    IncompatibleAlgorithms,
    /// The public key cannot be decoded: an RSA key that is not a valid
    /// SubjectPublicKeyInfo or RSAPublicKey, or a key that does not have the
    /// exact length its type requires (32 octets for Ed25519, 1312 octets for
    /// ML-DSA-44).
    MalformedPublicKey,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::Library(err) => write!(f, "Cryptography layer error: {err}"),
            CryptoError::FailedVerification => write!(f, "Signature verification failed"),
            CryptoError::IncompatibleAlgorithms => write!(
                f,
                "Incompatible algorithms used in signature and DKIM DNS record"
            ),
            CryptoError::MalformedPublicKey => write!(f, "Malformed public key"),
        }
    }
}

#[cfg(feature = "aws-lc-rs")]
mod aws_lc;
#[cfg(feature = "aws-lc-rs")]
pub use aws_lc::{Ed25519Key, MlDsa44Key, RsaKey};
#[cfg(feature = "aws-lc-rs")]
pub(crate) use aws_lc::{Ed25519PublicKey, MlDsa44PublicKey, RsaPublicKey};

#[cfg(all(feature = "rust-crypto", not(feature = "aws-lc-rs")))]
mod rust_crypto;
#[cfg(all(feature = "rust-crypto", not(feature = "aws-lc-rs")))]
pub use rust_crypto::{Ed25519Key, MlDsa44Key, RsaKey};
#[cfg(all(feature = "rust-crypto", not(feature = "aws-lc-rs")))]
pub(crate) use rust_crypto::{Ed25519PublicKey, MlDsa44PublicKey, RsaPublicKey};

/// A private key that can produce DKIM, ARC and DKIM2 signatures.
///
/// Implemented by [`RsaKey<Sha256>`](RsaKey), [`Ed25519Key`],
/// [`MlDsa44Key`] and [`DkimKey`]. Signers such as
/// [`DkimSigner`](crate::dkim::DkimSigner) are generic over this trait.
pub trait SigningKey {
    /// The hash function used by the signature algorithm.
    type Hasher: HashImpl;

    /// Signs the bytes written by `input` and returns the raw signature.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Crypto`](crate::Error::Crypto) with
    /// [`CryptoError::Library`] if the backend fails to sign.
    fn sign(&self, input: impl Writable) -> Result<Vec<u8>>;

    /// Hashes the bytes written by `data` with [`Self::Hasher`].
    fn hash(&self, data: impl Writable) -> HashOutput {
        <Self::Hasher as HashImpl>::digest(data)
    }

    /// Returns the signature algorithm written to the `a=` tag.
    fn algorithm(&self) -> Algorithm;

    /// Approximate heap memory owned by the key, in bytes, for weighing
    /// cache entries that hold it.
    fn heap_size(&self) -> usize {
        0
    }
}

/// A concrete DKIM signing key, holding an RSA, an Ed25519 or an ML-DSA-44
/// key.
///
/// Lets a single signer type hold keys of any algorithm.
/// [`Dkim2Signer`](crate::dkim2::Dkim2Signer) requires it. Every key type
/// converts into it with `From`. The ML-DSA-44 variant is defined for DKIM2
/// only; the DKIM and ARC signers reject it.
#[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
pub enum DkimKey {
    /// An RSA key producing `rsa-sha256` signatures.
    Rsa(RsaKey<Sha256>),
    /// An Ed25519 key producing `ed25519-sha256` signatures (RFC 8463).
    Ed25519(Ed25519Key),
    /// An ML-DSA-44 key producing `mldsa44` signatures (DKIM2 only).
    MlDsa44(Box<MlDsa44Key>),
}

#[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
impl SigningKey for DkimKey {
    type Hasher = Sha256;

    fn sign(&self, input: impl Writable) -> Result<Vec<u8>> {
        match self {
            DkimKey::Rsa(key) => key.sign(input),
            DkimKey::Ed25519(key) => key.sign(input),
            DkimKey::MlDsa44(key) => key.sign(input),
        }
    }

    fn algorithm(&self) -> Algorithm {
        match self {
            DkimKey::Rsa(key) => key.algorithm(),
            DkimKey::Ed25519(key) => key.algorithm(),
            DkimKey::MlDsa44(key) => key.algorithm(),
        }
    }

    fn heap_size(&self) -> usize {
        match self {
            DkimKey::Rsa(key) => key.heap_size(),
            DkimKey::Ed25519(key) => key.heap_size(),
            DkimKey::MlDsa44(key) => size_of::<MlDsa44Key>() + key.heap_size(),
        }
    }
}

#[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
pub(crate) const fn rsa_private_key_heap_size(modulus_len: usize) -> usize {
    const BASE: usize = 768;
    const PER_MODULUS_BYTE: usize = 8;
    BASE + PER_MODULUS_BYTE * modulus_len
}

#[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
impl From<RsaKey<Sha256>> for DkimKey {
    fn from(key: RsaKey<Sha256>) -> Self {
        DkimKey::Rsa(key)
    }
}

#[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
impl From<Ed25519Key> for DkimKey {
    fn from(key: Ed25519Key) -> Self {
        DkimKey::Ed25519(key)
    }
}

#[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
impl From<MlDsa44Key> for DkimKey {
    fn from(key: MlDsa44Key) -> Self {
        DkimKey::MlDsa44(Box::new(key))
    }
}

/// A public key that can verify signatures, parsed from the `p=` tag of a
/// DKIM key record (RFC 6376 Section 3.6.1).
pub trait VerifyingKey {
    /// Canonicalizes `headers` with `canonicalization` and verifies
    /// `signature` over the result, using `algorithm`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Crypto`](crate::Error::Crypto) with
    /// [`CryptoError::IncompatibleAlgorithms`] if `algorithm` does not match
    /// the key type, or with [`CryptoError::FailedVerification`] or
    /// [`CryptoError::Library`] if the signature does not verify.
    fn verify<'a>(
        &self,
        headers: &mut dyn Iterator<Item = (&'a [u8], &'a [u8])>,
        signature: &[u8],
        canonicalization: Canonicalization,
        algorithm: Algorithm,
    ) -> Result<()>;

    /// Verifies `signature` over `input`, an already canonicalized byte
    /// string, using `algorithm`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Crypto`](crate::Error::Crypto) with
    /// [`CryptoError::IncompatibleAlgorithms`] if `algorithm` does not match
    /// the key type, or with [`CryptoError::FailedVerification`] if the
    /// signature does not verify.
    fn verify_bytes(&self, input: &[u8], signature: &[u8], algorithm: Algorithm) -> Result<()>;

    /// Size in bits of the public key (the RSA modulus length). The default
    /// implementation returns `usize::MAX`, which Ed25519 and ML-DSA-44 keys
    /// keep, so that minimum key size checks apply to RSA keys only.
    fn public_key_bits(&self) -> usize {
        usize::MAX
    }

    /// Approximate heap memory owned by the key, in bytes, for weighing
    /// cache entries that hold it.
    fn heap_size(&self) -> usize {
        0
    }
}

pub(crate) enum VerifyingKeyType {
    Rsa,
    Ed25519,
    MlDsa44,
}

impl VerifyingKeyType {
    pub(crate) fn verifying_key(
        &self,
        bytes: &[u8],
    ) -> Result<Box<dyn VerifyingKey + Send + Sync>> {
        match self {
            #[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
            Self::Rsa => RsaPublicKey::verifying_key_from_bytes(bytes),
            #[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
            Self::Ed25519 => Ed25519PublicKey::verifying_key_from_bytes(bytes),
            #[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
            Self::MlDsa44 => MlDsa44PublicKey::verifying_key_from_bytes(bytes),
        }
    }
}

/// An incremental hash computation. Data is fed through [`Writer`].
pub trait HashContext: Writer + Sized {
    /// Finishes the computation and returns the digest.
    fn complete(self) -> HashOutput;
}

/// A hash function, selected at the type level.
pub trait HashImpl {
    /// The incremental hashing state for this function.
    type Context: HashContext;

    /// Starts a new hash computation.
    fn hasher() -> Self::Context;

    /// Hashes the bytes written by `data`.
    fn digest(data: impl Writable) -> HashOutput {
        let mut hasher = Self::hasher();
        data.write(&mut hasher);
        hasher.complete()
    }
}

const HASH_BUFFER_LEN: usize = 512;

struct HashBuffer<'a, W: Writer> {
    writer: &'a mut W,
    pending: [u8; HASH_BUFFER_LEN],
    len: usize,
}

impl<W: Writer> HashBuffer<'_, W> {
    fn flush(&mut self) {
        if self.len != 0 {
            self.writer.write(&self.pending[..self.len]);
            self.len = 0;
        }
    }

    fn write_over(&mut self, buf: &[u8]) {
        self.flush();
        match self.pending.get_mut(..buf.len()) {
            Some(free) if buf.len() < HASH_BUFFER_LEN / 2 => {
                free.copy_from_slice(buf);
                self.len = buf.len();
            }
            _ => self.writer.write(buf),
        }
    }
}

impl<W: Writer> Writer for HashBuffer<'_, W> {
    #[inline(always)]
    fn write(&mut self, buf: &[u8]) {
        match self.pending.get_mut(self.len..self.len + buf.len()) {
            Some(free) => {
                free.copy_from_slice(buf);
                self.len += buf.len();
            }
            None => self.write_over(buf),
        }
    }
}

const IS_HASH_BUFFERED: bool = cfg!(any(feature = "aws-lc-rs", not(target_arch = "aarch64")));

pub(crate) fn write_buffered<W: Writer>(data: impl Writable, writer: &mut W) {
    if IS_HASH_BUFFERED {
        let mut buffer = HashBuffer {
            writer,
            pending: [0; HASH_BUFFER_LEN],
            len: 0,
        };
        data.write(&mut buffer);
        buffer.flush();
    } else {
        data.write(writer);
    }
}

#[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
fn buffered_digest<C: HashContext>(mut context: C, data: impl Writable) -> HashOutput {
    write_buffered(data, &mut context);
    context.complete()
}

#[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
struct HeaderInput<'h, 'a> {
    headers: &'h mut dyn Iterator<Item = (&'a [u8], &'a [u8])>,
    canonicalization: Canonicalization,
}

#[cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
impl Writable for HeaderInput<'_, '_> {
    fn write(self, writer: &mut impl Writer) {
        self.canonicalization
            .canonicalize_headers(self.headers, writer);
    }
}

/// The SHA-1 hash function, used by the `rsa-sha1` algorithm (RFC 6376
/// Section 3.3.1), which RFC 8301 forbids, and by the RFC 6541 `atpsh=sha1`
/// query name hash.
#[derive(Clone, Copy)]
pub struct Sha1;

/// The SHA-256 hash function, used by `rsa-sha256` and `ed25519-sha256`.
#[derive(Clone, Copy)]
pub struct Sha256;

/// The SHA-512 hash function, used by DKIM2 `sha512` message hashes.
#[derive(Clone, Copy)]
pub struct Sha512;

/// A hash algorithm selected at run time, as named in DKIM tags (the hash
/// part of `a=`, and the `h=` tag of DKIM key records) and in the `h=` tag
/// of DKIM2 `Message-Instance` header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum HashAlgorithm {
    /// SHA-1 (`sha1`).
    Sha1 = R_HASH_SHA1,
    /// SHA-256 (`sha256`).
    Sha256 = R_HASH_SHA256,
    /// SHA-512 (`sha512`). Used by DKIM2 only.
    Sha512 = R_HASH_SHA512,
}

#[cfg(feature = "aws-lc-rs")]
impl HashAlgorithm {
    /// Hashes the bytes written by `data` with this algorithm.
    pub fn hash(&self, data: impl Writable) -> HashOutput {
        let mut hasher = aws_lc_rs::digest::Context::new(match self {
            Self::Sha1 => &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => &aws_lc_rs::digest::SHA256,
            Self::Sha512 => &aws_lc_rs::digest::SHA512,
        });
        write_buffered(data, &mut hasher);
        HashOutput::Digest(hasher.finish())
    }
}

#[cfg(all(feature = "rust-crypto", not(feature = "aws-lc-rs")))]
impl HashAlgorithm {
    /// Hashes the bytes written by `data` with this algorithm.
    pub fn hash(&self, data: impl Writable) -> HashOutput {
        match self {
            Self::Sha1 => Sha1::digest(data),
            Self::Sha256 => Sha256::digest(data),
            Self::Sha512 => Sha512::digest(data),
        }
    }
}

impl HashAlgorithm {
    /// Parses a DKIM hash algorithm name (`sha1` or `sha256`), ignoring
    /// ASCII case. Returns `None` for any other name, including `sha512`,
    /// which DKIM does not define.
    pub fn parse(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("sha256") {
            Some(HashAlgorithm::Sha256)
        } else if name.eq_ignore_ascii_case("sha1") {
            Some(HashAlgorithm::Sha1)
        } else {
            None
        }
    }

    /// Returns the lowercase algorithm name (`sha1`, `sha256` or `sha512`).
    pub fn name(&self) -> &'static str {
        match self {
            HashAlgorithm::Sha1 => "sha1",
            HashAlgorithm::Sha256 => "sha256",
            HashAlgorithm::Sha512 => "sha512",
        }
    }
}

/// A hash digest produced by the active cryptography backend.
///
/// Read the digest bytes through [`AsRef<[u8]>`](AsRef). Two outputs compare
/// equal when their bytes are equal, whatever the variant.
#[derive(Clone)]
#[non_exhaustive]
pub enum HashOutput {
    /// A digest computed by `aws-lc-rs`.
    #[cfg(feature = "aws-lc-rs")]
    Digest(aws_lc_rs::digest::Digest),
    /// A SHA-1 digest computed by the `sha1` crate.
    #[cfg(all(feature = "rust-crypto", not(feature = "aws-lc-rs")))]
    RustCryptoSha1(sha1::digest::Output<sha1::Sha1>),
    /// A SHA-256 digest computed by the `sha2` crate.
    #[cfg(all(feature = "rust-crypto", not(feature = "aws-lc-rs")))]
    RustCryptoSha256(sha2::digest::Output<sha2::Sha256>),
    /// A SHA-512 digest computed by the `sha2` crate.
    #[cfg(all(feature = "rust-crypto", not(feature = "aws-lc-rs")))]
    RustCryptoSha512(sha2::digest::Output<sha2::Sha512>),
}

impl AsRef<[u8]> for HashOutput {
    fn as_ref(&self) -> &[u8] {
        match self {
            #[cfg(feature = "aws-lc-rs")]
            Self::Digest(output) => output.as_ref(),
            #[cfg(all(feature = "rust-crypto", not(feature = "aws-lc-rs")))]
            Self::RustCryptoSha1(output) => output.as_ref(),
            #[cfg(all(feature = "rust-crypto", not(feature = "aws-lc-rs")))]
            Self::RustCryptoSha256(output) => output.as_ref(),
            #[cfg(all(feature = "rust-crypto", not(feature = "aws-lc-rs")))]
            Self::RustCryptoSha512(output) => output.as_ref(),
        }
    }
}

impl PartialEq for HashOutput {
    fn eq(&self, other: &Self) -> bool {
        self.as_ref() == other.as_ref()
    }
}

impl Eq for HashOutput {}

impl std::fmt::Debug for HashOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_ref().fmt(f)
    }
}

/// A signature algorithm, as named in the `a=` tag of DKIM (RFC 6376
/// Section 3.5) and ARC signatures and in the `s=` tag of DKIM2 signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum Algorithm {
    /// `rsa-sha1` (RFC 6376 Section 3.3.1). RFC 8301 forbids it for both
    /// signing and verifying: this crate never signs with it, and the
    /// `DKIM-Signature`, `ARC-Seal` and `ARC-Message-Signature` parsers
    /// reject it.
    RsaSha1,
    /// `rsa-sha256` (RFC 6376 Section 3.3.2). This is the default.
    #[default]
    RsaSha256,
    /// `ed25519-sha256` (RFC 8463).
    Ed25519Sha256,
    /// `mldsa44`: "pure" ML-DSA-44 (FIPS 204 ML-DSA.Sign and ML-DSA.Verify,
    /// not HashML-DSA) with the context string `DKIM2`, signing the DKIM2
    /// signature input (draft-ietf-dkim-dkim2-spec Sections 3.4 and 12.8)
    /// without hashing it first. DKIM2 only.
    MlDsa44,
}

pub(crate) const MIN_RSA_BITS: usize = 1024;

pub(crate) const R_HASH_SHA1: u64 = 0x01;
pub(crate) const R_HASH_SHA256: u64 = 0x02;
pub(crate) const R_HASH_SHA512: u64 = 0x40;

impl Algorithm {
    /// Parses a DKIM or ARC algorithm name (`rsa-sha1`, `rsa-sha256` or
    /// `ed25519-sha256`), ignoring ASCII case. Returns `None` for any other
    /// name, including the DKIM2-only `mldsa44`.
    pub fn parse(name: &[u8]) -> Option<Self> {
        hashify::map_ignore_case!(name, Algorithm,
            b"rsa-sha1" => Algorithm::RsaSha1,
            b"rsa-sha256" => Algorithm::RsaSha256,
            b"ed25519-sha256" => Algorithm::Ed25519Sha256,
        )
        .copied()
    }

    /// Parses a DKIM2 signature algorithm name (`rsa-sha256`,
    /// `ed25519-sha256` or `mldsa44`). Names are
    /// case-sensitive (draft-ietf-dkim-dkim2-spec Section 2.14), and
    /// `rsa-sha1` is not a DKIM2 algorithm.
    pub fn parse_dkim2(name: &[u8]) -> Option<Self> {
        hashify::map!(name, Algorithm,
            b"rsa-sha256" => Algorithm::RsaSha256,
            b"ed25519-sha256" => Algorithm::Ed25519Sha256,
            b"mldsa44" => Algorithm::MlDsa44,
        )
        .copied()
    }

    /// Returns the lowercase algorithm name used in the `a=` or `s=` tag.
    pub fn name(&self) -> &'static str {
        match self {
            Algorithm::RsaSha1 => "rsa-sha1",
            Algorithm::RsaSha256 => "rsa-sha256",
            Algorithm::Ed25519Sha256 => "ed25519-sha256",
            Algorithm::MlDsa44 => "mldsa44",
        }
    }

    pub(crate) fn is_dkim1(&self) -> bool {
        !matches!(self, Algorithm::MlDsa44)
    }
}

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "rust-crypto")))]
mod test {
    use super::{
        Algorithm, HASH_BUFFER_LEN, HashAlgorithm, HashImpl, Sha1, Sha256, Sha512,
        VerifyingKeyType, write_buffered,
    };
    use crate::{
        dkim::Canonicalization,
        headers::{Writable, Writer},
    };
    use encodify::base64;

    struct Pieces<'a> {
        data: &'a [u8],
        lens: &'a [usize],
    }

    impl Writable for Pieces<'_> {
        fn write(self, writer: &mut impl Writer) {
            let mut rest = self.data;
            for len in self.lens.iter().cycle() {
                let (piece, tail) = rest.split_at((*len).min(rest.len()));
                writer.write(piece);
                rest = tail;
                if rest.is_empty() {
                    break;
                }
            }
        }
    }

    // Buffered writes of any size reach the hash complete and in order.
    #[test]
    fn buffered_hash_matches_single_write() {
        const HALF: usize = HASH_BUFFER_LEN / 2;
        const LENS: &[&[usize]] = &[
            &[1],
            &[0, 3, 7],
            &[63, 64, 65],
            &[1, HALF - 1],
            &[HALF],
            &[HALF, HALF, 1],
            &[HALF + 1, 2],
            &[HASH_BUFFER_LEN - 1, 1, 1],
            &[HASH_BUFFER_LEN],
            &[1, HASH_BUFFER_LEN],
            &[HASH_BUFFER_LEN - 1, HASH_BUFFER_LEN + 1],
            &[5, HASH_BUFFER_LEN * 3, 1],
        ];
        let data: Vec<u8> = (0..HASH_BUFFER_LEN * 5 + 3)
            .map(|pos| (pos % 251) as u8)
            .collect();
        for len in [0, 1, HALF, HASH_BUFFER_LEN, HASH_BUFFER_LEN + 1, data.len()] {
            let data = &data[..len];
            for &lens in LENS {
                let mut out = Vec::new();
                write_buffered(Pieces { data, lens }, &mut out);
                assert_eq!(out, data, "{len} {lens:?}");
                assert_eq!(Sha1::digest(Pieces { data, lens }), Sha1::digest(data));
                assert_eq!(Sha256::digest(Pieces { data, lens }), Sha256::digest(data));
                assert_eq!(Sha512::digest(Pieces { data, lens }), Sha512::digest(data));
                for algorithm in [
                    HashAlgorithm::Sha1,
                    HashAlgorithm::Sha256,
                    HashAlgorithm::Sha512,
                ] {
                    assert_eq!(
                        algorithm.hash(Pieces { data, lens }),
                        algorithm.hash(data),
                        "{len} {lens:?}"
                    );
                }
            }
        }
    }

    // An RSA-SHA1 signature made with openssl verifies as rsa-sha1 only.
    #[test]
    fn rsa_sha1_signature_verifies() {
        const PUBLIC_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAv9XYXG3uK95115mB4nJ37nGeNe2CrARm1agrbcnSk5oIaEfMZLUR/X8gPzoiNHZcfMZEVR6bAytxUhc5EvZIZrjSuEEeny+fFd/cTvcm3cOUUbIaUmSACj0dL2/KwW0LyUaza9z9zor7I5XdIl1M53qVd5GI62XBB76FH+Q0bWPZNkT4NclzTLspD/MTpNCCPhySM4Kdg5CuDczTH4aNzyS0TqgXdtw6A4Sdsp97VXT9fkPW9rso3lrkpsl/9EQ1mR/DWK6PBmRfIuSFuqnLKY6v/z2hXHxF7IoojfZLa2kZr9Aed4l9WheQOTA19k5r2BmlRw/W9CrgCBo0Sdj+KQIDAQAB";
        const SIGNATURE: &str = "QD0i3lNehVAdBNLW1o5WZ9fg1JUHeWxnUq48Oqi8hf80WXBl7e7MBVPhibkEjgoAyU0dsoP8G9sn2BKqKwyD95JXMoDpflCnT3mkdoMcSLw4nG1W6tFmiQUOuHwzyo+0DtkpeH1lGk6J4CDl1+kjzp0+13G2mPG3n9b+zGWeUpIeELb/fQD52vJ5+VA97Lw2JsMttrmKtymPbes1Zinm5q6tMM6CI1BFhZWxUxwDKrKD1ltrchrU84oPNnyJ8EwVEGV2ZMnpSxoXYuDoyAogzKig8LHo3GIectMhGCmqGr0kTSB42zxITrCpJ3Se5K/35H8ZOAFfzIcORcIvVKH7/g==";
        let key = VerifyingKeyType::Rsa
            .verifying_key(&base64::LENIENT.decode(PUBLIC_KEY).unwrap())
            .unwrap();
        let signature = base64::LENIENT.decode(SIGNATURE).unwrap();
        for (algorithm, value, valid) in [
            (Algorithm::RsaSha1, " a@example.org\r\n", true),
            (Algorithm::RsaSha1, " b@example.org\r\n", false),
            (Algorithm::RsaSha256, " a@example.org\r\n", false),
        ] {
            let input = format!("From:{value}");
            let header: (&[u8], &[u8]) = (b"From", value.as_bytes());
            let result = key.verify(
                &mut [header].into_iter(),
                &signature,
                Canonicalization::Simple,
                algorithm,
            );
            assert_eq!(result.is_ok(), valid, "{algorithm:?} {value:?}");
            let result = key.verify_bytes(input.as_bytes(), &signature, algorithm);
            assert_eq!(result.is_ok(), valid, "{algorithm:?} {value:?}");
        }
    }
}
