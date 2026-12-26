/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

//! Digests of a parsed message, computed when they are first needed.

#[cfg(feature = "arc")]
use crate::arc;
use crate::{
    crypto::{HashAlgorithm, HashOutput},
    dkim::{self, Canonicalization},
    dkim2::{
        Dkim2Hash,
        canonicalize::{DigestRefs, Digests},
    },
};
use std::{fmt, iter::successors, sync::OnceLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BodyHashKey {
    pub(crate) canonicalization: Canonicalization,
    pub(crate) algorithm: HashAlgorithm,
    pub(crate) limit: u64,
}

impl From<&dkim::Signature> for BodyHashKey {
    fn from(signature: &dkim::Signature) -> Self {
        BodyHashKey {
            canonicalization: signature.cb,
            algorithm: signature.a.into(),
            limit: signature.l,
        }
    }
}

#[cfg(feature = "arc")]
impl From<&arc::Signature> for BodyHashKey {
    fn from(signature: &arc::Signature) -> Self {
        BodyHashKey {
            canonicalization: signature.cb,
            algorithm: signature.a.into(),
            limit: signature.l,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DigestKey {
    Body(BodyHashKey),
    Dkim2Headers(Dkim2Hash),
}

impl DigestKey {
    pub(crate) fn dkim2_body(hash: Dkim2Hash) -> Self {
        DigestKey::Body(BodyHashKey {
            canonicalization: Canonicalization::Simple,
            algorithm: hash.algorithm(),
            limit: 0,
        })
    }
}

#[derive(Default)]
pub(crate) struct UnsharedDigests {
    pub(crate) headers: Digests,
    pub(crate) body: Digests,
}

#[derive(Clone, Default)]
pub(crate) struct DigestCache(OnceLock<Box<CachedDigest>>);

#[derive(Clone)]
struct CachedDigest {
    key: DigestKey,
    digest: HashOutput,
    next: DigestCache,
}

impl DigestCache {
    fn iter(&self) -> impl Iterator<Item = &CachedDigest> {
        successors(self.0.get(), |cached| cached.next.0.get()).map(Box::as_ref)
    }

    pub(crate) fn get_or_compute(
        &self,
        key: BodyHashKey,
        compute: impl FnOnce() -> HashOutput,
    ) -> &HashOutput {
        let key = DigestKey::Body(key);
        match self.get(key) {
            Some(digest) => digest,
            None => self.insert(key, compute()),
        }
    }

    pub(crate) fn dkim2<'x>(
        &'x self,
        wanted: [bool; Dkim2Hash::COUNT],
        unshared: Option<&'x mut Digests>,
        key: impl Fn(Dkim2Hash) -> DigestKey,
        compute: impl FnOnce([bool; Dkim2Hash::COUNT]) -> Digests,
    ) -> DigestRefs<'x> {
        let mut digests = [None; Dkim2Hash::COUNT];
        let mut missing = wanted;
        for ((digest, missing), hash) in digests.iter_mut().zip(&mut missing).zip(Dkim2Hash::ALL) {
            if *missing && let Some(cached) = self.get(key(hash)) {
                *digest = Some(cached.as_ref());
                *missing = false;
            }
        }
        if !missing.contains(&true) {
            return digests;
        }
        let computed = compute(missing);
        if let Some(unshared) = unshared {
            *unshared = computed;
            for (digest, computed) in digests.iter_mut().zip(&*unshared) {
                *digest = digest.or(computed.as_ref().map(AsRef::as_ref));
            }
        } else {
            for ((digest, computed), hash) in digests.iter_mut().zip(computed).zip(Dkim2Hash::ALL) {
                if let Some(computed) = computed {
                    *digest = Some(self.insert(key(hash), computed).as_ref());
                }
            }
        }
        digests
    }

    pub(crate) fn copy_dkim2_bodies(&self, other: &DigestCache) {
        for key in Dkim2Hash::ALL.map(DigestKey::dkim2_body) {
            if let Some(digest) = other.get(key) {
                self.insert(key, digest.clone());
            }
        }
    }

    pub(crate) fn get(&self, key: DigestKey) -> Option<&HashOutput> {
        self.iter()
            .find(|cached| cached.key == key)
            .map(|cached| &cached.digest)
    }

    fn insert(&self, key: DigestKey, digest: HashOutput) -> &HashOutput {
        let mut slot = self;
        loop {
            let cached = slot.0.get_or_init(|| {
                Box::new(CachedDigest {
                    key,
                    digest: digest.clone(),
                    next: DigestCache::default(),
                })
            });
            if cached.key == key {
                return &cached.digest;
            }
            slot = &cached.next;
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.iter().count()
    }
}

impl PartialEq for DigestCache {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for DigestCache {}

impl fmt::Debug for DigestCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DigestCache")
    }
}
