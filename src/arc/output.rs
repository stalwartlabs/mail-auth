/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

use super::{ChainLink, ChainValidation, MAX_ARC_SETS};
use crate::DkimResult;

/// The result of ARC chain validation (RFC 8617, Section 5.2).
///
/// An alias of [`DkimResult`]: `Pass` when the chain validated, `None` when
/// the message has no ARC headers, and `Fail`, `Neutral`, `PermError` or
/// `TempError` carrying the error that stopped validation. See
/// [`MessageAuthenticator::verify_arc`](crate::MessageAuthenticator::verify_arc)
/// for when each variant is returned.
pub type ArcResult = DkimResult;

/// The outcome of ARC chain validation.
///
/// Returned by
/// [`MessageAuthenticator::verify_arc`](crate::MessageAuthenticator::verify_arc)
/// and passed to [`ArcSealer::seal`](super::ArcSealer::seal) and to
/// [`AuthenticationResults::with_arc_result`](crate::AuthenticationResults::with_arc_result).
/// Built from a bare [`ArcResult`] through `From`, with an empty chain.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct ArcOutput<'x> {
    pub(crate) result: ArcResult,
    pub(crate) set: Vec<ChainLink<'x>>,
}

impl ArcOutput<'_> {
    /// Returns the chain validation result.
    pub fn result(&self) -> &ArcResult {
        &self.result
    }

    /// Returns the ARC sets of the incoming chain, oldest (instance 1)
    /// first. Empty when the message has no ARC headers or they could not be
    /// grouped into sets.
    pub fn chain(&self) -> &[ChainLink<'_>] {
        &self.set
    }
}

impl<'x> ArcOutput<'x> {
    pub(crate) fn with_result(mut self, result: ArcResult) -> Self {
        self.result = result;
        self
    }

    /// Returns `true` when a new ARC set may be added.
    ///
    /// This is the case when the message has no chain (the result is `None`
    /// and [`chain`](Self::chain) is empty), or when the newest `ARC-Seal` of
    /// the chain does not carry `cv=fail` (RFC 8617, Section 5.1) and there is
    /// room for another set: a chain has at most 50, numbered 1 to 50
    /// (Section 4.2.1).
    ///
    /// It is `false` when validation stopped before the chain could be read:
    /// more than 50 sets, an ARC header that does not parse, or
    /// `ARC-Message-Signature` headers without the same number of the other
    /// two. The number of the next set is not known then, and a set with
    /// `i=1` and `cv=none` would hide the failure. `ARC-Seal` or
    /// `ARC-Authentication-Results` headers without any
    /// `ARC-Message-Signature` are not detected: validation returns `None`
    /// for them, and this method `true`.
    pub fn can_be_sealed(&self) -> bool {
        self.set
            .last()
            .map_or(self.result == DkimResult::None, |set| {
                set.seal.header.cv != ChainValidation::Fail
                    && self.set.len() < MAX_ARC_SETS
                    && (set.seal.header.i as usize) < MAX_ARC_SETS
            })
    }
}

impl From<ArcResult> for ArcOutput<'_> {
    fn from(result: ArcResult) -> Self {
        ArcOutput {
            result,
            set: Vec::new(),
        }
    }
}

impl Default for ArcOutput<'_> {
    fn default() -> Self {
        Self {
            result: DkimResult::None,
            set: Vec::new(),
        }
    }
}
