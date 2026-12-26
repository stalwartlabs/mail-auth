/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

#![no_main]
use libfuzzer_sys::fuzz_target;

use mail_auth::testing::{
    assert_body_diff_matches_full, assert_revisions_match_written, assert_signature_stripped,
};

fuzz_target!(|data: &[u8]| {
    assert_signature_stripped(data);
    assert_revisions_match_written(data);
    assert_body_diff_matches_full(data);
});
