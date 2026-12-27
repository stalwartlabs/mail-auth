/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

use super::{Macro, Mechanism, Qualifier, SpfIdentity, SpfRecord, macros::CheckValues};
use crate::DnsError;
use crate::Instant;
use crate::dns::{DnsCache, Negative};
use crate::{
    Error, MessageAuthenticator, Parameters, RecordSet, ResolverCache, SpfOutput, SpfResult,
    dns::cache::NoCache,
};
use std::borrow::Cow;
use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::{Pin, pin};
use std::sync::OnceLock;
use std::time::Duration;

/// Input of an SPF check: the client IP, the identity to check and the
/// values used for macro expansion.
///
/// Built with [`SpfParameters::helo`], [`SpfParameters::mail_from`],
/// [`SpfParameters::helo_and_mail_from`] or [`SpfParameters::new`], and
/// passed to [`MessageAuthenticator::verify_spf`] or
/// [`MessageAuthenticator::check_host`], optionally wrapped in [`Parameters`]
/// to supply a DNS cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpfParameters<'x> {
    ip: IpAddr,
    domain: &'x str,
    helo_domain: &'x str,
    host_domain: &'x str,
    sender: Sender<'x>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sender<'x> {
    Helo,
    MailFrom(&'x str),
    Full(&'x str),
}

#[allow(clippy::iter_skip_zero)]
impl MessageAuthenticator {
    /// Verifies the SPF identities of an SMTP session (RFC 7208).
    ///
    /// With parameters built by [`SpfParameters::helo_and_mail_from`] (or
    /// [`SpfParameters::new`]), the HELO identity is checked first. Its output
    /// is returned when the result is `fail` or the sender is empty;
    /// otherwise the MAIL FROM identity is checked and its output returned.
    /// With parameters built by [`SpfParameters::helo`] or
    /// [`SpfParameters::mail_from`], a single [`check_host`] is run for that
    /// identity.
    ///
    /// The DNS lookups performed are those of [`check_host`], once per
    /// identity checked. See [`SpfResult`] for the meaning of each result.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use mail_auth::{MessageAuthenticator, SpfResult, spf::verify::SpfParameters};
    ///
    /// # async fn run(authenticator: &MessageAuthenticator) {
    /// let output = authenticator
    ///     .verify_spf(SpfParameters::helo_and_mail_from(
    ///         "192.0.2.1".parse().unwrap(),
    ///         "mx.example.org",
    ///         "mx.my-host.org",
    ///         "sender@example.org",
    ///     ))
    ///     .await;
    ///
    /// if output.result() == SpfResult::Fail {
    ///     println!("rejected: {:?}", output.explanation());
    /// }
    /// # }
    /// ```
    ///
    /// [`check_host`]: MessageAuthenticator::check_host
    pub async fn verify_spf<'x, C>(
        &self,
        params: impl Into<Parameters<'x, SpfParameters<'x>, C>>,
    ) -> SpfOutput
    where
        C: DnsCache + 'x,
    {
        let params = params.into();
        match &params.input.sender {
            Sender::Full(sender) => {
                let helo_output = self
                    .check_host(params.clone_with(SpfParameters::helo(
                        params.input.ip,
                        params.input.helo_domain,
                        params.input.host_domain,
                    )))
                    .await;
                if sender.is_empty() || helo_output.result() == SpfResult::Fail {
                    helo_output
                } else {
                    self.check_host(params.clone_with(SpfParameters::mail_from(
                        params.input.ip,
                        params.input.helo_domain,
                        params.input.host_domain,
                        sender,
                    )))
                    .await
                }
            }
            _ => self.check_host(params).await,
        }
    }

    /// Runs the `check_host()` function (RFC 7208, Section 4) for a single
    /// identity.
    ///
    /// Evaluates the SPF record of the parameters' domain against the client
    /// IP. The DNS lookups performed are:
    ///
    /// - TXT for the `v=spf1` record of the domain, and of every `include:`
    ///   and `redirect=` target.
    /// - A or AAAA (depending on the client IP family) for the `a`, `mx` and
    ///   `ptr` mechanisms.
    /// - A, also for IPv6 clients, for the `exists` mechanism.
    /// - MX for the `mx` mechanism.
    /// - PTR for the `ptr` mechanism and the `p` macro.
    /// - TXT for the `exp=` explanation, only on a `fail` result.
    ///
    /// The number of DNS-querying mechanisms and modifiers is limited to 10
    /// and the whole evaluation to 20 seconds, counted from the first lookup
    /// that has to wait for an answer; an `mx` mechanism may resolve at most
    /// 10 exchanges. At most two mechanisms may find no DNS record at
    /// all ("void lookups"): an `a`, `mx` or `ptr` without records of the
    /// client's IP family, or an `exists` that does not match. Exceeding a
    /// limit yields `permerror`, or `temperror` for the 20 seconds.
    ///
    /// The returned [`SpfOutput`] holds one of:
    ///
    /// - [`SpfResult::None`]: the domain is not a valid name or publishes no
    ///   SPF record.
    /// - [`SpfResult::Pass`], [`SpfResult::Fail`], [`SpfResult::SoftFail`] or
    ///   [`SpfResult::Neutral`]: the qualifier of the first matching
    ///   directive, or `neutral` when none matches.
    /// - [`SpfResult::TempError`]: a DNS lookup failed transiently, or the
    ///   evaluation took longer than 20 seconds.
    /// - [`SpfResult::PermError`]: a record could not be parsed, an
    ///   `include:` or `redirect=` target has no record, or a limit was
    ///   exceeded.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use mail_auth::{MessageAuthenticator, spf::verify::SpfParameters};
    ///
    /// # async fn run(authenticator: &MessageAuthenticator) {
    /// let output = authenticator
    ///     .check_host(SpfParameters::new(
    ///         "192.0.2.1".parse().unwrap(),
    ///         "example.org",
    ///         "mx.example.org",
    ///         "mx.my-host.org",
    ///         "sender@example.org",
    ///     ))
    ///     .await;
    /// println!("spf={} domain={}", output.result(), output.domain());
    /// # }
    /// ```
    pub async fn check_host<'x, C>(
        &self,
        params: impl Into<Parameters<'x, SpfParameters<'x>, C>>,
    ) -> SpfOutput
    where
        C: DnsCache + 'x,
    {
        let waiting_since = OnceLock::new();
        let params = params.into();
        let evaluation = pin!(self.evaluate_host(&params, &waiting_since));
        record_first_wait(evaluation, &waiting_since).await
    }

    #[allow(clippy::while_let_on_iterator)]
    #[allow(clippy::iter_skip_zero)]
    async fn evaluate_host<'x, C>(
        &self,
        params: &Parameters<'x, SpfParameters<'x>, C>,
        waiting_since: &OnceLock<Instant>,
    ) -> SpfOutput
    where
        C: DnsCache + 'x,
    {
        let domain = params.input.domain;
        let ip = match params.input.ip {
            IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
            ip => ip,
        };
        let (sender, identity) = match &params.input.sender {
            Sender::Helo => ("", SpfIdentity::Helo),
            Sender::MailFrom(sender) | Sender::Full(sender) => (*sender, SpfIdentity::MailFrom),
        };

        let output = SpfOutput::new(domain.to_string()).with_identity(identity);
        if !is_valid_domain(domain) {
            return output.with_result(SpfResult::None);
        }
        let values = CheckValues {
            ip,
            sender,
            checked_domain: domain,
            helo_domain: params.input.helo_domain,
            host_domain: params.input.host_domain,
            validated_domain: UNKNOWN,
            domain,
        };
        let mut validated_domain = Cow::Borrowed(UNKNOWN);
        let mut validated_for: Option<String> = None;

        let mut lookup_limit = LookupLimit::new(waiting_since);
        let mut spf_record = match self
            .txt_lookup::<SpfRecord>(domain, params.txt_cache())
            .await
        {
            Ok(spf_record) => spf_record,
            Err(err) => return output.with_result(err.into()),
        };

        let mut domain = Cow::Borrowed(domain);
        let mut include_stack = Vec::new();

        let mut result = None;
        let mut directives = spf_record.directives.iter().enumerate().skip(0);

        let result = 'evaluate: loop {
            while let Some((pos, directive)) = directives.next() {
                if directive.mechanism.needs_ptr() && validated_for.as_deref() != Some(&*domain) {
                    if let Err(result) = lookup_limit.count_lookup() {
                        break 'evaluate Some(result);
                    }
                    validated_domain = self.validated_domain(params, ip, &domain).await;
                    validated_for = Some(domain.to_string());
                }

                let mut is_void = false;
                let matches = match &directive.mechanism {
                    Mechanism::All => true,
                    Mechanism::Ip4 { addr, mask } => ip.matches_ipv4_mask(addr, *mask),
                    Mechanism::Ip6 { addr, mask } => ip.matches_ipv6_mask(addr, *mask),
                    Mechanism::A {
                        macro_string,
                        ip4_mask,
                        ip6_mask,
                    } => {
                        if let Err(result) = lookup_limit.count_lookup() {
                            break 'evaluate Some(result);
                        }
                        match self
                            .ip_matches(
                                macro_string
                                    .expand(values.at(&domain, &validated_domain), &domain, true)
                                    .as_ref(),
                                ip,
                                *ip4_mask,
                                *ip6_mask,
                                params.ipv4_cache(),
                                params.ipv6_cache(),
                            )
                            .await
                        {
                            Ok(matches) => matches,
                            Err(Error::Dns(DnsError::RecordNotFound(_))) => {
                                is_void = true;
                                false
                            }
                            Err(_) => {
                                break 'evaluate Some(SpfResult::TempError);
                            }
                        }
                    }
                    Mechanism::Mx {
                        macro_string,
                        ip4_mask,
                        ip6_mask,
                    } => {
                        if let Err(result) = lookup_limit.count_lookup() {
                            break 'evaluate Some(result);
                        }

                        let mut matches = false;
                        is_void = true;
                        match self
                            .mx_lookup(
                                &*macro_string.expand(
                                    values.at(&domain, &validated_domain),
                                    &domain,
                                    true,
                                ),
                                params.mx_cache(),
                            )
                            .await
                        {
                            Ok(records) => {
                                for (mx_num, exchange) in records
                                    .records
                                    .iter()
                                    .flat_map(|mx| mx.exchanges.iter())
                                    .enumerate()
                                {
                                    if mx_num > 9 {
                                        break 'evaluate Some(SpfResult::PermError);
                                    }

                                    match self
                                        .ip_matches(
                                            exchange,
                                            ip,
                                            *ip4_mask,
                                            *ip6_mask,
                                            params.ipv4_cache(),
                                            params.ipv6_cache(),
                                        )
                                        .await
                                    {
                                        Ok(true) => {
                                            is_void = false;
                                            matches = true;
                                            break;
                                        }
                                        Ok(false) => is_void = false,
                                        Err(Error::Dns(DnsError::RecordNotFound(_))) => (),
                                        Err(_) => {
                                            break 'evaluate Some(SpfResult::TempError);
                                        }
                                    }
                                }
                            }
                            Err(Error::Dns(DnsError::RecordNotFound(_))) => (),
                            Err(_) => {
                                break 'evaluate Some(SpfResult::TempError);
                            }
                        }
                        matches
                    }
                    Mechanism::Include { macro_string } => {
                        if let Err(result) = lookup_limit.count_lookup() {
                            break 'evaluate Some(result);
                        }

                        let target_name = macro_string.expand(
                            values.at(&domain, &validated_domain),
                            &domain,
                            true,
                        );
                        let included = self
                            .txt_lookup::<SpfRecord>(&*target_name, params.txt_cache())
                            .await;
                        match included {
                            Ok(included_spf) => {
                                let new_domain = Cow::Owned(target_name.into_owned());
                                include_stack.push((
                                    std::mem::replace(&mut spf_record, included_spf),
                                    pos,
                                    domain,
                                ));
                                directives = spf_record.directives.iter().enumerate().skip(0);
                                domain = new_domain;
                                continue;
                            }
                            Err(
                                Error::Dns(DnsError::RecordNotFound(_))
                                | Error::Dns(DnsError::InvalidRecordType)
                                | Error::Parse,
                            ) => {
                                break 'evaluate Some(SpfResult::PermError);
                            }
                            Err(_) => {
                                break 'evaluate Some(SpfResult::TempError);
                            }
                        }
                    }
                    Mechanism::Ptr { macro_string } => {
                        if let Err(result) = lookup_limit.count_lookup() {
                            break 'evaluate Some(result);
                        }

                        let target_name = macro_string.expand(
                            values.at(&domain, &validated_domain),
                            &domain,
                            true,
                        );
                        let target_addr = to_lowercase(target_name.as_ref());
                        let target_addr = target_addr
                            .strip_suffix('.')
                            .unwrap_or(target_addr.as_ref());
                        let mut matches = false;

                        let records = self.ptr_lookup(ip, params.ptr_cache()).await;
                        is_void = matches!(records, Err(Error::Dns(DnsError::RecordNotFound(_))));
                        if let Ok(records) = records {
                            for record in records.records.iter().take(MAX_PTR_NAMES) {
                                if let Ok(true) = self
                                    .ip_matches(
                                        record,
                                        ip,
                                        u32::MAX,
                                        u128::MAX,
                                        params.ipv4_cache(),
                                        params.ipv6_cache(),
                                    )
                                    .await
                                {
                                    let record =
                                        record.strip_suffix('.').unwrap_or(record.as_ref());
                                    matches = record == target_addr
                                        || record
                                            .strip_suffix(target_addr)
                                            .is_some_and(|prefix| prefix.ends_with('.'));
                                    if matches {
                                        break;
                                    }
                                }
                            }
                        }
                        matches
                    }
                    Mechanism::Exists { macro_string } => {
                        if let Err(result) = lookup_limit.count_lookup() {
                            break 'evaluate Some(result);
                        }

                        if let Ok(exists) = self
                            .ipv4_exists(
                                &*macro_string.expand(
                                    values.at(&domain, &validated_domain),
                                    &domain,
                                    true,
                                ),
                                params.ipv4_cache(),
                            )
                            .await
                        {
                            is_void = !exists;
                            exists
                        } else {
                            break 'evaluate Some(SpfResult::TempError);
                        }
                    }
                };

                if is_void && !lookup_limit.can_be_void() {
                    break 'evaluate Some(SpfResult::PermError);
                }
                if matches {
                    result = Some((&directive.qualifier).into());
                    break;
                }
            }

            if let (Some(macro_string), None) = (&spf_record.redirect, &result) {
                if let Err(result) = lookup_limit.count_lookup() {
                    break 'evaluate Some(result);
                }
                if macro_string.needs_ptr() && validated_for.as_deref() != Some(&*domain) {
                    if let Err(result) = lookup_limit.count_lookup() {
                        break 'evaluate Some(result);
                    }
                    validated_domain = self.validated_domain(params, ip, &domain).await;
                    validated_for = Some(domain.to_string());
                }

                let target_name =
                    macro_string.expand(values.at(&domain, &validated_domain), &domain, true);
                let redirect = self
                    .txt_lookup::<SpfRecord>(&*target_name, params.txt_cache())
                    .await;
                match redirect {
                    Ok(redirect_spf) => {
                        let new_domain = Cow::Owned(target_name.into_owned());
                        spf_record = redirect_spf;
                        directives = spf_record.directives.iter().enumerate().skip(0);
                        domain = new_domain;
                        continue;
                    }
                    Err(
                        Error::Dns(DnsError::RecordNotFound(_))
                        | Error::Dns(DnsError::InvalidRecordType)
                        | Error::Parse,
                    ) => {
                        break 'evaluate Some(SpfResult::PermError);
                    }
                    Err(_) => {
                        break 'evaluate Some(SpfResult::TempError);
                    }
                }
            }

            while let Some((prev_record, prev_pos, prev_domain)) = include_stack.pop() {
                spf_record = prev_record;
                directives = spf_record.directives.iter().enumerate().skip(prev_pos);
                let qualifier = directives.next().map(|(_, directive)| &directive.qualifier);
                domain = prev_domain;

                if matches!(result, Some(SpfResult::Pass)) {
                    if let Some(qualifier) = qualifier {
                        result = Some(qualifier.into());
                    }
                } else {
                    result = None;
                    continue 'evaluate;
                }
            }
            break result;
        };

        if let (Some(macro_string), Some(SpfResult::Fail)) = (&spf_record.exp, &result) {
            let mut is_validated = validated_for.as_deref() == Some(&*domain);
            if !is_validated && macro_string.needs_ptr() {
                validated_domain = self.validated_domain(params, ip, &domain).await;
                is_validated = true;
            }
            let Ok(macro_string) = self
                .txt_lookup::<Macro>(
                    macro_string.expand(values.at(&domain, &validated_domain), &domain, true),
                    params.txt_cache(),
                )
                .await
            else {
                return output.with_result(SpfResult::Fail).with_report(&spf_record);
            };
            if !is_validated && macro_string.needs_ptr() {
                validated_domain = self.validated_domain(params, ip, &domain).await;
            }
            return output
                .with_result(SpfResult::Fail)
                .with_explanation(
                    macro_string
                        .expand(values.at(&domain, &validated_domain), &domain, false)
                        .into_owned(),
                )
                .with_report(&spf_record);
        }

        let checked_record = include_stack
            .first()
            .map_or(&spf_record, |(checked_record, _, _)| checked_record);
        output
            .with_result(result.unwrap_or(SpfResult::Neutral))
            .with_report(checked_record)
    }

    async fn validated_domain<'x, C: DnsCache>(
        &self,
        params: &Parameters<'x, SpfParameters<'x>, C>,
        ip: IpAddr,
        domain: &str,
    ) -> Cow<'static, [u8]> {
        let Ok(records) = self.ptr_lookup(ip, params.ptr_cache()).await else {
            return Cow::Borrowed(UNKNOWN);
        };
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        let mut validated: Option<(&str, PtrRank)> = None;
        for record in records.records.iter().take(MAX_PTR_NAMES) {
            let name = record.strip_suffix('.').unwrap_or(record);
            let rank = PtrRank::new(name, domain);
            if validated.is_some_and(|(_, best)| best <= rank) {
                continue;
            }
            if let Ok(true) = self
                .ip_matches(
                    record,
                    ip,
                    u32::MAX,
                    u128::MAX,
                    params.ipv4_cache(),
                    params.ipv6_cache(),
                )
                .await
            {
                validated = Some((name, rank));
                if rank == PtrRank::Domain {
                    break;
                }
            }
        }
        validated.map_or(Cow::Borrowed(UNKNOWN), |(name, _)| {
            Cow::Owned(name.as_bytes().to_vec())
        })
    }

    async fn ip_matches(
        &self,
        target_name: &str,
        ip: IpAddr,
        ip4_mask: u32,
        ip6_mask: u128,
        cache_ipv4: Option<&impl ResolverCache<Box<str>, Result<RecordSet<Ipv4Addr>, Negative>>>,
        cache_ipv6: Option<&impl ResolverCache<Box<str>, Result<RecordSet<Ipv6Addr>, Negative>>>,
    ) -> crate::Result<bool> {
        Ok(match ip {
            IpAddr::V4(ip) => self
                .ipv4_lookup(target_name, cache_ipv4)
                .await?
                .records
                .iter()
                .any(|addr| ip.matches_ipv4_mask(addr, ip4_mask)),
            IpAddr::V6(ip) => self
                .ipv6_lookup(target_name, cache_ipv6)
                .await?
                .records
                .iter()
                .any(|addr| ip.matches_ipv6_mask(addr, ip6_mask)),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PtrRank {
    Domain,
    Subdomain,
    Other,
}

impl PtrRank {
    fn new(name: &str, domain: &str) -> Self {
        match name
            .len()
            .checked_sub(domain.len())
            .and_then(|split| name.split_at_checked(split))
        {
            Some(("", suffix)) if suffix.eq_ignore_ascii_case(domain) => PtrRank::Domain,
            Some((prefix, suffix))
                if prefix.ends_with('.') && suffix.eq_ignore_ascii_case(domain) =>
            {
                PtrRank::Subdomain
            }
            _ => PtrRank::Other,
        }
    }
}

fn is_valid_domain(domain: &str) -> bool {
    let name = domain.strip_suffix('.').unwrap_or(domain);
    let Some((labels, top_label)) = name.rsplit_once('.') else {
        return false;
    };
    domain.len() <= MAX_DOMAIN_LEN
        && labels.split('.').all(is_valid_label)
        && is_valid_label(top_label)
        && !top_label.starts_with('-')
        && !top_label.ends_with('-')
        && top_label.chars().any(char::is_alphabetic)
        && top_label
            .chars()
            .all(|ch| ch.is_alphanumeric() || ch == '-')
}

fn is_valid_label(label: &str) -> bool {
    !label.is_empty() && label.chars().count() <= MAX_LABEL_LEN
}

fn to_lowercase(value: &str) -> Cow<'_, str> {
    if value.is_ascii() {
        if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
            Cow::Owned(value.to_ascii_lowercase())
        } else {
            Cow::Borrowed(value)
        }
    } else {
        Cow::Owned(value.to_lowercase())
    }
}

impl<'x> SpfParameters<'x> {
    /// Checks the HELO identity (RFC 7208, Section 2.3).
    ///
    /// The SPF record of `helo_domain` is evaluated with `<sender>` set to
    /// `postmaster@<helo_domain>`. `host_domain` is the name of the host
    /// performing the check (the `r` macro).
    pub fn helo(ip: IpAddr, helo_domain: &'x str, host_domain: &'x str) -> SpfParameters<'x> {
        SpfParameters {
            ip,
            domain: helo_domain,
            helo_domain,
            host_domain,
            sender: Sender::Helo,
        }
    }

    /// Checks the MAIL FROM identity (RFC 7208, Section 2.4).
    ///
    /// The SPF record of the domain of `sender` is evaluated; when `sender`
    /// has no `@`, `helo_domain` is used instead. An empty `sender` (null
    /// reverse-path) is replaced by `postmaster@<domain>`. `host_domain` is
    /// the name of the host performing the check (the `r` macro).
    pub fn mail_from(
        ip: IpAddr,
        helo_domain: &'x str,
        host_domain: &'x str,
        sender: &'x str,
    ) -> SpfParameters<'x> {
        SpfParameters {
            ip,
            domain: sender.rsplit_once('@').map_or(helo_domain, |(_, d)| d),
            helo_domain,
            host_domain,
            sender: Sender::MailFrom(sender),
        }
    }

    /// Checks the HELO identity and then, unless it fails, the MAIL FROM
    /// identity.
    ///
    /// Only [`MessageAuthenticator::verify_spf`] runs both checks; given to
    /// [`MessageAuthenticator::check_host`], these parameters check the MAIL
    /// FROM identity alone. Arguments are those of [`SpfParameters::mail_from`].
    pub fn helo_and_mail_from(
        ip: IpAddr,
        helo_domain: &'x str,
        host_domain: &'x str,
        sender: &'x str,
    ) -> SpfParameters<'x> {
        SpfParameters {
            ip,
            domain: sender.rsplit_once('@').map_or(helo_domain, |(_, d)| d),
            helo_domain,
            host_domain,
            sender: Sender::Full(sender),
        }
    }

    /// Parameters for [`MessageAuthenticator::check_host`].
    ///
    /// - `ip`: the SMTP client IP address (`<ip>`).
    /// - `domain`: the domain whose SPF record is evaluated (`<domain>`).
    /// - `helo_domain`: the domain given in the HELO or EHLO command.
    /// - `host_domain`: the name of the host performing the check (the `r` macro).
    /// - `sender`: the MAIL FROM address (`<sender>`); an empty string is
    ///   replaced by `postmaster@<domain>`.
    ///
    /// Given to [`MessageAuthenticator::verify_spf`], these parameters behave
    /// like [`SpfParameters::helo_and_mail_from`] and `domain` is ignored.
    pub fn new(
        ip: IpAddr,
        domain: &'x str,
        helo_domain: &'x str,
        host_domain: &'x str,
        sender: &'x str,
    ) -> Self {
        SpfParameters {
            ip,
            domain,
            helo_domain,
            host_domain,
            sender: Sender::Full(sender),
        }
    }

    pub(crate) fn ip(&self) -> IpAddr {
        self.ip
    }

    pub(crate) fn helo_domain(&self) -> &'x str {
        self.helo_domain
    }

    pub(crate) fn host_domain(&self) -> &'x str {
        self.host_domain
    }

    pub(crate) fn mail_from_address(&self) -> Option<&'x str> {
        match self.sender {
            Sender::Helo => None,
            Sender::MailFrom(sender) | Sender::Full(sender) => Some(sender),
        }
    }
}

impl<'x> From<SpfParameters<'x>> for Parameters<'x, SpfParameters<'x>, NoCache> {
    fn from(params: SpfParameters<'x>) -> Self {
        Parameters::new(params)
    }
}

trait IpMask {
    fn matches_ipv4_mask(&self, addr: &Ipv4Addr, mask: u32) -> bool;
    fn matches_ipv6_mask(&self, addr: &Ipv6Addr, mask: u128) -> bool;
}

impl IpMask for IpAddr {
    fn matches_ipv4_mask(&self, addr: &Ipv4Addr, mask: u32) -> bool {
        u32::from_be_bytes(match &self {
            IpAddr::V4(ip) => ip.octets(),
            IpAddr::V6(ip) => {
                if let Some(ip) = ip.to_ipv4_mapped() {
                    ip.octets()
                } else {
                    return false;
                }
            }
        }) & mask
            == u32::from_be_bytes(addr.octets()) & mask
    }

    fn matches_ipv6_mask(&self, addr: &Ipv6Addr, mask: u128) -> bool {
        match self {
            IpAddr::V6(ip) => ip.matches_ipv6_mask(addr, mask),
            IpAddr::V4(_) => false,
        }
    }
}

impl IpMask for Ipv6Addr {
    fn matches_ipv6_mask(&self, addr: &Ipv6Addr, mask: u128) -> bool {
        u128::from_be_bytes(self.octets()) & mask == u128::from_be_bytes(addr.octets()) & mask
    }

    fn matches_ipv4_mask(&self, _addr: &Ipv4Addr, _mask: u32) -> bool {
        unimplemented!()
    }
}

impl IpMask for Ipv4Addr {
    fn matches_ipv4_mask(&self, addr: &Ipv4Addr, mask: u32) -> bool {
        u32::from_be_bytes(self.octets()) & mask == u32::from_be_bytes(addr.octets()) & mask
    }

    fn matches_ipv6_mask(&self, _addr: &Ipv6Addr, _mask: u128) -> bool {
        unimplemented!()
    }
}

impl From<&Qualifier> for SpfResult {
    fn from(q: &Qualifier) -> Self {
        match q {
            Qualifier::Pass => SpfResult::Pass,
            Qualifier::Fail => SpfResult::Fail,
            Qualifier::SoftFail => SpfResult::SoftFail,
            Qualifier::Neutral => SpfResult::Neutral,
        }
    }
}

impl From<Error> for SpfResult {
    fn from(err: Error) -> Self {
        match err {
            Error::Dns(DnsError::RecordNotFound(_)) | Error::Dns(DnsError::InvalidRecordType) => {
                SpfResult::None
            }
            Error::Parse => SpfResult::PermError,
            _ => SpfResult::TempError,
        }
    }
}

const MAX_PTR_NAMES: usize = 10;
const MAX_LOOKUPS: u32 = 10;
const MAX_VOID_LOOKUPS: u32 = 2;
const MAX_TIME: Duration = Duration::from_secs(20);
pub(super) const MAX_DOMAIN_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 63;
const UNKNOWN: &[u8] = b"unknown";

fn record_first_wait<F: Future>(
    mut evaluation: Pin<&mut F>,
    waiting_since: &OnceLock<Instant>,
) -> impl Future<Output = F::Output> {
    poll_fn(move |cx| {
        let poll = evaluation.as_mut().poll(cx);
        if poll.is_pending() {
            waiting_since.get_or_init(Instant::now);
        }
        poll
    })
}

struct LookupLimit<'x> {
    num_lookups: u32,
    num_void_lookups: u32,
    waiting_since: &'x OnceLock<Instant>,
}

impl<'x> LookupLimit<'x> {
    pub fn new(waiting_since: &'x OnceLock<Instant>) -> Self {
        LookupLimit {
            num_lookups: 1,
            num_void_lookups: 0,
            waiting_since,
        }
    }

    #[inline(always)]
    fn count_lookup(&mut self) -> Result<(), SpfResult> {
        if self.num_lookups > MAX_LOOKUPS {
            Err(SpfResult::PermError)
        } else if self
            .waiting_since
            .get()
            .is_some_and(|since| since.elapsed() >= MAX_TIME)
        {
            Err(SpfResult::TempError)
        } else {
            self.num_lookups += 1;
            Ok(())
        }
    }

    fn can_be_void(&mut self) -> bool {
        self.num_void_lookups += 1;
        self.num_void_lookups <= MAX_VOID_LOOKUPS
    }
}

#[cfg(test)]
#[allow(unused)]
mod test {

    use std::{
        fs,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        path::PathBuf,
        pin::pin,
        sync::OnceLock,
        time::{Duration, Instant},
    };

    use crate::{
        MessageAuthenticator, Mx, SpfResult,
        dns::cache::test::DummyCaches,
        parse::TxtRecordParser,
        spf::{Macro, SpfRecord},
    };

    use super::{
        LookupLimit, MAX_LOOKUPS, MAX_TIME, SpfParameters, is_valid_domain, record_first_wait,
    };

    // Too many lookups are a permerror and too much time is a temperror (RFC 7208 4.6.4).
    #[test]
    fn spf_lookup_limits() {
        let waiting_since = OnceLock::new();
        let mut limit = LookupLimit::new(&waiting_since);
        for _ in 0..MAX_LOOKUPS {
            assert_eq!(limit.count_lookup(), Ok(()));
        }
        assert_eq!(limit.count_lookup(), Err(SpfResult::PermError));

        let mut limit = LookupLimit::new(&waiting_since);
        assert_eq!(limit.count_lookup(), Ok(()));
        waiting_since
            .set(Instant::now().checked_sub(MAX_TIME).unwrap())
            .unwrap();
        assert_eq!(limit.count_lookup(), Err(SpfResult::TempError));
    }

    // The time starts when the evaluation waits for the first time, and is not started again.
    #[tokio::test]
    async fn spf_time_limit() {
        let waiting_since = OnceLock::new();
        record_first_wait(pin!(async {}), &waiting_since).await;
        assert_eq!(waiting_since.get(), None);

        record_first_wait(
            pin!(async {
                tokio::task::yield_now().await;
                let first = waiting_since.get().copied();
                assert!(first.is_some());
                tokio::time::sleep(Duration::from_millis(2)).await;
                assert_eq!(waiting_since.get().copied(), first);
            }),
            &waiting_since,
        )
        .await;

        let resolver = MessageAuthenticator::new_system_conf().unwrap();
        let caches = DummyCaches::new();
        caches.txt_add(
            "slow.org".to_string(),
            SpfRecord::parse(b"v=spf1 a -all"),
            Instant::now() + Duration::from_secs(30),
        );
        let expired = OnceLock::from(Instant::now().checked_sub(MAX_TIME).unwrap());
        for (waiting_since, result) in [
            (&waiting_since, SpfResult::Fail),
            (&expired, SpfResult::TempError),
        ] {
            let output = resolver
                .evaluate_host(
                    &caches.parameters(SpfParameters::helo(
                        "192.0.2.1".parse().unwrap(),
                        "slow.org",
                        "localdomain.org",
                    )),
                    waiting_since,
                )
                .await;
            assert_eq!(output.result(), result);
        }
    }

    // Malformed or non multi-label domains return none before any lookup (RFC 7208 4.3).
    #[test]
    fn spf_valid_domain() {
        for domain in [
            "example.com",
            "example.com.",
            "mail.example-1.com",
            "_spf.example.com",
            "xn--bcher-kva.example",
            "bücher.example",
        ] {
            assert!(is_valid_domain(domain), "{domain}");
        }
        for domain in [
            "",
            ".",
            "localhost",
            "A...example.com",
            ".example.com",
            "example..com",
            "[1.2.3.5]",
            "1.2.3.5",
            "example.123",
            "example.-com",
            "example.com-",
            "example.com..",
        ] {
            assert!(!is_valid_domain(domain), "{domain}");
        }
        assert!(is_valid_domain(&format!("{}.com", "a".repeat(63))));
        assert!(!is_valid_domain(&format!("{}.com", "a".repeat(64))));
    }

    // The ra= of an included record is ignored, also when its evaluation ends in an error (RFC 6652 3).
    #[tokio::test]
    async fn spf_report_address() {
        let resolver = MessageAuthenticator::new_system_conf().unwrap();
        let valid_until = Instant::now() + Duration::from_secs(30);
        let caches = DummyCaches::new();
        for (name, record) in [
            ("loop.org", "v=spf1 include:loop.org ra=inner"),
            ("missing.org", "v=spf1 include:none.org ra=inner"),
            ("temp.org", "v=spf1 a:_dns_error.org ra=inner"),
            ("fail.org", "v=spf1 -all ra=inner"),
            ("toloop.org", "v=spf1 redirect=loop.org ra=inner"),
            ("a1.org", "v=spf1 include:loop.org -all ra=outer"),
            ("a2.org", "v=spf1 include:missing.org -all ra=outer"),
            ("a3.org", "v=spf1 include:temp.org -all ra=outer"),
            ("a4.org", "v=spf1 include:toloop.org -all ra=outer"),
            ("a5.org", "v=spf1 include:fail.org -all ra=outer"),
            ("a6.org", "v=spf1 include:missing.org -all"),
            ("a7.org", "v=spf1 include:missing.org -all ra=outer rr=f"),
            ("a8.org", "v=spf1 include:none.org -all ra=outer"),
            ("a9.org", "v=spf1 redirect=missing.org ra=outer"),
        ] {
            caches.txt_add(
                name.to_string(),
                SpfRecord::parse(record.as_bytes()),
                valid_until,
            );
        }
        for (domain, result, report) in [
            ("a1.org", SpfResult::PermError, Some("outer@a1.org")),
            ("a2.org", SpfResult::PermError, Some("outer@a2.org")),
            ("a3.org", SpfResult::TempError, Some("outer@a3.org")),
            ("a4.org", SpfResult::PermError, Some("outer@a4.org")),
            ("a5.org", SpfResult::Fail, Some("outer@a5.org")),
            ("a6.org", SpfResult::PermError, None),
            ("a7.org", SpfResult::PermError, None),
            ("a8.org", SpfResult::PermError, Some("outer@a8.org")),
            ("a9.org", SpfResult::PermError, Some("inner@a9.org")),
        ] {
            let output = resolver
                .check_host(caches.parameters(SpfParameters::helo(
                    "192.0.2.1".parse().unwrap(),
                    domain,
                    "localdomain.org",
                )))
                .await;
            assert_eq!(output.result(), result, "{domain}");
            assert_eq!(output.report_address(), report, "{domain}");
        }
    }

    #[tokio::test]
    async fn spf_verify() {
        let resolver = MessageAuthenticator::new_system_conf().unwrap();
        let valid_until = Instant::now() + Duration::from_secs(30);
        let mut test_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        test_dir.push("resources");
        test_dir.push("spf");

        for file_name in fs::read_dir(&test_dir).unwrap() {
            let file_name = file_name.unwrap().path();
            println!("===== {} =====", file_name.display());
            let test_suite = String::from_utf8(fs::read(&file_name).unwrap()).unwrap();
            let caches = DummyCaches::new();

            for test in test_suite.split("---\n") {
                let mut test_name = "";
                let mut last_test_name = "";
                let mut helo = "";
                let mut mail_from = "";
                let mut client_ip = "127.0.0.1".parse::<IpAddr>().unwrap();
                let mut test_num = 1;

                for line in test.split('\n') {
                    let line = line.trim();
                    let line = if let Some(line) = line.strip_prefix('-') {
                        line.trim()
                    } else {
                        line
                    };

                    if let Some(name) = line.strip_prefix("name:") {
                        test_name = name.trim();
                    } else if let Some(record) = line.strip_prefix("spf:") {
                        let (name, record) = record.trim().split_once(' ').unwrap();
                        caches.txt_add(
                            name.trim().to_string(),
                            SpfRecord::parse(record.as_bytes()),
                            valid_until,
                        );
                    } else if let Some(record) = line.strip_prefix("exp:") {
                        let (name, record) = record.trim().split_once(' ').unwrap();
                        caches.txt_add(
                            name.trim().to_string(),
                            Macro::parse(record.as_bytes()),
                            valid_until,
                        );
                    } else if let Some(record) = line.strip_prefix("a:") {
                        let (name, record) = record.trim().split_once(' ').unwrap();
                        caches.ipv4_add(
                            name.trim().to_string(),
                            record
                                .split(',')
                                .map(|item| item.trim().parse::<Ipv4Addr>().unwrap())
                                .collect(),
                            valid_until,
                        );
                    } else if let Some(record) = line.strip_prefix("aaaa:") {
                        let (name, record) = record.trim().split_once(' ').unwrap();
                        caches.ipv6_add(
                            name.trim().to_string(),
                            record
                                .split(',')
                                .map(|item| item.trim().parse::<Ipv6Addr>().unwrap())
                                .collect(),
                            valid_until,
                        );
                    } else if let Some(record) = line.strip_prefix("ptr:") {
                        let (name, record) = record.trim().split_once(' ').unwrap();
                        caches.ptr_add(
                            name.trim().parse::<IpAddr>().unwrap(),
                            record
                                .split(',')
                                .map(|item| Box::from(item.trim()))
                                .collect(),
                            valid_until,
                        );
                    } else if let Some(record) = line.strip_prefix("mx:") {
                        let (name, record) = record.trim().split_once(' ').unwrap();
                        let mut mxs = Vec::new();
                        for (pos, item) in record.split(',').enumerate() {
                            let ip = item.trim().parse::<IpAddr>().unwrap();
                            let mx_name = format!("mx.{ip}.{pos}");
                            match ip {
                                IpAddr::V4(ip) => {
                                    caches.ipv4_add(mx_name.clone(), vec![ip], valid_until)
                                }
                                IpAddr::V6(ip) => {
                                    caches.ipv6_add(mx_name.clone(), vec![ip], valid_until)
                                }
                            }
                            mxs.push(Mx {
                                exchanges: Box::new([mx_name.into_boxed_str()]),
                                preference: (pos + 1) as u16,
                            });
                        }
                        caches.mx_add(name.trim().to_string(), mxs, valid_until);
                    } else if let Some(value) = line.strip_prefix("domain:") {
                        helo = value.trim();
                    } else if let Some(value) = line.strip_prefix("sender:") {
                        mail_from = value.trim();
                    } else if let Some(value) = line.strip_prefix("ip:") {
                        client_ip = value.trim().parse().unwrap();
                    } else if let Some(value) = line.strip_prefix("expect:") {
                        let value = value.trim();
                        let (result, exp): (SpfResult, &str) =
                            if let Some((result, exp)) = value.split_once(' ') {
                                (result.trim().parse::<SpfResult>().unwrap(), exp.trim())
                            } else {
                                (value.parse::<SpfResult>().unwrap(), "")
                            };
                        let output = resolver
                            .verify_spf(caches.parameters(SpfParameters::helo_and_mail_from(
                                client_ip,
                                helo,
                                "localdomain.org",
                                mail_from,
                            )))
                            .await;
                        assert_eq!(
                            output.result(),
                            result,
                            "Failed for {test_name:?}, test {test_num}, ehlo: {helo}, mail-from: {mail_from}.",
                        );

                        if !exp.is_empty() {
                            assert_eq!(Some(exp.to_string()).as_deref(), output.explanation());
                        }
                        test_num += 1;
                        if test_name != last_test_name {
                            println!("Passed test {test_name:?}");
                            last_test_name = test_name;
                        }
                    }
                }
            }
        }
    }
}
