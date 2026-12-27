/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

//! Cached DNS lookup helpers on [`MessageAuthenticator`].

use super::{
    DnsEntry, DnssecStatus, IpLookupStrategy, Mx, Negative, RecordSet, ResolverCache, ToFqdn,
    TxtRecord, TxtRecordParser, UnwrapTxtRecord, query::QueryError,
};
use crate::{DnsError, Error, MessageAuthenticator};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

impl MessageAuthenticator {
    /// Queries the TXT records of `key` and returns their contents
    /// concatenated into one byte string, without parsing or caching.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Dns`] with [`DnsError::RecordNotFound`](crate::DnsError::RecordNotFound)
    /// when the name has no records of this type, [`DnsError::Resolver`](crate::DnsError::Resolver)
    /// when the query fails, or [`Error::Parse`] when the name is not a valid
    /// DNS name.
    pub async fn txt_raw_lookup(&self, key: impl ToFqdn) -> crate::Result<Vec<u8>> {
        let key = key.to_fqdn();
        Ok(Box::pin(self.query_txt(key.as_ref()))
            .await?
            .entry
            .into_iter()
            .flatten()
            .collect())
    }

    /// Queries the TXT records of `key` and returns the one that
    /// [`TxtRecordParser::parse_records`] selects for `T`: the first that
    /// parses (for example [`SpfRecord`](crate::spf::SpfRecord) or
    /// [`TlsRptRecord`](crate::mta_sts::TlsRptRecord)), unless the type has
    /// its own rule, as [`DmarcRecord`](crate::dmarc::DmarcRecord) does.
    ///
    /// When `cache` is set, a cached entry for `T` is returned without
    /// querying, and the parse outcome (the record, or the parse error as
    /// [`TxtRecord::Invalid`] tagged with `T`) is stored after a query,
    /// replacing any entry. An entry parsed as another record type counts as
    /// a miss. A negative answer that carries an SOA record is stored as
    /// [`TxtRecord::Error`] until its negative TTL expires.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Dns`] with [`DnsError::RecordNotFound`](crate::DnsError::RecordNotFound)
    /// when the name has no records of this type, [`DnsError::Resolver`](crate::DnsError::Resolver)
    /// when the query fails, or [`Error::Parse`] when the name is not a valid
    /// DNS name.
    /// When no record is selected, returns the error of `parse_records`:
    /// usually [`DnsError::InvalidRecordType`](crate::DnsError::InvalidRecordType),
    /// or [`DnsError::MultipleRecords`](crate::DnsError::MultipleRecords) for
    /// types that allow only one record per name.
    pub async fn txt_lookup<T: TxtRecordParser + Into<TxtRecord> + UnwrapTxtRecord>(
        &self,
        key: impl ToFqdn,
        cache: Option<&impl ResolverCache<Box<str>, TxtRecord>>,
    ) -> crate::Result<Arc<T>> {
        if let Some(result) = cache
            .as_ref()
            .and_then(|c| c.get::<str>(&key.to_fqdn_in(&mut None)))
            .and_then(T::unwrap_txt)
        {
            return result;
        }
        let key = key.to_fqdn();

        let DnsEntry {
            entry: records,
            expires,
        } = match self.resolve_txt(key.as_ref()).await {
            Ok(entry) => entry,
            Err(err) => {
                return Err(self.cache_negative(
                    err,
                    cache,
                    || key.into_owned().into_boxed_str(),
                    |negative| TxtRecord::Error(negative.into()),
                ));
            }
        };

        let parsed = T::parse_records(&records);
        let Some(cache) = cache else {
            return parsed.map(Arc::new);
        };
        let record: TxtRecord = parsed.into();
        cache.insert(key.into_owned().into_boxed_str(), record.clone(), expires);
        T::unwrap_txt(record).unwrap_or(Err(Error::Dns(DnsError::InvalidRecordType)))
    }

    /// Queries the MX records of `key` (RFC 5321 Section 5.1).
    ///
    /// Records are grouped by preference into [`Mx`] values sorted by
    /// ascending preference. When `cache` is set, it is consulted before and
    /// updated after the query; a negative answer that carries an SOA record
    /// is stored as `Err(`[`Negative`]`)` until its negative TTL expires.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Dns`] with [`DnsError::RecordNotFound`](crate::DnsError::RecordNotFound)
    /// when the name has no records of this type, [`DnsError::Resolver`](crate::DnsError::Resolver)
    /// when the query fails, or [`Error::Parse`] when the name is not a valid
    /// DNS name.
    pub async fn mx_lookup(
        &self,
        key: impl ToFqdn,
        cache: Option<&impl ResolverCache<Box<str>, Result<RecordSet<Mx>, Negative>>>,
    ) -> crate::Result<RecordSet<Mx>> {
        if let Some(value) = cache
            .as_ref()
            .and_then(|c| c.get::<str>(&key.to_fqdn_in(&mut None)))
        {
            return value.map_err(Error::from);
        }
        let key = key.to_fqdn();

        let DnsEntry {
            entry: mx_records,
            expires,
        } = match self.resolve_mx(key.as_ref()).await {
            Ok(entry) => entry,
            Err(err) => {
                return Err(self.cache_negative(
                    err,
                    cache,
                    || key.into_owned().into_boxed_str(),
                    Err,
                ));
            }
        };

        let mut records: Vec<(u16, Vec<Box<str>>)> = Vec::with_capacity(mx_records.len());
        for (preference, exchange) in mx_records {
            if let Some(record) = records.iter_mut().find(|r| r.0 == preference) {
                record.1.push(exchange);
            } else {
                records.push((preference, vec![exchange]));
            }
        }

        records.sort_unstable_by_key(|a| a.0);
        let records: Arc<[Mx]> = records
            .into_iter()
            .map(|(preference, exchanges)| Mx {
                preference,
                exchanges: exchanges.into_boxed_slice(),
            })
            .collect::<Arc<[Mx]>>();
        let records = RecordSet {
            records,
            dnssec_status: DnssecStatus::Indeterminate,
        };

        if let Some(cache) = cache {
            cache.insert(
                key.into_owned().into_boxed_str(),
                Ok(records.clone()),
                expires,
            );
        }

        Ok(records)
    }

    /// Queries the A records of `key`. When `cache` is set, it is consulted
    /// before and updated after the query; a negative answer that carries an
    /// SOA record is stored as `Err(`[`Negative`]`)` until its negative TTL
    /// expires.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Dns`] with [`DnsError::RecordNotFound`](crate::DnsError::RecordNotFound)
    /// when the name has no records of this type, [`DnsError::Resolver`](crate::DnsError::Resolver)
    /// when the query fails, or [`Error::Parse`] when the name is not a valid
    /// DNS name.
    pub async fn ipv4_lookup(
        &self,
        key: impl ToFqdn,
        cache: Option<&impl ResolverCache<Box<str>, Result<RecordSet<Ipv4Addr>, Negative>>>,
    ) -> crate::Result<RecordSet<Ipv4Addr>> {
        if let Some(value) = cache
            .as_ref()
            .and_then(|c| c.get::<str>(&key.to_fqdn_in(&mut None)))
        {
            return value.map_err(Error::from);
        }
        let key = key.to_fqdn();

        let ipv4_lookup = match self.resolve_ipv4(key.as_ref()).await {
            Ok(entry) => entry,
            Err(err) => {
                return Err(self.cache_negative(
                    err,
                    cache,
                    || key.into_owned().into_boxed_str(),
                    Err,
                ));
            }
        };
        let records = RecordSet {
            records: ipv4_lookup.entry,
            dnssec_status: DnssecStatus::Indeterminate,
        };

        if let Some(cache) = cache {
            cache.insert(
                key.into_owned().into_boxed_str(),
                Ok(records.clone()),
                ipv4_lookup.expires,
            );
        }

        Ok(records)
    }

    /// Queries the A records of `key` without caching. `key` is queried as
    /// given, without conversion to a fully qualified name. Returns the
    /// addresses with their expiry time.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Dns`] with [`DnsError::RecordNotFound`](crate::DnsError::RecordNotFound)
    /// when the name has no records of this type, [`DnsError::Resolver`](crate::DnsError::Resolver)
    /// when the query fails, or [`Error::Parse`] when the name is not a valid
    /// DNS name.
    pub async fn ipv4_lookup_raw(&self, key: &str) -> crate::Result<DnsEntry<Arc<[Ipv4Addr]>>> {
        self.resolve_ipv4(key).await.map_err(Error::from)
    }

    /// Queries the AAAA records of `key`. When `cache` is set, it is consulted
    /// before and updated after the query; a negative answer that carries an
    /// SOA record is stored as `Err(`[`Negative`]`)` until its negative TTL
    /// expires.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Dns`] with [`DnsError::RecordNotFound`](crate::DnsError::RecordNotFound)
    /// when the name has no records of this type, [`DnsError::Resolver`](crate::DnsError::Resolver)
    /// when the query fails, or [`Error::Parse`] when the name is not a valid
    /// DNS name.
    pub async fn ipv6_lookup(
        &self,
        key: impl ToFqdn,
        cache: Option<&impl ResolverCache<Box<str>, Result<RecordSet<Ipv6Addr>, Negative>>>,
    ) -> crate::Result<RecordSet<Ipv6Addr>> {
        if let Some(value) = cache
            .as_ref()
            .and_then(|c| c.get::<str>(&key.to_fqdn_in(&mut None)))
        {
            return value.map_err(Error::from);
        }
        let key = key.to_fqdn();

        let ipv6_lookup = match self.resolve_ipv6(key.as_ref()).await {
            Ok(entry) => entry,
            Err(err) => {
                return Err(self.cache_negative(
                    err,
                    cache,
                    || key.into_owned().into_boxed_str(),
                    Err,
                ));
            }
        };
        let records = RecordSet {
            records: ipv6_lookup.entry,
            dnssec_status: DnssecStatus::Indeterminate,
        };

        if let Some(cache) = cache {
            cache.insert(
                key.into_owned().into_boxed_str(),
                Ok(records.clone()),
                ipv6_lookup.expires,
            );
        }

        Ok(records)
    }

    /// Queries the AAAA records of `key` without caching. `key` is queried as
    /// given, without conversion to a fully qualified name. Returns the
    /// addresses with their expiry time.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Dns`] with [`DnsError::RecordNotFound`](crate::DnsError::RecordNotFound)
    /// when the name has no records of this type, [`DnsError::Resolver`](crate::DnsError::Resolver)
    /// when the query fails, or [`Error::Parse`] when the name is not a valid
    /// DNS name.
    pub async fn ipv6_lookup_raw(&self, key: &str) -> crate::Result<DnsEntry<Arc<[Ipv6Addr]>>> {
        self.resolve_ipv6(key).await.map_err(Error::from)
    }

    /// Resolves `key` to at most `max_results` IP addresses, querying A and
    /// AAAA records in the order given by `strategy`.
    ///
    /// With a fallback strategy ([`IpLookupStrategy::Ipv4thenIpv6`] or
    /// [`IpLookupStrategy::Ipv6thenIpv4`]), any error from the first query
    /// triggers the second one. The caches are consulted before and updated
    /// after each query.
    ///
    /// # Errors
    ///
    /// Returns the error of the last query performed. See
    /// [`ipv4_lookup`](Self::ipv4_lookup) for the possible errors.
    pub async fn ip_lookup(
        &self,
        key: &str,
        mut strategy: IpLookupStrategy,
        max_results: usize,
        cache_ipv4: Option<&impl ResolverCache<Box<str>, Result<RecordSet<Ipv4Addr>, Negative>>>,
        cache_ipv6: Option<&impl ResolverCache<Box<str>, Result<RecordSet<Ipv6Addr>, Negative>>>,
    ) -> crate::Result<Vec<IpAddr>> {
        loop {
            match strategy {
                IpLookupStrategy::Ipv4Only | IpLookupStrategy::Ipv4thenIpv6 => {
                    match (self.ipv4_lookup(key, cache_ipv4).await, strategy) {
                        (Ok(result), _) => {
                            return Ok(result
                                .records
                                .iter()
                                .take(max_results)
                                .copied()
                                .map(IpAddr::from)
                                .collect());
                        }
                        (Err(err), IpLookupStrategy::Ipv4Only) => return Err(err),
                        _ => {
                            strategy = IpLookupStrategy::Ipv6Only;
                        }
                    }
                }
                IpLookupStrategy::Ipv6Only | IpLookupStrategy::Ipv6thenIpv4 => {
                    match (self.ipv6_lookup(key, cache_ipv6).await, strategy) {
                        (Ok(result), _) => {
                            return Ok(result
                                .records
                                .iter()
                                .take(max_results)
                                .copied()
                                .map(IpAddr::from)
                                .collect());
                        }
                        (Err(err), IpLookupStrategy::Ipv6Only) => return Err(err),
                        _ => {
                            strategy = IpLookupStrategy::Ipv4Only;
                        }
                    }
                }
            }
        }
    }

    /// Queries the PTR records of `addr` (reverse DNS). Host names are
    /// returned lowercased. When `cache` is set, it is consulted before and
    /// updated after the query; a negative answer that carries an SOA record
    /// is stored as `Err(`[`Negative`]`)` until its negative TTL expires.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Dns`] with [`DnsError::RecordNotFound`](crate::DnsError::RecordNotFound)
    /// when the address has no PTR record, or [`DnsError::Resolver`](crate::DnsError::Resolver)
    /// when the query fails.
    pub async fn ptr_lookup(
        &self,
        addr: IpAddr,
        cache: Option<&impl ResolverCache<IpAddr, Result<RecordSet<Box<str>>, Negative>>>,
    ) -> crate::Result<RecordSet<Box<str>>> {
        if let Some(value) = cache.as_ref().and_then(|c| c.get(&addr)) {
            return value.map_err(Error::from);
        }

        let DnsEntry { entry, expires } = match self.resolve_ptr(addr).await {
            Ok(entry) => entry,
            Err(err) => return Err(self.cache_negative(err, cache, || addr, Err)),
        };
        let ptr = RecordSet {
            records: entry,
            dnssec_status: DnssecStatus::Indeterminate,
        };

        if let Some(cache) = cache {
            cache.insert(addr, Ok(ptr.clone()), expires);
        }

        Ok(ptr)
    }

    /// Returns `true` if `key` has at least one A or AAAA record. The SPF
    /// `exists` mechanism does not use it, as only A records match there
    /// (RFC 7208 Section 5.7).
    ///
    /// Returns `true` without querying when a cache holds an A or AAAA answer
    /// with records, and `false` without querying when the caches hold a
    /// negative or empty answer for both types. Query results are not added
    /// to the caches.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Dns`] with [`DnsError::Resolver`](crate::DnsError::Resolver)
    /// when a query fails, or [`Error::Parse`] when the name is not a valid
    /// DNS name. A name without records is not an error.
    pub async fn exists(
        &self,
        key: impl ToFqdn,
        cache_ipv4: Option<&impl ResolverCache<Box<str>, Result<RecordSet<Ipv4Addr>, Negative>>>,
        cache_ipv6: Option<&impl ResolverCache<Box<str>, Result<RecordSet<Ipv6Addr>, Negative>>>,
    ) -> crate::Result<bool> {
        let cached = cached_exists(&key.to_fqdn_in(&mut None), cache_ipv4, cache_ipv6);
        match cached {
            Some(exists) => Ok(exists),
            None => self.resolve_exists(&key.to_fqdn()).await,
        }
    }

    pub(crate) async fn ipv4_exists(
        &self,
        key: impl ToFqdn,
        cache: Option<&impl ResolverCache<Box<str>, Result<RecordSet<Ipv4Addr>, Negative>>>,
    ) -> crate::Result<bool> {
        if let Some(entry) = cache
            .as_ref()
            .and_then(|c| c.get::<str>(&key.to_fqdn_in(&mut None)))
        {
            return Ok(entry.is_ok_and(|set| !set.records.is_empty()));
        }
        match self.resolve_ipv4(&key.to_fqdn()).await {
            Ok(records) => Ok(!records.entry.is_empty()),
            Err(QueryError::NotFound { .. }) => Ok(false),
            Err(QueryError::Other(err)) => Err(err),
        }
    }
}

fn cached_exists(
    key: &str,
    cache_ipv4: Option<&impl ResolverCache<Box<str>, Result<RecordSet<Ipv4Addr>, Negative>>>,
    cache_ipv6: Option<&impl ResolverCache<Box<str>, Result<RecordSet<Ipv6Addr>, Negative>>>,
) -> Option<bool> {
    let ipv4 = cache_ipv4
        .and_then(|cache| cache.get::<str>(key))
        .map(|entry| entry.is_ok_and(|set| !set.records.is_empty()));
    if ipv4 == Some(true) {
        return Some(true);
    }
    let ipv6 = cache_ipv6
        .and_then(|cache| cache.get::<str>(key))
        .map(|entry| entry.is_ok_and(|set| !set.records.is_empty()));
    match (ipv4, ipv6) {
        (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}
