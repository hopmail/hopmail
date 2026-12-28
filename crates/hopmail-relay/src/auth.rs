//! Email authentication: SPF at MAIL, DKIM, ARC and DMARC once DATA ends.
//!
//! DKIM body hashes are computed as the message streams (mail-auth's `MessageStream` keeps only
//! the header section), so verifying never needs the whole message in memory.
//!
//! The checks sit behind [`Verify`] so the SMTP session can be tested without DNS.

use std::net::IpAddr;
use std::sync::Arc;

use mail_auth::spf::verify::SpfParameters;
use mail_auth::stream::MessageStream;
use mail_auth::{
    AuthenticationResults, DkimResult, DmarcResult, DnsCache, MessageAuthenticator, SpfResult,
};

use crate::author::{self, Authors};

/// SPF's verdict on a session's MAIL FROM, or its HELO for the null sender.
#[derive(Clone, Debug)]
pub struct Spf {
    /// `pass`, `fail`, `softfail`, `neutral`, `none`, `temperror` or `permerror`.
    pub result: &'static str,
    /// The domain checked (MAIL FROM's, or HELO's for the null sender).
    pub domain: String,
    /// The `spf=` clause for `Authentication-Results`.
    pub clause: String,
    /// mail-auth's own output, which DMARC needs.
    pub raw: Option<Arc<mail_auth::SpfOutput>>,
}

impl Spf {
    /// True when SPF passed for `domain` or a subdomain of it.
    pub fn passes_for(&self, domain: &str) -> bool {
        self.result == "pass" && domain_within(&self.domain, domain)
    }
}

/// Everything decided at the end of DATA.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// `d=` of every DKIM signature that verified.
    pub dkim_pass: Vec<String>,
    /// DMARC failed under `p=reject`.
    pub dmarc_reject: bool,
    /// From doesn't name exactly one valid author domain, as RFC 9989 needs. A bounce whose From is
    /// only a name is let through: refused, it would be lost for good.
    pub from_unusable: bool,
    /// The header section has more or fewer From lines than were judged.
    pub from_lines_differ: bool,
    /// The `Authentication-Results` header value (without the field name).
    pub header: String,
    /// Per-method results for metrics: (`dkim`|`dmarc`|`arc`, result).
    pub results: Vec<(&'static str, &'static str)>,
}

impl Verdict {
    /// True when a DKIM signature from `domain` (or a subdomain) verified.
    pub fn dkim_passes_for(&self, domain: &str) -> bool {
        self.dkim_pass.iter().any(|d| domain_within(d, domain))
    }
}

/// Whether `d` is `parent` or a subdomain of it.
pub fn domain_within(d: &str, parent: &str) -> bool {
    let (d, p) = (
        d.trim_end_matches('.').to_ascii_lowercase(),
        parent.trim_end_matches('.').to_ascii_lowercase(),
    );
    d == p || d.ends_with(&format!(".{p}"))
}

/// Accumulates a message for verification as it streams.
pub struct Accumulator(MessageStream, FromLines);

impl std::fmt::Debug for Accumulator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Accumulator")
    }
}

impl Accumulator {
    /// A fresh accumulator.
    pub fn new() -> Self {
        Self(MessageStream::new(), FromLines::default())
    }

    /// Feeds message bytes.
    pub fn write(&mut self, chunk: &[u8]) {
        self.0.write(chunk);
        self.1.write(chunk);
    }
}

/// Counts the lines before the first empty one that start a From field. mail-auth ends the header
/// section at a line that is no header, other parsers skip it: a different count means that they
/// may show an author nobody checked.
#[derive(Default)]
struct FromLines {
    count: usize,
    /// One of them has a control character in its name. Some programs skip it; mail-auth doesn't
    /// take the line for From.
    controls: bool,
    /// The line so far: its first byte and its length.
    first: Option<u8>,
    len: usize,
    /// The line up to its colon, without the blanks before it. Cut at `NAME_MAX` bytes: of a longer
    /// name only From and blanks can still read as From, and that counts.
    name: Vec<u8>,
    /// Whether anything before the colon is a control character other than a tab.
    odd: bool,
    colon: bool,
    /// Whether the last line that wasn't indented was a field, which an indented one continues.
    field: bool,
    ended: bool,
}

impl FromLines {
    const NAME_MAX: usize = 1024;

    fn write(&mut self, chunk: &[u8]) {
        for &b in chunk {
            if self.ended {
                return;
            }
            let indented = matches!(self.first, Some(b' ' | b'\t'));
            if b == b'\n' {
                self.ended = self.len == 0 || self.len == 1 && self.first == Some(b'\r');
                if !self.colon && !indented {
                    self.field = false;
                }
                self.first = None;
                self.len = 0;
                self.name.clear();
                self.odd = false;
                self.colon = false;
                continue;
            }
            self.first.get_or_insert(b);
            self.len = self.len.saturating_add(1);
            if self.colon {
                continue;
            }
            if b == b':' {
                self.colon = true;
                if !(self.field && matches!(self.first, Some(b' ' | b'\t'))) {
                    // Without a name it is no field either.
                    self.field = !self.name.is_empty();
                    if is_from(&self.name) {
                        self.count += 1;
                        self.controls |= self.odd;
                    }
                }
                continue;
            }
            self.odd |= is_blank(b) && !matches!(b, b' ' | b'\t');
            if self.name.len() < Self::NAME_MAX && !(self.name.is_empty() && is_blank(b)) {
                self.name.push(b);
            }
        }
    }
}

/// What mail programs skip around a field name: blanks and control characters.
fn is_blank(b: u8) -> bool {
    b <= b' ' || b == 0x7f
}

/// Whether a field name, as written, is From: any case, with blanks or controls around it.
fn is_from(name: &[u8]) -> bool {
    let start = name
        .iter()
        .position(|b| !is_blank(*b))
        .unwrap_or(name.len());
    let end = name
        .iter()
        .rposition(|b| !is_blank(*b))
        .map_or(start, |i| i + 1);
    name[start..end].eq_ignore_ascii_case(b"from")
}

impl Default for Accumulator {
    fn default() -> Self {
        Self::new()
    }
}

/// The session facts the checks need.
#[derive(Clone, Debug)]
pub struct Envelope<'a> {
    /// Client address.
    pub ip: IpAddr,
    /// EHLO name.
    pub helo: &'a str,
    /// MAIL FROM.
    pub mail_from: &'a str,
}

/// The checks.
pub trait Verify: Send + Sync + 'static {
    /// SPF for MAIL FROM, or for HELO when MAIL FROM is the null sender.
    fn spf<'a>(
        &'a self,
        env: Envelope<'a>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Spf> + Send + 'a>>;

    /// DKIM, ARC and DMARC over the streamed message.
    fn verify<'a>(
        &'a self,
        env: Envelope<'a>,
        spf: &'a Spf,
        message: Accumulator,
    ) -> std::pin::Pin<Box<dyn Future<Output = Verdict> + Send + 'a>>;

    /// TLSA records at `name`, for the DANE check; `Ok(vec![])` when there are none.
    fn tlsa<'a>(
        &'a self,
        name: &'a str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Vec<crate::dane::Tlsa>, String>> + Send + 'a>>
    {
        let _ = name;
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// The DNS cache mail-auth is handed: none in a real build; with `fuzzing`, the fixed records
/// [`Dns::fixed`] answers from.
#[cfg(not(feature = "fuzzing"))]
type Records = mail_auth::NoCache;
#[cfg(feature = "fuzzing")]
type Records = fixed::Records;

/// The real checks, over DNS.
pub struct Dns {
    auth: Arc<MessageAuthenticator>,
    hostname: String,
    /// Answers every lookup in place of DNS; set only by [`Dns::fixed`].
    records: Option<Arc<Records>>,
}

impl Dns {
    /// `resolver` is `system`, `cloudflare`, `google` or `quad9`.
    pub fn new(resolver: &str, hostname: &str) -> Result<Self, String> {
        let auth = match resolver {
            "system" => MessageAuthenticator::new_system_conf(),
            "cloudflare" => MessageAuthenticator::new_cloudflare(),
            "google" => MessageAuthenticator::new_google(),
            "quad9" => MessageAuthenticator::new_quad9(),
            other => {
                return Err(format!(
                    "relay.auth.resolver `{other}`: use system, cloudflare, google or quad9"
                ));
            }
        }
        .map_err(|e| format!("DNS resolver: {e}"))?;
        Ok(Self {
            auth: Arc::new(auth),
            hostname: hostname.to_owned(),
            records: None,
        })
    }

    /// Checks that answer DNS from `txt` (name, TXT record) alone, and every other name and
    /// record type with NXDOMAIN: no lookup leaves the process. For `fuzz/`.
    ///
    /// A name holding `._domainkey.` is read as a DKIM key, one starting `_dmarc.` as a DMARC
    /// record, and any other as SPF.
    #[cfg(feature = "fuzzing")]
    pub fn fixed(hostname: &str, txt: &[(&str, &str)]) -> Self {
        use mail_auth::hickory_resolver::config::{ResolverConfig, ResolverOpts};
        // No name servers, so a lookup the records don't answer fails instead of going out.
        let auth = MessageAuthenticator::new(
            ResolverConfig::from_name_servers(Vec::new()),
            ResolverOpts::default(),
        )
        .expect("a resolver with no name servers builds");
        Self {
            auth: Arc::new(auth),
            hostname: hostname.to_owned(),
            records: Some(Arc::new(fixed::Records::new(txt))),
        }
    }

    /// `input` with the fixed records as its cache, when there are any.
    fn params<P>(&self, input: P) -> mail_auth::Parameters<'_, P, Records> {
        mail_auth::Parameters {
            input,
            cache: self.records.as_deref(),
        }
    }
}

fn spf_name(r: SpfResult) -> &'static str {
    match r {
        SpfResult::Pass => "pass",
        SpfResult::Fail => "fail",
        SpfResult::SoftFail => "softfail",
        SpfResult::Neutral => "neutral",
        SpfResult::TempError => "temperror",
        SpfResult::PermError => "permerror",
        SpfResult::None => "none",
    }
}

fn dkim_name(r: &DkimResult) -> &'static str {
    match r {
        DkimResult::Pass => "pass",
        DkimResult::Neutral(_) => "neutral",
        DkimResult::Fail(_) => "fail",
        DkimResult::PermError(_) => "permerror",
        DkimResult::TempError(_) => "temperror",
        DkimResult::None => "none",
    }
}

fn dmarc_name(r: &DmarcResult) -> &'static str {
    match r {
        DmarcResult::Pass => "pass",
        DmarcResult::Fail(_) => "fail",
        DmarcResult::TempError(_) => "temperror",
        DmarcResult::PermError(_) => "permerror",
        DmarcResult::None => "none",
    }
}

fn arc_name(r: &DkimResult) -> &'static str {
    dkim_name(r)
}

fn iprev_name(r: &mail_auth::IprevResult) -> &'static str {
    match r {
        mail_auth::IprevResult::Pass => "pass",
        mail_auth::IprevResult::Fail(_) => "fail",
        mail_auth::IprevResult::TempError(_) => "temperror",
        mail_auth::IprevResult::PermError(_) => "permerror",
        mail_auth::IprevResult::None => "none",
    }
}

/// The SPF identity to check (RFC 7208 §2.4): MAIL FROM, or HELO for the null sender.
///
/// mail-auth's `helo_and_mail_from` is not used: it stops at a HELO `fail` and reports that
/// instead, so a forwarder whose HELO name's record doesn't list it never gets a MAIL FROM
/// result, and a handoff class's `spf_domain` can't match.
fn spf_params<'a>(env: &Envelope<'a>, hostname: &'a str) -> SpfParameters<'a> {
    if env.mail_from.is_empty() {
        SpfParameters::helo(env.ip, env.helo, hostname)
    } else {
        SpfParameters::mail_from(env.ip, env.helo, hostname, env.mail_from)
    }
}

/// Whether the EHLO name resolves to the client: a comment for the Authentication-Results
/// header, since no registered method covers it. Recorded for downstream, never enforced.
async fn helo_matches(dns: &Dns, helo: &str, ip: IpAddr) -> String {
    let literal = helo
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .map(|h| h.strip_prefix("IPv6:").unwrap_or(h));
    if let Some(lit) = literal {
        return match lit.parse::<IpAddr>() {
            Ok(a) if a == ip => "helo is the client's address literal".into(),
            _ => "helo is another address literal".into(),
        };
    }
    let cache = dns.records.as_deref();
    let found = match ip {
        IpAddr::V4(v4) => dns
            .auth
            .ipv4_lookup(helo, cache.and_then(DnsCache::ipv4))
            .await
            .map(|r| r.records.contains(&v4)),
        IpAddr::V6(v6) => dns
            .auth
            .ipv6_lookup(helo, cache.and_then(DnsCache::ipv6))
            .await
            .map(|r| r.records.contains(&v6)),
    };
    match found {
        Ok(true) => "helo name resolves to the client".into(),
        Ok(false) => "helo name resolves elsewhere".into(),
        Err(_) => "helo name doesn't resolve".into(),
    }
}

impl Verify for Dns {
    fn spf<'a>(
        &'a self,
        env: Envelope<'a>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Spf> + Send + 'a>> {
        Box::pin(async move {
            let params = spf_params(&env, &self.hostname);
            let out = self.auth.verify_spf(self.params(params)).await;
            let clause = AuthenticationResults::new(&self.hostname)
                .with_spf_result(&out, &params)
                .to_string();
            let clause = clause
                .split_once(';')
                .map_or(String::new(), |(_, r)| r.trim().to_owned());
            Spf {
                result: spf_name(out.result()),
                domain: out.domain().to_owned(),
                clause,
                raw: Some(Arc::new(out)),
            }
        })
    }

    fn tlsa<'a>(
        &'a self,
        name: &'a str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Vec<crate::dane::Tlsa>, String>> + Send + 'a>>
    {
        Box::pin(async move {
            use mail_auth::hickory_resolver::proto::rr::{RData, RecordType};
            // The fixed records hold no TLSA: NXDOMAIN, which DANE reads as none.
            if self.records.is_some() {
                return Ok(Vec::new());
            }
            match self.auth.resolver().lookup(name, RecordType::TLSA).await {
                Ok(l) => Ok(l
                    .answers()
                    .iter()
                    .filter_map(|r| match &r.data {
                        RData::TLSA(t) => Some(crate::dane::Tlsa {
                            usage: t.cert_usage.into(),
                            selector: t.selector.into(),
                            matching: t.matching.into(),
                            data: t.cert_data.clone(),
                        }),
                        _ => None,
                    })
                    .collect()),
                Err(e) if e.is_no_records_found() => Ok(Vec::new()),
                Err(e) => Err(e.to_string()),
            }
        })
    }

    fn verify<'a>(
        &'a self,
        env: Envelope<'a>,
        spf: &'a Spf,
        message: Accumulator,
    ) -> std::pin::Pin<Box<dyn Future<Output = Verdict> + Send + 'a>> {
        Box::pin(async move {
            let (from_lines, from_controls) = (message.1.count, message.1.controls);
            let Ok(streamed) = message.0.finish() else {
                return Verdict {
                    header: format!(
                        "{}; dkim=none; dmarc=none (no header section)",
                        self.hostname
                    ),
                    from_unusable: true,
                    from_lines_differ: false,
                    ..Verdict::default()
                };
            };
            let msg = streamed.message();
            let (iprev, helo_note) = tokio::join!(
                self.auth.verify_iprev(self.params(env.ip)),
                helo_matches(self, env.helo, env.ip)
            );
            let dkim = self.auth.verify_dkim(self.params(&msg)).await;
            let arc = self.auth.verify_arc(self.params(&msg)).await;
            let mail_from_domain = env.mail_from.rsplit_once('@').map_or(env.helo, |(_, d)| d);
            let spf_out = match &spf.raw {
                Some(raw) => (**raw).clone(),
                None => {
                    self.auth
                        .verify_spf(self.params(spf_params(&env, &self.hostname)))
                        .await
                }
            };
            let dmarc = self
                .auth
                .verify_dmarc(self.params(mail_from_dmarc_params(
                    &msg,
                    &dkim,
                    mail_from_domain,
                    &spf_out,
                )))
                .await;
            let header = AuthenticationResults::new(&self.hostname)
                .with_dkim_results(&dkim, msg.first_from_address())
                .with_arc_result(&arc, env.ip)
                .with_dmarc_result(&dmarc)
                .with_iprev_result(&iprev, env.ip)
                .to_string();
            // The note goes after the authserv-id, where it reads as a comment on the whole
            // header: at the end it would read as iprev's reason, which is about the PTR instead.
            let header = format!(
                "{} ({helo_note}){}",
                self.hostname,
                header
                    .strip_prefix(self.hostname.as_str())
                    .unwrap_or(&header)
            );
            let header = if spf.clause.is_empty() {
                header
            } else {
                format!("{header}; {}", spf.clause)
            };
            let dkim_pass = dkim
                .iter()
                .filter(|o| *o.result() == DkimResult::Pass)
                .filter_map(|o| o.signature().map(|s| s.d.to_ascii_lowercase()))
                .collect();
            let mut results: Vec<(&'static str, &'static str)> = dkim
                .iter()
                .map(|o| ("dkim", dkim_name(o.result())))
                .collect();
            if dkim.is_empty() {
                results.push(("dkim", "none"));
            }
            results.push(("dmarc", dmarc_name(&dmarc.result())));
            results.push(("arc", arc_name(arc.result())));
            results.push(("iprev", iprev_name(&iprev.result)));
            let dmarc_reject = matches!(dmarc.result(), DmarcResult::Fail(_))
                && dmarc.policy() == mail_auth::dmarc::Policy::Reject;
            let judged: Vec<&[u8]> = msg
                .headers()
                .iter()
                .filter(|(name, _)| is_from(name))
                .map(|(_, value)| *value)
                .collect();
            let from_lines_differ = from_controls || judged.len() != from_lines;
            // A bounce may have no author domain: DMARC doesn't apply to it then, and its result
            // stays `none`. Nobody else may.
            let from_unusable = match author::read(&judged, msg.from_addresses()) {
                Authors::Addresses => !usable_domain(dmarc.domain()),
                Authors::Names => !env.mail_from.is_empty(),
                Authors::Unclear => true,
            };
            Verdict {
                dkim_pass,
                dmarc_reject,
                from_unusable,
                from_lines_differ,
                header,
                results,
            }
        })
    }
}

/// Whether `domain`, the author domain mail-auth took from From, is one valid domain (RFC 9989,
/// 5.3.1). It's empty when From gives none or several.
fn usable_domain(domain: &str) -> bool {
    let literal = domain
        .strip_prefix('[')
        .and_then(|d| d.strip_suffix(']'))
        .map(|d| d.strip_prefix("ipv6:").unwrap_or(d));
    literal.is_some_and(|ip| ip.parse::<IpAddr>().is_ok())
        || domain.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

fn mail_from_dmarc_params<'x>(
    msg: &'x mail_auth::AuthenticatedMessage<'x>,
    dkim: &'x [mail_auth::DkimOutput<'x>],
    mail_from_domain: &'x str,
    spf: &'x mail_auth::SpfOutput,
) -> mail_auth::dmarc::verify::DmarcParameters<'x> {
    mail_auth::dmarc::verify::DmarcParameters::new(msg, dkim, mail_from_domain, spf)
}

/// Checks that pass nothing: for tests and for a queue started with `--no-dns` (never in
/// production; handoff aliases then refuse everything).
#[derive(Clone, Debug, Default)]
pub struct Offline {
    /// SPF result to report.
    pub spf: Option<Spf>,
    /// DKIM domains to report as passing.
    pub dkim_pass: Vec<String>,
    /// Report a DMARC reject.
    pub dmarc_reject: bool,
    /// Report a From without exactly one usable domain.
    pub from_unusable: bool,
    /// The header section has more or fewer From lines than were judged.
    pub from_lines_differ: bool,
}

impl Verify for Offline {
    fn spf<'a>(
        &'a self,
        env: Envelope<'a>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Spf> + Send + 'a>> {
        let domain = env
            .mail_from
            .rsplit_once('@')
            .map_or(env.helo, |(_, d)| d)
            .to_owned();
        let out = self.spf.clone().unwrap_or(Spf {
            result: "none",
            domain,
            clause: "spf=none".into(),
            raw: None,
        });
        Box::pin(async move { out })
    }

    fn verify<'a>(
        &'a self,
        _env: Envelope<'a>,
        spf: &'a Spf,
        _message: Accumulator,
    ) -> std::pin::Pin<Box<dyn Future<Output = Verdict> + Send + 'a>> {
        let v = Verdict {
            dkim_pass: self.dkim_pass.clone(),
            dmarc_reject: self.dmarc_reject,
            from_unusable: self.from_unusable,
            from_lines_differ: self.from_lines_differ,
            header: format!("offline; {}", spf.clause),
            results: vec![(
                "dkim",
                if self.dkim_pass.is_empty() {
                    "none"
                } else {
                    "pass"
                },
            )],
        };
        Box::pin(async move { v })
    }
}

/// DNS answered from a fixed set of TXT records, for [`Dns::fixed`].
#[cfg(feature = "fuzzing")]
mod fixed {
    use std::borrow::Borrow;
    use std::collections::HashMap;
    use std::hash::Hash;

    use mail_auth::dns::TxtRecordParser;
    use mail_auth::hickory_resolver::proto::op::ResponseCode;
    use mail_auth::{DnsCache, Negative, RecordSet, ResolverCache, TxtRecord};

    const NXDOMAIN: Negative = Negative {
        code: ResponseCode::NXDomain,
    };

    /// The fixed TXT records; a name they don't hold is NXDOMAIN.
    pub struct Txt(HashMap<Box<str>, TxtRecord>);

    impl ResolverCache<Box<str>, TxtRecord> for Txt {
        fn get<Q>(&self, name: &Q) -> Option<TxtRecord>
        where
            Box<str>: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            Some(
                self.0
                    .get(name)
                    .cloned()
                    .unwrap_or(TxtRecord::Error(NXDOMAIN.into())),
            )
        }

        fn remove<Q>(&self, _: &Q) -> Option<TxtRecord>
        where
            Box<str>: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            None
        }

        fn insert(&self, _: Box<str>, _: TxtRecord, _: std::time::Instant) {}
    }

    /// Every MX, A, AAAA and PTR name is NXDOMAIN.
    pub struct Nxdomain;

    impl<K, V> ResolverCache<K, Result<RecordSet<V>, Negative>> for Nxdomain {
        fn get<Q>(&self, _: &Q) -> Option<Result<RecordSet<V>, Negative>>
        where
            K: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            Some(Err(NXDOMAIN))
        }

        fn remove<Q>(&self, _: &Q) -> Option<Result<RecordSet<V>, Negative>>
        where
            K: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            None
        }

        fn insert(&self, _: K, _: Result<RecordSet<V>, Negative>, _: std::time::Instant) {}
    }

    /// Answers every lookup mail-auth makes from its cache, so none reaches the resolver.
    pub struct Records {
        txt: Txt,
        nx: Nxdomain,
    }

    impl Records {
        pub fn new(txt: &[(&str, &str)]) -> Self {
            let txt = txt
                .iter()
                .map(|&(name, record)| {
                    let raw = [record.as_bytes().to_vec()];
                    let parsed: TxtRecord = if name.contains("._domainkey.") {
                        mail_auth::dkim::DomainKey::parse_records(&raw).into()
                    } else if name.starts_with("_dmarc.") {
                        mail_auth::dmarc::DmarcRecord::parse_records(&raw).into()
                    } else {
                        mail_auth::spf::SpfRecord::parse_records(&raw).into()
                    };
                    // mail-auth looks names up lowercased and fully qualified.
                    let fqdn = format!("{}.", name.trim_end_matches('.').to_ascii_lowercase());
                    (fqdn.into_boxed_str(), parsed)
                })
                .collect();
            Self {
                txt: Txt(txt),
                nx: Nxdomain,
            }
        }
    }

    impl DnsCache for Records {
        type Txt = Txt;
        type Mx = Nxdomain;
        type Ipv4 = Nxdomain;
        type Ipv6 = Nxdomain;
        type Ptr = Nxdomain;

        fn txt(&self) -> Option<&Txt> {
            Some(&self.txt)
        }
        fn mx(&self) -> Option<&Nxdomain> {
            Some(&self.nx)
        }
        fn ipv4(&self) -> Option<&Nxdomain> {
            Some(&self.nx)
        }
        fn ipv6(&self) -> Option<&Nxdomain> {
            Some(&self.nx)
        }
        fn ptr(&self) -> Option<&Nxdomain> {
            Some(&self.nx)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subdomains_are_within() {
        assert!(domain_within("mail.duck.com", "duck.com"));
        assert!(domain_within("Duck.com.", "duck.com"));
        assert!(!domain_within("notduck.com", "duck.com"));
        assert!(!domain_within("duck.com.evil", "duck.com"));
    }

    /// RFC 8463's ed25519 example, signed by `brisbane._domainkey.football.example.com`.
    #[cfg(feature = "fuzzing")]
    const RFC8463: &str = "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;\r
 d=football.example.com; i=@football.example.com;\r
 q=dns/txt; s=brisbane; t=1528637909; h=from : to :\r
 subject : date : message-id : from : subject : date;\r
 bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r
 b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus\r
 Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==\r
From: Joe SixPack <joe@football.example.com>\r
To: Suzie Q <suzie@shopping.example.net>\r
Subject: Is dinner ready?\r
Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r
Message-ID: <20030712040037.46341.5F8J@football.example.com>\r
\r
Hi.\r
\r
We lost the game.  Are you hungry yet?\r
\r
Joe.\r
";

    #[cfg(feature = "fuzzing")]
    async fn fixed_verdict(message: &str) -> Verdict {
        fixed_verdict_from("joe@football.example.com", message).await
    }

    #[cfg(feature = "fuzzing")]
    async fn fixed_verdict_from(mail_from: &str, message: &str) -> Verdict {
        fixed_verdict_of(mail_from, message.as_bytes()).await
    }

    #[cfg(feature = "fuzzing")]
    async fn fixed_verdict_of(mail_from: &str, message: &[u8]) -> Verdict {
        let dns = Dns::fixed(
            "mx.example.org",
            &[
                (
                    "brisbane._domainkey.football.example.com",
                    "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
                ),
                ("_dmarc.football.example.com", "v=DMARC1; p=reject"),
            ],
        );
        verdict_by(&dns, mail_from, message).await
    }

    #[cfg(feature = "fuzzing")]
    async fn verdict_by(dns: &Dns, mail_from: &str, message: impl AsRef<[u8]>) -> Verdict {
        let message = message.as_ref();
        let env = Envelope {
            ip: "192.0.2.1".parse().unwrap(),
            helo: "mail.football.example.com",
            mail_from,
        };
        let spf = dns.spf(env.clone()).await;
        let (mut acc, mut bytewise) = (Accumulator::new(), Accumulator::new());
        acc.write(message);
        for b in message {
            bytewise.write(&[*b]);
        }
        let (v, b) = (
            dns.verify(env.clone(), &spf, acc).await,
            dns.verify(env, &spf, bytewise).await,
        );
        assert_eq!(
            format!("{v:?}"),
            format!("{b:?}"),
            "in one piece and byte by byte"
        );
        v
    }

    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn fixed_records_answer_dkim_and_dmarc() {
        let v = fixed_verdict(RFC8463).await;
        assert_eq!(v.dkim_pass, ["football.example.com"]);
        assert!(!v.dmarc_reject);

        let forged = RFC8463.replace("We lost", "We won");
        let v = fixed_verdict(&forged).await;
        assert_eq!(v.dkim_pass, Vec::<String>::new());
        assert!(v.dmarc_reject, "{}", v.header);
    }

    /// `football.example.com` publishes `p=reject`; nothing here is signed or passes SPF.
    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn from_needs_exactly_one_valid_domain() {
        let joe = "<joe@football.example.com>";
        for from in [
            format!("From: {joe}\r\n"),
            format!("From: {joe}, <ann@football.example.com>\r\n"),
            format!("From: {joe}\r\nFrom: {joe}\r\n"),
            format!("From: team: {joe};\r\n"),
        ] {
            let v = fixed_verdict(&headers(&from)).await;
            assert!(v.dmarc_reject && !v.from_unusable, "{from:?}: {v:?}");
        }
        for from in [
            format!("From: {joe}, <x@other.example>\r\n"),
            format!("From: <x@other.example>, {joe}\r\n"),
            format!("From: {joe}, <x@a.football.example.com>\r\n"),
            format!("From: {joe}, <x@[192.0.2.9]>\r\n"),
            format!("From: {joe}\r\nFrom: <x@other.example>\r\n"),
            format!("From: <x@other.example>\r\nFrom: {joe}\r\n"),
            "From: <x@other.example>, <root>\r\n".to_owned(),
            "From: <joe@[football.example.com]>\r\n".to_owned(),
            "From: <x@other.example>, <joe@>\r\n".to_owned(),
            "From: <joe@football.example.com.>\r\n".to_owned(),
            "From: \"joe@football.example.com\"\r\n".to_owned(),
            "From: joe at football.example.com\r\n".to_owned(),
            "From: undisclosed:;\r\n".to_owned(),
            "From: \r\n".to_owned(),
            String::new(),
        ] {
            let v = fixed_verdict(&headers(&from)).await;
            assert!(v.from_unusable && !v.dmarc_reject, "{from:?}: {v:?}");
        }
    }

    /// Several authors of one domain, and a domain without a policy, are judged as before.
    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn a_from_with_one_domain_is_usable() {
        for from in [
            "From: <x@other.example>\r\n",
            "From: Ann <ann@other.example>, Bo <bo@OTHER.example>\r\n",
            "From: \"joe@football.example.com\" <x@other.example>\r\n",
            "From: <x@b\u{fc}cher.example>, <y@xn--bcher-kva.example>\r\n",
            "From: <x@[192.0.2.9]>\r\n",
            "From: <x@[IPv6:2001:db8::9]>\r\n",
        ] {
            let v = fixed_verdict(&headers(from)).await;
            assert!(!v.from_unusable && !v.dmarc_reject, "{from:?}: {v:?}");
        }
        assert!(!fixed_verdict(RFC8463).await.from_unusable);
    }

    /// Every way of writing the header name counts, and a folded value is read whole.
    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn from_is_found_however_it_is_written() {
        let joe = "<joe@football.example.com>";
        let other = "From: <x@other.example>\r\n";
        for name in ["From", "FROM", "from", "From ", "From\t", "fRoM  "] {
            for value in [
                joe.to_owned(),
                format!("\r\n {joe}"),
                format!("Joe\r\n\t{joe}"),
            ] {
                let from = format!("{name}: {value}\r\n");
                let v = fixed_verdict(&headers(&from)).await;
                assert!(v.dmarc_reject && !v.from_unusable, "{from:?}: {v:?}");
                for both in [format!("{from}{other}"), format!("{other}{from}")] {
                    let v = fixed_verdict(&headers(&both)).await;
                    assert!(v.from_unusable, "{both:?}: {v:?}");
                }
            }
        }
        for from in [
            format!("From: <x@other.example>,\r\n {joe}\r\n"),
            format!("From\r\n : {joe}\r\n{other}"),
            format!("not a header\r\nFrom: {joe}\r\n"),
        ] {
            let v = fixed_verdict(&headers(&from)).await;
            assert!(v.from_unusable, "{from:?}: {v:?}");
        }
        // A comment inside the domain is no part of it.
        for forged in [
            "joe@football(c).example.com",
            "joe@(c)football.example.com",
            "<joe@football(c).example.com>",
        ] {
            let v = fixed_verdict(&headers(&format!("From: {forged}\r\n"))).await;
            assert!(v.from_unusable || v.dmarc_reject, "{forged}: {v:?}");
        }
    }

    /// mail-auth ends the header section at a line that is no header; others read on.
    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn every_from_line_before_the_body_counts() {
        let headers = |from: &str| format!("{from}To: a@b.example\r\nSubject: x\r\n\r\nhi\r\n");
        let (joe, other) = ("<joe@football.example.com>", "From: <x@other.example>\r\n");
        for (env, from) in [
            (
                "x@other.example",
                format!("{other}not a header\r\nFrom: {joe}\r\n"),
            ),
            (
                "x@other.example",
                format!("{other}not a header\r\n From: {joe}\r\n"),
            ),
            (
                "x@other.example",
                format!("From: {joe}\r\nnot a header\r\n{other}"),
            ),
            ("", format!("From: Mail\r\nnot a header\r\nFrom: {joe}\r\n")),
        ] {
            let v = fixed_verdict_from(env, &headers(&from)).await;
            assert!(v.from_lines_differ, "{from:?}: {v:?}");
        }
        // However far the name is padded, on either side of the counter's limit.
        for n in [
            1,
            FromLines::NAME_MAX - 5,
            FromLines::NAME_MAX - 4,
            FromLines::NAME_MAX,
            5000,
        ] {
            for blank in [" ", "\t", "\0", "\u{7f}"] {
                let pad = blank.repeat(n);
                for name in [
                    format!("{pad}From"),
                    format!("From{pad}"),
                    format!("{pad}From{pad}"),
                ] {
                    let from = format!("{other}not a header\r\n{name}: {joe}\r\n");
                    let v = fixed_verdict_from("x@other.example", &headers(&from)).await;
                    assert!(v.from_lines_differ, "{n} of {blank:?}: {v:?}");
                }
            }
        }
        // Such a line alone is no reason to refuse; nor is a From in a folded field, in the body
        // or in a message the body quotes, nor the separator line of an mbox file.
        for (env, message) in [
            (
                "x@other.example",
                headers(&format!("{other}not a header\r\n")),
            ),
            (
                "x@other.example",
                headers(&format!("X-Signed: h=to:\r\n\tfrom:subject\r\n{other}")),
            ),
            (
                "x@other.example",
                headers(other) + &format!("From: {joe}\r\n"),
            ),
            (
                "",
                format!(
                    "{other}Content-Type: multipart/report; boundary=b\r\n\r\n--b\r\nContent-Type: message/rfc822\r\n\r\nFrom: {joe}\r\nSubject: x\r\n\r\nhi\r\n--b--\r\n"
                ),
            ),
            (
                "x@other.example",
                headers(&format!(
                    "From x@other.example Thu Jan  1 00:00:00 2026\r\n{other}"
                )),
            ),
            (
                "x@other.example",
                headers(&format!(
                    ">From x@other.example Thu Jan  1 00:00:00 2026\r\n{other}"
                )),
            ),
        ] {
            let v = fixed_verdict_from(env, &message).await;
            assert!(
                !v.from_lines_differ && !v.from_unusable && !v.dmarc_reject,
                "{message:?}: {v:?}"
            );
        }
    }

    /// The relay and mail-parser agree on From: a message the relay lets through shows no author
    /// of a domain whose policy it failed.
    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn from_agrees_with_mail_parser() {
        const LINES: &[&str] = &[
            "From: <joe@football.example.com>\r\n",
            "From: <x@other.example>\r\n",
            "not a header\r\n",
            " cont\r\n",
            " From: <joe@football.example.com>\r\n",
            "\tfrom:to\r\n",
            "From : <joe@football.example.com>\r\n",
            "From\0: <joe@football.example.com>\r\n",
            "\0From: <joe@football.example.com>\r\n",
            "\u{b}From: <joe@football.example.com>\r\n",
            "From\r\n : <joe@football.example.com>\r\n",
            "From\r\n: <joe@football.example.com>\r\n",
            ":\r\n",
            ": x\r\n",
            " \r\n",
            "\t\r\n",
            "Subject: s\r\n",
            "From:\r\n",
            "From: Mail\r\n",
            "From: \"\r\n",
            "From: (\r\n",
            "From: <x@other.example\r\n",
            "From: x@other.example (<joe@football.example.com>)\r\n",
            "From: \"a\" <x@other.example> <joe@football.example.com>\r\n",
            "From: joe@football.example.com <x@other.example>\r\n",
            "From: <joe@football.example.com\0>\r\n",
            "From: <joe @ football.example.com>\r\n",
            "From: <@other.example:joe@football.example.com>\r\n",
            "From: <joe@football.example.com>;<x@other.example>\r\n",
            "From: joe@football(c).example.com\r\n",
            "From: =?utf-8?Q?=3Cjoe=40football.example.com=3E?=\r\n",
            "From: =?utf-8?Q?joe=40football.example.com?= <x@other.example>\r\n",
            "From: <\"joe@football.example.com\"@other.example>\r\n",
            "From: g: <x@other.example>, <joe@football.example.com>;\r\n",
            "Fr om: <joe@football.example.com>\r\n",
            "Reply-To: <joe@football.example.com>\r\n",
            "From-: <joe@football.example.com>\r\n",
            "\r",
            "From\u{a0}: <joe@football.example.com>\r\n",
            "From;: <joe@football.example.com>\r\n",
            "From <joe@football.example.com>\r\n",
            ">From: <joe@football.example.com>\r\n",
            "\r\n",
        ];
        let pad = " ".repeat(1100);
        let padded = [
            format!("{pad}From: <joe@football.example.com>\r\n"),
            format!("From{pad}: <joe@football.example.com>\r\n"),
        ];
        let lines: Vec<&str> = LINES
            .iter()
            .copied()
            .chain(padded.iter().map(String::as_str))
            .collect();
        let count = std::env::var("HOPMAIL_FROM_CASES")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(1500);
        let mut seed = 7u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed >> 33).unwrap()
        };
        let mut cases: Vec<Vec<usize>> = (0..lines.len()).map(|a| vec![a]).collect();
        cases.extend((0..lines.len()).flat_map(|b| (0..3).map(move |c| vec![1, c, b])));
        cases.extend(
            (0..count).map(|_| (0..2 + next() % 5).map(|_| next() % lines.len()).collect()),
        );
        let mut accepted = 0;
        for case in cases {
            let from: String = case.iter().map(|&i| lines[i]).collect();
            let message = format!("{from}To: a@b.example\r\nSubject: x\r\n\r\nhi\r\n");
            for env in ["joe@football.example.com", ""] {
                let v = fixed_verdict_from(env, &message).await;
                if v.from_lines_differ || v.from_unusable || v.dmarc_reject {
                    continue;
                }
                accepted += 1;
                let parsed = mail_parser::MessageParser::default()
                    .parse(message.as_bytes())
                    .unwrap();
                for author in parsed.all_from().flat_map(|list| list.mailboxes()) {
                    let domain = author
                        .address()
                        .and_then(|a| a.rsplit_once('@'))
                        .map_or("", |(_, d)| d);
                    assert!(
                        !domain.eq_ignore_ascii_case("football.example.com"),
                        "{message:?}: {v:?}"
                    );
                }
            }
        }
        assert!(accepted > 100, "{accepted}");
    }

    /// From values that show `football.example.com`, whose policy the message fails, to some reader.
    const FORGED: &[&str] = &[
        "<joe@football.example.com\u{1}>, <x@other.example>",
        "<joe@football.example.com\0>, <x@other.example>",
        "<joe\u{1}@football.example.com>, <x@other.example>",
        "Joe <\u{1}joe@football.example.com>, <x@other.example>",
        "joe@football.example.com\u{7f}, x@other.example",
        "<joe@football.example.com> <x@other.example>",
        "joe@football.example.com x@other.example",
        "<joe@football.example.com>, x@other.example <y@other.example> z",
        "<joe@football.example.com,x@other.example>",
        "<joe@football.example.com;x@other.example>",
        "<joe@football.example.com@other.example>",
        "joe@football.example.com\\@other.example",
        "<joe@football.example.com>@other.example",
        "<@other.example:joe@football.example.com>",
        "<joe\u{ff20}football.example.com>, <x@other.example>",
        "joe\u{ff20}football.example.com, <x@other.example>",
        "<joe\u{fe6b}football.example.com>, <x@other.example>",
        "<joe\u{ff20}football.example.com@other.example>",
        "\"joe@football.example.com\", <x@other.example>",
        "=?utf-8?Q?joe=40football.example.com?=, <x@other.example>",
        "<=?utf-8?Q?joe=40football.example.com?=>, <x@other.example>",
        "=?utf-8?B?am9lQGZvb3RiYWxsLmV4YW1wbGUuY29t?=, <x@other.example>",
        "=?utf-7?Q?joe+AEA-football.example.com?=, <x@other.example>",
        "joe@football.example.com:;, <x@other.example>",
        "<joe@football.example.com>, <x@other.example",
    ];

    /// Real ways of writing From, each with `other.example` as its one domain.
    const HONEST: &[&str] = &[
        "x@other.example",
        "<x@other.example>, Bo <bo@other.example>",
        "Smith, John <john@other.example>",
        "Foo, Inc. <x@other.example>",
        "=?utf-8?Q?M=C3=BCller?=, Hans <x@other.example>",
        "=?gb2312?B?1cXI/Q==?=, Inc <x@other.example>",
        "joe@football.example.com via List <list@other.example>",
        "\"joe@football.example.com via List\" <list@other.example>",
        "\"Joe <joe@football.example.com>\" <list@other.example>",
        "joe@football.example.com <list@other.example>",
        "=?iso-8859-1?Q?J=FCrgen=2C_x=40y?= <x@other.example>",
        "Joe\u{ff20}Work <x@other.example>",
        "Team: <x@other.example>, Bo <bo@other.example>;",
        "Joe : Smith <x@other.example>",
        "Re: x; y <x@other.example>",
        "\"List\" <x@other.example>;",
        "x@other.example,",
        "(sales) x@other.example (John)",
        "x <x@other.example> (y@z.example)",
        "\"a b\"@other.example",
        "\"x@y\"@other.example",
        "<mailto:x@other.example>",
        "< x@other.example >",
        "Joe <x@other.example",
        "Team <3 <x@other.example>",
        "Alerts :) <x@other.example>",
        "Dr. O'Neil [Sales] <x@other.example>",
        "\\\"Joe\\\" <x@other.example>",
        "\r\n =?utf-8?B?SsO8?=\r\n\t<x@other.example>",
        "J\u{fc}rgen <j\u{fc}rgen@other.example>",
        // Careless, but with no other domain to show.
        "<x@other.example> <x@other.example>",
        "Smith, x@other.example <x@other.example>",
        "x@other.example, Smith <x@OTHER.example>",
        "<x@other.example>, <>",
        "x@other.example <x@other.example",
        "=?utf-8?Q?M=C3=BCller?= <x@other.example> <x@other.example>",
    ];

    /// mail-auth takes `football.example.com]` for the domain here, which has no policy to fail.
    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn a_domain_that_was_misread_is_refused() {
        let from = "From: Joe <joe@football.example.com> [mailto:joe@football.example.com]\r\n";
        let v = fixed_verdict(&headers(from)).await;
        assert!(v.from_unusable && !v.dmarc_reject, "{v:?}");
    }

    /// `football.example.co` is judged; a reader who skips something may show `football.example.com`.
    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn a_domain_that_starts_another_is_not_read_on() {
        for from in [
            "x@football.example.co m@football.example.co",
            "<x@football.example.co m@football.example.co>",
            "<x@football.example.co m>, <x@football.example.co>",
            "<x@football.example.co\r\n m>, <x@football.example.co>",
            "<x@football.example.co(c)m>, <x@football.example.co>",
            "<x@football.example.co\"\"m>, <x@football.example.co>",
            "<x@football.example.co\\m>, <x@football.example.co>",
            "<x@football.example.co=?utf-8?Q?m?=>, <x@football.example.co>",
            "<x@football.example.co =?utf-8?Q?m?=>, <x@football.example.co>",
        ] {
            let message = headers(&format!("From: {from}\r\n"));
            let v = fixed_verdict_from("x@other.example", &message).await;
            assert!(v.from_unusable, "{from:?}: {v:?}");
        }
    }

    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn from_shows_no_author_that_wasnt_judged() {
        for env in ["x@other.example", ""] {
            for from in FORGED {
                let v = fixed_verdict_from(env, &headers(&format!("From: {from}\r\n"))).await;
                assert!(v.from_unusable || v.dmarc_reject, "{from:?}: {v:?}");
            }
            for from in HONEST {
                let v = fixed_verdict_from(env, &headers(&format!("From: {from}\r\n"))).await;
                assert!(!v.from_unusable && !v.dmarc_reject, "{from:?}: {v:?}");
                assert!(v.header.contains("header.from=other.example"), "{v:?}");
            }
        }
        // Raw Latin-1, which is no UTF-8.
        for (from, good) in [
            (&b"From: J\xfcrgen <x@other.example>\r\n"[..], true),
            (b"From: J\xfcrgen, Bo\xdf <x@other.example>\r\n", true),
            (
                b"From: J\xfcrgen <joe@football.example.com\x01>, <x@other.example>\r\n",
                false,
            ),
        ] {
            let message = [from, b"To: a@b.example\r\n\r\nhi\r\n"].concat();
            let v = fixed_verdict_of("x@other.example", &message).await;
            assert_eq!(!v.from_unusable && !v.dmarc_reject, good, "{v:?}");
        }
    }

    /// Mail programs may skip a control character around the name; the checks here don't.
    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn a_from_line_with_controls_in_its_name_is_refused() {
        let joe = "<joe@football.example.com>";
        for name in [
            "From\0",
            "\u{b}From",
            "From\u{7f}",
            "\u{1}From",
            "From \u{c}",
            "\0 From",
            "From\r",
        ] {
            for from in [
                format!("From: <x@other.example>\r\n{name}: {joe}\r\n"),
                format!("{name}: {joe}\r\nFrom: <x@other.example>\r\n"),
                format!("{name}: {joe}\r\n"),
                format!("From: Mail\r\n{name}: {joe}\r\n"),
            ] {
                for env in ["x@other.example", ""] {
                    let v = fixed_verdict_from(env, &headers(&from)).await;
                    assert!(v.from_lines_differ, "{from:?}: {v:?}");
                }
            }
        }
        let v = fixed_verdict(&headers(&format!("From \t: {joe}\r\n"))).await;
        assert!(!v.from_lines_differ, "blanks are fine: {v:?}");
    }

    /// What servers really put in a bounce's From without an address. No policy applies to it, and
    /// the results say so.
    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn a_bounce_without_an_author_domain_is_taken() {
        for from in [
            "MAILER-DAEMON",
            "<>",
            "",
            "Mail Delivery System <MAILER-DAEMON>",
            "\"Mail Delivery System\" <>",
            "=?utf-8?B?U3lzdGVt?= <>",
            "=?utf-8?Q?Syst=C3=A8me?= =?iso-8859-1?Q?_=E9?= <>",
            "=?koi8-r?B?88nT1MXNwSDEz9PUwdfLyQ==?= <>",
            "=?gb2312?B?z7XNs7ncwO3UsQ==?= <>",
            "=?gb18030?B?z7XNs7ncwO3UsQ==?= <>",
            "=?big5?B?tmyl86h0ss4=?= <>",
            "=?iso-2022-jp?B?GyRCJWEhPCVrR1s/LhsoQg==?= <>",
            "=?euc-kr?B?uN7AzyC9w726xds=?= <>",
            "=?Shift_JIS?B?g1aDWINlg4A=?= <>",
            "=?euc-jp?B?peGhvKXrx9u/rg==?= <>",
            "=?iso-2022-jp?B?GyRAJWEhPBsoQg==?= <>",
            "Syst\u{e8}me",
            "Mail Delivery <MAILER-DAEMON@>",
            "MAILER-DAEMON@",
        ] {
            let message = headers(&format!("From: {from}\r\n"));
            let v = fixed_verdict_from("", &message).await;
            assert!(
                !v.from_unusable && !v.from_lines_differ && !v.dmarc_reject,
                "{from:?}: {v:?}"
            );
            assert!(v.results.contains(&("dmarc", "none")), "{v:?}");
            assert!(!v.header.contains("pass"), "{v:?}");
            assert!(fixed_verdict(&message).await.from_unusable, "{from:?}");
        }
        let v = fixed_verdict_of("", b"From: Syst\xe8me\r\nTo: a@b.example\r\n\r\nhi\r\n").await;
        assert!(!v.from_unusable, "{v:?}");
        for from in [
            "=?utf-8?B?am9lQGZvb3RiYWxsLmV4YW1wbGUuY29t?= <>",
            "=?utf-8?Q?joe?= =?utf-8?Q?=EF=BC?= =?utf-8?Q?=A0football.example.com?= <>",
            "=?utf-7?Q?joe+AEA-football.example.com?= <>",
            "=?iso-2022-jp?B?am9lGyRCIXcbKEJmb290YmFsbC5leGFtcGxlLmNvbQ==?= <>",
            "=?gb2312?B?am9lo8Bmb290YmFsbC5leGFtcGxlLmNvbQ==?= <>",
            "=?big5?B?am9loklmb290YmFsbC5leGFtcGxlLmNvbQ==?= <>",
            "=?euc-kr?B?am9lo8Bmb290YmFsbC5leGFtcGxlLmNvbQ==?= <>",
            "=?shift_jis?B?am9lgZdmb290YmFsbC5leGFtcGxlLmNvbQ==?= <>",
            "=?euc-jp?B?am9lofdmb290YmFsbC5leGFtcGxlLmNvbQ==?= <>",
            "=?koi8-r?B?am9lQGZvb3RiYWxsLmV4YW1wbGUuY29t?= <>",
            "=?gb2312?B?am9lQGZvb3RiYWxsLmV4YW1wbGUuY29t?= <>",
            "=?big5?B?am9lQGZvb3RiYWxsLmV4YW1wbGUuY29t?= <>",
            "=?iso-2022-jp?B?am9lQGZvb3RiYWxsLmV4YW1wbGUuY29t?= <>",
            "=?euc-kr?B?am9lQGZvb3RiYWxsLmV4YW1wbGUuY29t?= <>",
            "=?hz-gb-2312?B?am9lQGZvb3RiYWxsLmV4YW1wbGUuY29t?= <>",
            "=?gb2312?Q?joe=A3?= =?gb2312?Q?=C0football.example.com?= <>",
            "=?gbk?Q?joe=A9=88football.example.com?= <>",
            "\"joe@football.example.com\" <>",
            "joe@football.example.com <MAILER-DAEMON@>",
            "<joe@football.example.com@>",
            "<joe\u{ff20}football.example.com>",
            "System (joe@football.example.com)",
            "Mail\u{1} <>",
            "Mail\r\nFrom: Mail",
        ] {
            let v = fixed_verdict_from("", &headers(&format!("From: {from}\r\n"))).await;
            assert!(v.from_unusable, "{from:?}: {v:?}");
        }
    }

    /// The domains a careless reader may show for a From value: it knows quotes, comments and lists, but
    /// takes any address it can make out, skips controls and blanks, and reads either end of a run of `@`.
    /// Written for this test, with none of the parsers the relay uses.
    fn shown(value: &str) -> std::collections::BTreeSet<String> {
        let decoded = value
            .replace("=40", "@")
            .replace("=?utf-8?Q?", "")
            .replace("?=", "");
        let mut members = vec![String::new()];
        let mut rest = decoded.chars().peekable();
        while let Some(c) = rest.next() {
            let member = members.last_mut().unwrap();
            match c {
                '"' => {
                    let mut quoted = String::new();
                    while let Some(q) = rest.next() {
                        match q {
                            '\\' => quoted.extend(rest.next()),
                            '"' => break,
                            _ => quoted.push(q),
                        }
                    }
                    // A quoted local part, or the member's name, unless it's all there is.
                    if rest.peek() != Some(&'@') {
                        member.push('\u{e000}');
                        member.push_str(&quoted.replace(['<', '>'], ""));
                        member.push('\u{e001}');
                    }
                }
                ',' | ';' => members.push(String::new()),
                _ => member.push(c),
            }
        }
        let mut out = std::collections::BTreeSet::new();
        for member in members {
            let mut addresses: Vec<String> = member
                .split('<')
                .skip(1)
                .map(|a| a.split('>').next().unwrap().to_owned())
                .collect();
            if addresses.is_empty() {
                addresses.push(member.clone());
            }
            // A blank ends the domain for some readers, and is skipped by others.
            for (address, spaces) in addresses.iter().flat_map(|a| [(a, false), (a, true)]) {
                let mut plain = String::new();
                let mut depth = 0;
                for c in address.chars() {
                    match c {
                        '(' => depth += 1,
                        ')' => depth = (depth - 1).max(0),
                        '\u{ff20}' | '\u{fe6b}' if depth == 0 => plain.push('@'),
                        _ if depth > 0 || c.is_control() || c == ' ' && !spaces => {}
                        _ => plain.push(c),
                    }
                }
                for part in plain.split('@').skip(1) {
                    let domain: String = part
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || ".-_".contains(*c))
                        .collect();
                    out.insert(domain.trim_matches('.').to_lowercase());
                }
            }
        }
        out
    }

    /// No accepted message shows that reader the domain whose policy it failed.
    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn from_agrees_with_a_careless_reader() {
        const PIECES: &[&str] = &[
            "joe@football.example.com",
            "x@other.example",
            "<joe@football.example.com>",
            "<x@other.example>",
            "<",
            ">",
            ",",
            ";",
            ":",
            "\"",
            "\\",
            " ",
            "\t",
            "\r\n ",
            "\0",
            "\u{1}",
            "\u{7f}",
            "@",
            ".",
            "[",
            "]",
            "a",
            "Joe",
            "=?utf-8?Q?joe=40football.example.com?=",
            "\u{e9}",
            "@football.example.com",
            "joe@football",
            ".example.com",
            "other.example",
            "\u{ff20}",
            "g:",
            "(c)",
            "x@football.example.co",
            "<x@football.example.co>",
            "m",
            "[mailto:x@other.example]",
        ];
        for from in FORGED
            .iter()
            .filter(|f| !f.contains("utf-7") && !f.contains("?B?"))
        {
            assert!(
                shown(from).contains("football.example.com"),
                "the reader itself: {from:?}: {:?}",
                shown(from)
            );
        }
        let count = std::env::var("HOPMAIL_FROM_CASES")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(20_000);
        let mut seed = 11u64;
        let mut next = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed >> 33).unwrap() % n
        };
        let mut accepted = 0;
        for _ in 0..count {
            let n = 2 + next(8);
            let from: String = (0..n).map(|_| PIECES[next(PIECES.len())]).collect();
            let env = if next(5) == 0 { "" } else { "x@other.example" };
            let v = fixed_verdict_from(env, &headers(&format!("From: {from}\r\n"))).await;
            if v.from_lines_differ || v.from_unusable || v.dmarc_reject {
                continue;
            }
            accepted += 1;
            assert!(
                !shown(&from).contains("football.example.com"),
                "{from:?} from {env:?}: {v:?}"
            );
        }
        assert!(accepted > count / 50, "{accepted} of {count}");
    }

    /// A name server on loopback that answers SERVFAIL, or nothing at all.
    #[cfg(feature = "fuzzing")]
    async fn failing_dns(answers: bool) -> Dns {
        use mail_auth::hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut server = NameServerConfig::udp("127.0.0.1".parse().unwrap());
        server.connections[0].port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut query = [0u8; 1500];
            while let Ok((n, peer)) = socket.recv_from(&mut query).await {
                if answers {
                    query[2] |= 0x80; // a response
                    query[3] = 0x82; // recursion available, SERVFAIL
                    let _ = socket.send_to(&query[..n], peer).await;
                }
            }
        });
        let mut opts = ResolverOpts::default();
        opts.timeout = std::time::Duration::from_millis(100);
        opts.attempts = 1;
        Dns {
            auth: Arc::new(
                MessageAuthenticator::new(ResolverConfig::from_name_servers(vec![server]), opts)
                    .unwrap(),
            ),
            hostname: "mx.example.org".to_owned(),
            records: None,
        }
    }

    /// An outage of DNS, or a broken policy record, is no reason to refuse a good From.
    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn a_failed_policy_lookup_leaves_from_usable() {
        let one = headers("From: <joe@football.example.com>\r\n");
        for answers in [true, false] {
            let dns = failing_dns(answers).await;
            let v = verdict_by(&dns, "joe@football.example.com", &one).await;
            assert!(v.results.contains(&("dmarc", "temperror")), "{v:?}");
            assert!(!v.from_unusable && !v.dmarc_reject, "{v:?}");
            let v = verdict_by(&dns, "", &headers("From: <a@x.example>, <b@y.example>\r\n")).await;
            assert!(v.from_unusable, "{v:?}");
        }
        for record in [
            "v=DMARC1; p=banana",
            "v=DMARC1",
            "v=DMARC1; p=",
            "p=reject",
            "\u{fffd}",
        ] {
            let dns = Dns::fixed("mx.example.org", &[("_dmarc.football.example.com", record)]);
            let v = verdict_by(&dns, "joe@football.example.com", &one).await;
            assert!(!v.from_unusable && !v.dmarc_reject, "{record:?}: {v:?}");
        }
    }

    /// A null sender alone, and only while From holds no address.
    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn a_bounce_may_have_only_a_name_in_from() {
        let name = headers("From: Mail Delivery Subsystem\r\n");
        let v = fixed_verdict_from("", &name).await;
        assert!(!v.from_unusable && !v.dmarc_reject, "{v:?}");
        assert!(v.results.contains(&("dmarc", "none")), "{v:?}");
        assert!(fixed_verdict(&name).await.from_unusable);
        for from in [
            "",
            "From: \"joe@football.example.com\"\r\n",
            "From: Mail Delivery Subsystem\r\nFrom: joe@\r\n",
            "From: =?utf-8?B?am9lQGZvb3RiYWxsLmV4YW1wbGUuY29t?=\r\n",
            "From: =?utf-8?Q?joe=40football.example.com?=\r\n",
            "From: Mail\r\n =?utf-8?Q?joe=40football.example.com?=\r\n",
            "From: joe\u{ff20}football.example.com\r\n",
            "From: <joe@football.example.com>, <x@other.example>\r\n",
        ] {
            let v = fixed_verdict_from("", &headers(from)).await;
            assert!(v.from_unusable, "{from:?}: {v:?}");
        }
        let v = fixed_verdict_from("", &headers("From: <joe@football.example.com>\r\n")).await;
        assert!(v.dmarc_reject, "{v:?}");
    }

    #[cfg(feature = "fuzzing")]
    fn headers(from: &str) -> String {
        format!("{from}To: <suzie@shopping.example.net>\r\nSubject: x\r\n\r\nHi.\r\n")
    }

    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn fixed_records_answer_tlsa_with_none() {
        let dns = Dns::fixed("mx.example.org", &[]);
        assert_eq!(
            dns.tlsa("_25._tcp.mx.football.example.com.").await,
            Ok(Vec::new())
        );
    }

    /// A forwarder whose HELO name refuses every sender, sending from a domain that lists it.
    #[cfg(feature = "fuzzing")]
    fn forwarder() -> Dns {
        Dns::fixed(
            "mx.example.org",
            &[
                ("out.fwd.example", "v=spf1 -all"),
                ("fwd.example", "v=spf1 ip4:192.0.2.0/24 -all"),
            ],
        )
    }

    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn spf_checks_mail_from_not_helo() {
        let dns = forwarder();
        let env = Envelope {
            ip: "192.0.2.1".parse().unwrap(),
            helo: "out.fwd.example",
            mail_from: "bounce@fwd.example",
        };
        let spf = dns.spf(env).await;
        assert_eq!(spf.result, "pass", "{}", spf.clause);
        assert_eq!(spf.domain, "fwd.example");
        assert!(spf.passes_for("fwd.example"));
        assert!(
            spf.clause.contains("smtp.mailfrom=bounce@fwd.example"),
            "{}",
            spf.clause
        );
        assert!(!spf.clause.contains("smtp.helo"), "{}", spf.clause);
    }

    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn spf_checks_helo_for_the_null_sender() {
        let dns = forwarder();
        let env = Envelope {
            ip: "192.0.2.1".parse().unwrap(),
            helo: "out.fwd.example",
            mail_from: "",
        };
        let spf = dns.spf(env).await;
        assert_eq!(spf.result, "fail", "{}", spf.clause);
        assert_eq!(spf.domain, "out.fwd.example");
        assert!(
            spf.clause.contains("smtp.helo=out.fwd.example"),
            "{}",
            spf.clause
        );
    }

    #[cfg(feature = "fuzzing")]
    #[tokio::test]
    async fn helo_note_is_not_read_as_iprevs_reason() {
        let v = fixed_verdict(RFC8463).await;
        assert!(
            v.header
                .starts_with("mx.example.org (helo name doesn't resolve);"),
            "{}",
            v.header
        );
        let iprev = v.header.split(';').find(|r| r.contains("iprev=")).unwrap();
        assert!(!iprev.contains("helo"), "{iprev}");
    }
}
