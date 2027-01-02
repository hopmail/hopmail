//! What checking one message may cost in DNS (INB.11). Every lookup is work a sender can order.
//!
//! mail-auth itself stops SPF after 10 lookups. The rest is counted here, in the cache it is handed:
//! it asks the cache before each query, and stores the answer after it.

use std::borrow::Borrow;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Mutex;

use mail_auth::hickory_resolver::proto::op::ResponseCode;
use mail_auth::{DnsCache, Negative, RecordSet, ResolverCache, SpfResult, TxtRecord};

/// Signatures whose key is looked up, for DKIM and again for an ARC chain.
pub const MAX_SIGNATURES: usize = 10;
/// Empty answers an SPF check may meet (RFC 7208, 4.6.4).
const MAX_VOIDS: usize = 2;

const NXDOMAIN: Negative = Negative {
    code: ResponseCode::NXDomain,
};

/// The lookups one check may still make.
#[derive(Debug)]
pub struct Purse {
    keys: Option<usize>,
    /// Whether the client's addresses are `IPv6`: mechanisms only look up addresses of its kind.
    v6: bool,
    spent: Mutex<Spent>,
}

#[derive(Debug, Default)]
struct Spent {
    keys: usize,
    voids: usize,
    /// The last address query has no answer yet. An empty one isn't always stored, so the next query
    /// settles it.
    open: bool,
    /// The last address query came from `exists`, whose answer is never stored.
    exists: bool,
    /// The next one does.
    exists_next: bool,
    /// A query was turned down.
    refused: bool,
}

impl Spent {
    /// Counts the last address query as empty if it has no answer by now, and says whether another
    /// one may be made.
    fn settle(&mut self) -> bool {
        self.voids += usize::from(std::mem::take(&mut self.open));
        self.refused |= self.voids > MAX_VOIDS;
        !self.refused
    }
}

impl Purse {
    /// For one SPF check of `client`.
    pub fn spf(client: IpAddr) -> Self {
        Self {
            keys: None,
            v6: client.is_ipv6(),
            spent: Mutex::default(),
        }
    }

    /// For the signatures of one message.
    pub fn signatures() -> Self {
        Self {
            keys: Some(MAX_SIGNATURES),
            v6: false,
            spent: Mutex::default(),
        }
    }

    fn spent(&self) -> std::sync::MutexGuard<'_, Spent> {
        self.spent.lock().expect("the count is never poisoned")
    }

    /// Whether one more TXT record may be looked up: none behind the last empty answer allowed.
    /// mail-auth ends the check at a record it doesn't get, with `permerror` for an `include` or a
    /// `redirect`. For the explanation of a `fail` the result stays, so an `exists` that led to it
    /// counts as matched in [`Purse::too_many_voids`].
    fn text(&self) -> bool {
        let mut s = self.spent();
        s.keys += 1;
        s.voids + usize::from(s.open) <= MAX_VOIDS && self.keys.is_none_or(|max| s.keys <= max)
    }

    /// Whether one more address, MX or PTR record may be looked up.
    fn address(&self) -> bool {
        let mut s = self.spent();
        s.exists = std::mem::take(&mut s.exists_next);
        s.open = s.settle();
        s.open
    }

    /// Whether the kind of address the client doesn't have may be looked up. Only `exists` asks for
    /// it, beside the client's own kind and `IPv4` first. Both get the same answer: mail-auth asks DNS
    /// for the two of them unless it has both.
    fn other_kind(&self) -> bool {
        let mut s = self.spent();
        if self.v6 {
            s.exists_next = true;
            s.settle()
        } else {
            s.exists = true;
            !s.refused
        }
    }

    fn answered(&self, empty: bool) {
        let mut s = self.spent();
        s.open = false;
        s.voids += usize::from(empty);
    }

    /// Whether the SPF check that ended in `result` met too many empty answers, which makes it a
    /// `permerror`.
    ///
    /// mail-auth tells nobody what an `exists` found. One with another address lookup behind it counts
    /// as empty, and one that is the last of them as matched (the exception INB.11 names).
    pub fn too_many_voids(&self, result: SpfResult) -> bool {
        let s = self.spent();
        let last = s.open && !s.exists && result != SpfResult::TempError;
        s.refused || s.voids + usize::from(last) > MAX_VOIDS
    }
}

/// A DNS answer that may be empty.
trait Answer {
    fn nothing() -> Self;
    fn is_empty(&self) -> bool;
}

impl Answer for TxtRecord {
    fn nothing() -> Self {
        Self::Error(NXDOMAIN.into())
    }
    fn is_empty(&self) -> bool {
        matches!(self, Self::Error(_))
    }
}

impl<T> Answer for Result<RecordSet<T>, Negative> {
    fn nothing() -> Self {
        Err(NXDOMAIN)
    }
    fn is_empty(&self) -> bool {
        self.as_ref().map_or(true, |set| set.records.is_empty())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Text,
    /// What a mechanism looks up for this client.
    Address,
    /// Addresses of the kind the client doesn't have.
    OtherAddress,
}

/// One record type of [`Bounded`].
pub struct Counted<'a, C> {
    inner: Option<&'a C>,
    purse: &'a Purse,
    kind: Kind,
}

impl<K, V: Answer, C: ResolverCache<K, V>> ResolverCache<K, V> for Counted<'_, C> {
    fn get<Q>(&self, name: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let may = match self.kind {
            Kind::Text => self.purse.text(),
            Kind::Address => self.purse.address(),
            Kind::OtherAddress => self.purse.other_kind(),
        };
        if !may {
            return Some(V::nothing());
        }
        let known = self.inner.and_then(|c| c.get(name));
        if let Some(answer) = &known
            && self.kind == Kind::Address
        {
            self.purse.answered(answer.is_empty());
        }
        known
    }

    fn remove<Q>(&self, _: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    fn insert(&self, _: K, answer: V, _: std::time::Instant) {
        if self.kind == Kind::Address {
            self.purse.answered(answer.is_empty());
        }
    }
}

/// The cache mail-auth is handed: counts each lookup against a [`Purse`], answers from `C` where it
/// can, and stores nothing.
pub struct Bounded<'a, C: DnsCache> {
    txt: Counted<'a, C::Txt>,
    mx: Counted<'a, C::Mx>,
    ipv4: Counted<'a, C::Ipv4>,
    ipv6: Counted<'a, C::Ipv6>,
    ptr: Counted<'a, C::Ptr>,
}

impl<'a, C: DnsCache> Bounded<'a, C> {
    /// Lookups paid from `purse`, answered by `known` first.
    pub fn new(known: Option<&'a C>, purse: &'a Purse) -> Self {
        let (ipv4, ipv6) = if purse.v6 {
            (Kind::OtherAddress, Kind::Address)
        } else {
            (Kind::Address, Kind::OtherAddress)
        };
        Self {
            txt: Counted {
                inner: known.and_then(C::txt),
                purse,
                kind: Kind::Text,
            },
            mx: Counted {
                inner: known.and_then(C::mx),
                purse,
                kind: Kind::Address,
            },
            ipv4: Counted {
                inner: known.and_then(C::ipv4),
                purse,
                kind: ipv4,
            },
            ipv6: Counted {
                inner: known.and_then(C::ipv6),
                purse,
                kind: ipv6,
            },
            ptr: Counted {
                inner: known.and_then(C::ptr),
                purse,
                kind: Kind::Address,
            },
        }
    }
}

impl<'a, C: DnsCache> DnsCache for Bounded<'a, C> {
    type Txt = Counted<'a, C::Txt>;
    type Mx = Counted<'a, C::Mx>;
    type Ipv4 = Counted<'a, C::Ipv4>;
    type Ipv6 = Counted<'a, C::Ipv6>;
    type Ptr = Counted<'a, C::Ptr>;

    fn txt(&self) -> Option<&Self::Txt> {
        Some(&self.txt)
    }
    fn mx(&self) -> Option<&Self::Mx> {
        Some(&self.mx)
    }
    fn ipv4(&self) -> Option<&Self::Ipv4> {
        Some(&self.ipv4)
    }
    fn ipv6(&self) -> Option<&Self::Ipv6> {
        Some(&self.ipv6)
    }
    fn ptr(&self) -> Option<&Self::Ptr> {
        Some(&self.ptr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use SpfResult::{Fail, Pass, TempError};

    fn v4() -> Purse {
        Purse::spf(IpAddr::from([192, 0, 2, 1]))
    }

    #[test]
    fn inb_11_two_empty_answers_are_allowed_and_a_third_is_not() {
        // Stored as empty, or not stored at all.
        for stored in [true, false] {
            let p = v4();
            for _ in 0..2 {
                assert!(p.address());
                if stored {
                    p.answered(true);
                }
            }
            assert!(!p.too_many_voids(Fail), "two: {p:?}");
            assert!(p.address(), "a third query may still find something");
            if stored {
                p.answered(true);
            }
            assert!(p.too_many_voids(Fail), "three: {p:?}");
            assert!(!p.text(), "no record is looked up behind it");
            assert!(!p.address(), "and there is no fourth");
        }
    }

    #[test]
    fn inb_11_answers_with_records_and_outages_are_not_empty() {
        let p = v4();
        for _ in 0..9 {
            assert!(p.address());
            p.answered(false);
        }
        assert!(!p.too_many_voids(Pass));
        for _ in 0..3 {
            assert!(p.address());
        }
        assert!(!p.too_many_voids(TempError), "the third query failed");
    }

    /// Nobody learns what `exists` found, so one that ends the check counts as found.
    #[test]
    fn inb_11_an_exists_that_ends_the_check_is_not_empty() {
        for v6 in [false, true] {
            let p = Purse { v6, ..v4() };
            let exists = || {
                if v6 {
                    [p.other_kind(), p.address()]
                } else {
                    [p.address(), p.other_kind()]
                }
            };
            for _ in 0..3 {
                assert_eq!(exists(), [true; 2], "{p:?}");
            }
            assert!(!p.too_many_voids(Pass), "{p:?}");
            assert!(!p.text(), "no record is looked up behind it");
            assert!(!p.too_many_voids(Fail), "only its explanation: {p:?}");
            assert_eq!(exists(), [false; 2], "three came before this one: {p:?}");
            assert!(!p.text(), "nor is anything else looked up");
            assert!(p.too_many_voids(Fail));
        }
    }

    #[test]
    fn inb_11_ten_keys_are_looked_up() {
        let p = Purse::signatures();
        assert_eq!((0..50).filter(|_| p.text()).count(), MAX_SIGNATURES);
    }
}
