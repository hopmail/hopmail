//! The values of `docs/storage/schema.md`: maps with numbers for keys, and what's in them.
//!
//! Reading is strict. A field or value this build has no name for makes the whole record unreadable,
//! and its journal isn't opened: the next checkpoint would lose it otherwise.

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use ciborium::Value;
use hopmail_container::cbor::Document;
use hopmail_journal::Record;
use hopmail_model::{
    AccountId, Address, Commit, Counts, Incarnation, Keyword, MailboxId, MailboxName, MessageId,
    ObjectId, Protocol, Role, ThreadId, Time, Uid, UidValidity, WriteId,
};

/// Something a field can hold.
pub(crate) trait Field: Sized {
    fn write(&self) -> Value;
    fn read(value: &Value) -> Option<Self>;
}

/// A map being written.
#[derive(Default)]
pub(crate) struct Writing(Vec<(Value, Value)>);

impl Writing {
    pub fn put(mut self, key: u64, value: &impl Field) -> Self {
        self.0.push((key.into(), value.write()));
        self
    }

    pub fn maybe(self, key: u64, value: Option<&impl Field>) -> Self {
        match value {
            Some(value) => self.put(key, value),
            None => self,
        }
    }

    pub fn value(self) -> Value {
        Value::Map(self.0)
    }

    pub fn document(self) -> Document {
        Document::new(self.value())
    }
}

/// A map being read.
pub(crate) struct Reading<'a> {
    fields: &'a [(Value, Value)],
    known: usize,
}

impl<'a> Reading<'a> {
    pub fn new(value: &'a Value) -> Option<Self> {
        let fields = value.as_map()?;
        Some(Self { fields, known: 0 })
    }

    fn find(&mut self, key: u64) -> Option<&'a Value> {
        let key = Value::from(key);
        let (_, value) = self.fields.iter().find(|(k, _)| *k == key)?;
        self.known += 1;
        Some(value)
    }

    /// A field that has to be there.
    pub fn need<T: Field>(&mut self, key: u64) -> Option<T> {
        T::read(self.find(key)?)
    }

    /// One that may be missing, but not wrong.
    #[expect(clippy::option_option, reason = "unreadable, or not there")]
    pub fn maybe<T: Field>(&mut self, key: u64) -> Option<Option<T>> {
        match self.find(key) {
            Some(value) => T::read(value).map(Some),
            None => Some(None),
        }
    }

    /// `value`, unless there are fields nobody asked for.
    pub fn end<T>(self, value: T) -> Option<T> {
        (self.known == self.fields.len()).then_some(value)
    }
}

/// A record's value, whose fields `read` knows all of.
#[expect(clippy::option_option, reason = "unreadable, or nothing there")]
pub(crate) fn value<'a, T>(
    record: &'a Record,
    read: impl FnOnce(&mut Reading<'a>) -> Option<T>,
) -> Option<Option<T>> {
    let Some(document) = &record.value else {
        return Some(None);
    };
    let mut fields = Reading::new(document.value())?;
    let value = read(&mut fields)?;
    fields.end(Some(value))
}

macro_rules! numbers {
    ($($type:ty),*) => {$(
        impl Field for $type {
            fn write(&self) -> Value {
                (*self).into()
            }
            fn read(value: &Value) -> Option<Self> {
                value.as_integer()?.try_into().ok()
            }
        }
    )*};
}
numbers!(u32, u64, i64);

macro_rules! ids {
    ($($type:ty),*) => {$(
        impl Field for $type {
            fn write(&self) -> Value {
                self.to_bytes().write()
            }
            fn read(value: &Value) -> Option<Self> {
                Field::read(value).map(Self::from_bytes)
            }
        }
    )*};
}
ids!(
    AccountId,
    Incarnation,
    MailboxId,
    MessageId,
    ObjectId,
    ThreadId,
    WriteId
);

/// Things that are made from text, and refuse some.
macro_rules! texts {
    ($($type:ty),*) => {$(
        impl Field for $type {
            fn write(&self) -> Value {
                self.as_str().into()
            }
            fn read(value: &Value) -> Option<Self> {
                value.as_text()?.parse().ok()
            }
        }
    )*};
}
texts!(String, Address, Keyword, MailboxName);

/// Things that come from a list, by their place in it, from 1. New ones are added at the end.
macro_rules! listed {
    ($($type:ty: $list:expr;)*) => {$(
        impl Field for $type {
            fn write(&self) -> Value {
                let at = $list.iter().position(|one| one == self);
                // 0 can't be read back, and what can't isn't committed.
                at.map_or(0, |at| at as u64 + 1).into()
            }
            fn read(value: &Value) -> Option<Self> {
                let at = usize::try_from(u64::read(value)?).ok()?.checked_sub(1)?;
                $list.get(at).copied()
            }
        }
    )*};
}
listed! {
    Role: Role::ALL;
    Protocol: PROTOCOLS;
}

/// Every protocol, as the schema numbers them.
pub(crate) const PROTOCOLS: [Protocol; 4] = [
    Protocol::Mail,
    Protocol::Sending,
    Protocol::Calendars,
    Protocol::Contacts,
];

impl Field for bool {
    fn write(&self) -> Value {
        (*self).into()
    }
    fn read(value: &Value) -> Option<Self> {
        value.as_bool()
    }
}

impl<const N: usize> Field for [u8; N] {
    fn write(&self) -> Value {
        Value::Bytes(self.to_vec())
    }
    fn read(value: &Value) -> Option<Self> {
        value.as_bytes()?.as_slice().try_into().ok()
    }
}

impl Field for Time {
    fn write(&self) -> Value {
        self.0.write()
    }
    fn read(value: &Value) -> Option<Self> {
        i64::read(value).map(Self)
    }
}

impl Field for Commit {
    fn write(&self) -> Value {
        self.0.write()
    }
    fn read(value: &Value) -> Option<Self> {
        u64::read(value).map(Self)
    }
}

impl Field for Uid {
    fn write(&self) -> Value {
        self.get().write()
    }
    fn read(value: &Value) -> Option<Self> {
        Self::new(u32::read(value)?)
    }
}

impl Field for UidValidity {
    fn write(&self) -> Value {
        self.0.get().write()
    }
    fn read(value: &Value) -> Option<Self> {
        NonZeroU32::new(u32::read(value)?).map(Self)
    }
}

impl Field for Counts {
    fn write(&self) -> Value {
        let all = [
            self.messages,
            self.deleted,
            self.unseen,
            self.size,
            self.emails,
            self.unread_emails,
            self.threads,
            self.unread_threads,
        ];
        Value::Array(all.iter().map(Field::write).collect())
    }
    fn read(value: &Value) -> Option<Self> {
        let all: Vec<u64> = Field::read(value)?;
        let [
            messages,
            deleted,
            unseen,
            size,
            emails,
            unread_emails,
            threads,
            unread_threads,
        ] = all[..]
        else {
            return None;
        };
        Some(Self {
            messages,
            deleted,
            unseen,
            size,
            emails,
            unread_emails,
            threads,
            unread_threads,
        })
    }
}

impl<T: Field> Field for Vec<T> {
    fn write(&self) -> Value {
        Value::Array(self.iter().map(Field::write).collect())
    }
    fn read(value: &Value) -> Option<Self> {
        value.as_array()?.iter().map(Field::read).collect()
    }
}

impl<T: Field + Ord> Field for BTreeSet<T> {
    fn write(&self) -> Value {
        Value::Array(self.iter().map(Field::write).collect())
    }
    fn read(value: &Value) -> Option<Self> {
        value.as_array()?.iter().map(Field::read).collect()
    }
}

impl<A: Field, B: Field> Field for (A, B) {
    fn write(&self) -> Value {
        Value::Array(vec![self.0.write(), self.1.write()])
    }
    fn read(value: &Value) -> Option<Self> {
        let [a, b] = value.as_array()?.as_slice() else {
            return None;
        };
        Some((A::read(a)?, B::read(b)?))
    }
}

impl<A: Field, B: Field, C: Field> Field for (A, B, C) {
    fn write(&self) -> Value {
        Value::Array(vec![self.0.write(), self.1.write(), self.2.write()])
    }
    fn read(value: &Value) -> Option<Self> {
        let [a, b, c] = value.as_array()?.as_slice() else {
            return None;
        };
        Some((A::read(a)?, B::read(b)?, C::read(c)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn same<T: Field + PartialEq + std::fmt::Debug>(value: &T) {
        assert_eq!(T::read(&value.write()).as_ref(), Some(value));
    }

    #[test]
    fn what_comes_from_a_list_keeps_its_number() {
        for (number, role) in (1u64..).zip(Role::ALL) {
            assert_eq!(role.write(), number.into());
            same(&role);
        }
        for (number, protocol) in (1u64..).zip(PROTOCOLS) {
            assert_eq!(protocol.write(), number.into());
            same(&protocol);
        }
        assert_eq!(Role::read(&0.into()), None);
        assert_eq!(Role::read(&7.into()), None);
    }

    #[test]
    fn a_field_nobody_knows_is_an_error() {
        let map = Writing::default().put(0, &1u64).put(7, &true).value();
        let mut reading = Reading::new(&map).unwrap();
        assert_eq!(reading.need::<u64>(0), Some(1));
        assert_eq!(reading.maybe::<u64>(1), Some(None));
        assert_eq!(reading.end(()), None);
        let mut reading = Reading::new(&map).unwrap();
        assert_eq!(reading.maybe::<u64>(7), None, "there, but no number");
    }
}
