//! Reading a TOML table key by key, and remembering everything that's wrong.

use serde::de::DeserializeOwned;
use toml::{Table, Value};

use super::Problem;

/// One table of the file. Every key has to be asked for before [`finish`](Self::finish): what's
/// left is unknown, and an error (CFG.2).
pub(super) struct Reader<'p> {
    at: String,
    table: Table,
    asked: Vec<String>,
    problems: &'p mut Vec<Problem>,
}

impl<'p> Reader<'p> {
    pub fn new(at: String, table: Table, problems: &'p mut Vec<Problem>) -> Self {
        Self {
            at,
            table,
            asked: Vec::new(),
            problems,
        }
    }

    /// Reads a table that was in this one. Use [`finish`](Self::finish) on it too.
    pub fn inside(&mut self, key: &str, table: Table) -> Reader<'_> {
        Reader::new(self.path(key), table, self.problems)
    }

    fn path(&self, key: &str) -> String {
        if self.at.is_empty() {
            key.to_owned()
        } else {
            format!("{}.{key}", self.at)
        }
    }

    /// Notes that something about `key` is wrong.
    pub fn wrong(&mut self, key: &str, what: &str) {
        let problem = Problem {
            key: self.path(key),
            what: what.trim_end().to_owned(),
        };
        // Two parts that need the same missing thing say it once.
        if !self.problems.contains(&problem) {
            self.problems.push(problem);
        }
    }

    /// Whether something about `key` is known to be wrong.
    pub fn is_wrong(&self, key: &str) -> bool {
        let path = self.path(key);
        self.problems.iter().any(|p| p.key == path)
    }

    /// Whether `key` is there and hasn't been taken.
    pub fn has(&self, key: &str) -> bool {
        self.table.contains_key(key)
    }

    pub fn take_raw(&mut self, key: &str) -> Option<Value> {
        self.asked.push(key.to_owned());
        self.table.remove(key)
    }

    /// The value of `key`, if it's there and right.
    pub fn take<T: DeserializeOwned>(&mut self, key: &str) -> Option<T> {
        match self.take_raw(key)?.try_into() {
            Ok(value) => Some(value),
            Err(e) => {
                self.wrong(key, e.message());
                None
            }
        }
    }

    /// As [`take`](Self::take), and it has to be there.
    pub fn need<T: DeserializeOwned>(&mut self, key: &str) -> Option<T> {
        if !self.has(key) {
            self.asked.push(key.to_owned());
            self.wrong(key, "required");
            return None;
        }
        self.take(key)
    }

    /// As [`take`](Self::take), or `default`. `None` only if it's wrong.
    pub fn or<T: DeserializeOwned>(&mut self, key: &str, default: T) -> Option<T> {
        if self.has(key) {
            self.take(key)
        } else {
            self.asked.push(key.to_owned());
            Some(default)
        }
    }

    /// A table inside this one, if it's there.
    pub fn table(&mut self, key: &str) -> Option<Table> {
        self.take(key)
    }

    /// A table inside this one that has to be there.
    pub fn need_table(&mut self, key: &str) -> Option<Table> {
        self.need(key)
    }

    /// A table whose every key has a default and which reads itself, such as `log`. Each key is
    /// tried alone first, since reading it whole would stop at the first that's wrong.
    pub fn defaults<T: DeserializeOwned + Default>(&mut self, key: &str) -> T {
        let Some(table) = self.table(key) else {
            return T::default();
        };
        let mut right = Table::new();
        for (name, value) in table {
            let alone = Table::from_iter([(name.clone(), value.clone())]);
            match alone.try_into::<T>() {
                Ok(_) => {
                    right.insert(name, value);
                }
                Err(e) => self.wrong(&format!("{key}.{name}"), e.message()),
            }
        }
        right.try_into().unwrap_or_default()
    }

    /// Everything that wasn't asked for is unknown.
    pub fn finish(mut self) {
        let left: Vec<_> = self.table.keys().cloned().collect();
        self.asked.sort();
        self.asked.dedup();
        let known = self.asked.join("`, `");
        for key in left {
            self.wrong(&key, &format!("no such setting; there's `{known}`"));
        }
    }
}
