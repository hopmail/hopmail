//! What's wrong with a volume, and what's only worth knowing.

use std::fmt;

/// How bad a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Something a healthy volume can have: a write that a crash cut, a record this reader skips.
    Note,
    /// Something a healthy volume can't have.
    Damage,
}

/// One thing found.
#[derive(Clone, Debug)]
pub struct Finding {
    /// How bad it is.
    pub severity: Severity,
    /// The file or directory, from the top of the volume.
    pub place: String,
    /// What's the matter with it.
    pub what: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let severity = match self.severity {
            Severity::Note => "note",
            Severity::Damage => "DAMAGE",
        };
        // Names on a volume may be anyone's: nothing in them reaches the terminal as it is.
        write!(
            f,
            "{severity}: {}: {}",
            self.place.escape_debug(),
            self.what
        )
    }
}

/// Everything found, and how much was read.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// In the order it was found.
    pub findings: Vec<Finding>,
    /// Files read.
    pub files: u64,
}

impl Report {
    pub(crate) fn damage(&mut self, place: impl Into<String>, what: impl Into<String>) {
        self.add(Severity::Damage, place.into(), what.into());
    }

    pub(crate) fn note(&mut self, place: impl Into<String>, what: impl Into<String>) {
        self.add(Severity::Note, place.into(), what.into());
    }

    pub(crate) fn add(&mut self, severity: Severity, place: String, what: String) {
        self.findings.push(Finding {
            severity,
            place,
            what,
        });
    }

    /// Whether anything is damaged.
    pub fn damaged(&self) -> bool {
        self.damages().next().is_some()
    }

    /// The damage alone.
    pub fn damages(&self) -> impl Iterator<Item = &Finding> {
        let damage = |f: &&Finding| f.severity == Severity::Damage;
        self.findings.iter().filter(damage)
    }
}
