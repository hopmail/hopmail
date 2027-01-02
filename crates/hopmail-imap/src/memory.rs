//! What connections hold in memory, counted for all of them and for each account.
//!
//! Whatever grows with a message waits for room first. An account has a share, so that it can't
//! take the room of others, and waits for that share before it waits for anything else. What a
//! client only announced counts towards its account's share and not towards what's common.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use hopmail_model::{AccountId, AddressGroup, Part, PartBody, Summary};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};
use tokio::time::timeout;

use crate::Settings;
use crate::reply::{Done, Reply};

/// What each connection may hold of one kind without counting it. Small messages never wait.
pub(crate) const FREE: u64 = 64 << 10;
/// The most that's read from one message besides its bytes. Nearly all of it is search words, of
/// which a parser gives up to a million, each a string of its own.
const MAX_FOUND: u64 = 96 << 20;
/// How much is found in one byte at most: one character can stand for four words.
const FOUND: u64 = 80;
/// The most that an answer about one message takes, without the message's bytes.
const MAX_SHOWN: u64 = 16 << 20;
/// How many times as large as what it's made from an answer can be, that included.
const SHOWN: u64 = 4;
/// How long someone who holds some room waits for more. Two who wait for each other both give up.
const MORE: Duration = Duration::from_secs(30);

/// What it takes to read the structure of a message of `size` bytes: its bytes, once more on their
/// way, and what's found in them.
pub(crate) fn reading(size: u64) -> u64 {
    let found = size.saturating_mul(FOUND).min(MAX_FOUND);
    size.saturating_mul(2).saturating_add(found)
}

/// What it takes to show what weighs `weight`.
pub(crate) fn showing(weight: u64) -> u64 {
    weight.saturating_mul(SHOWN)
}

/// Bytes in the units that are counted.
fn kib(bytes: u64) -> u32 {
    u32::try_from(bytes.div_ceil(1 << 10)).unwrap_or(u32::MAX)
}

fn busy() -> Reply {
    Reply::no("LIMIT", "The server is busy, try again later")
}

/// The room there is.
pub(crate) struct Memory {
    common: Semaphore,
    /// What one account may hold, in units of 1024 bytes as all of these are.
    share: u32,
    /// The accounts that are connected.
    accounts: Mutex<HashMap<AccountId, Weak<Semaphore>>>,
}

impl Memory {
    pub fn new(settings: &Settings) -> Self {
        let least = reading(settings.max_message).saturating_add(MAX_SHOWN);
        let all = settings.max_memory.max(least.saturating_mul(2));
        Self {
            common: Semaphore::new(kib(all) as usize),
            share: kib(least.max(all / 4)),
            accounts: Mutex::default(),
        }
    }

    /// The share of an account, which all of its connections have together.
    pub fn of(&self, account: AccountId) -> Share<'_> {
        let mut accounts = self.accounts.lock().unwrap_or_else(PoisonError::into_inner);
        accounts.retain(|_, share| share.strong_count() > 0);
        let known = accounts.get(&account).and_then(Weak::upgrade);
        let own = known.unwrap_or_else(|| {
            let new = Arc::new(Semaphore::new(self.share as usize));
            accounts.insert(account, Arc::downgrade(&new));
            new
        });
        Share { memory: self, own }
    }
}

/// What one account may hold.
pub(crate) struct Share<'a> {
    memory: &'a Memory,
    own: Arc<Semaphore>,
}

impl<'a> Share<'a> {
    /// Room for `bytes`, once there is some.
    pub async fn room(&self, bytes: u64, patience: Duration) -> Done<Room<'a>> {
        let both = async {
            let mut room = self.announced(bytes, patience).await?;
            room.grow(bytes, patience).await?;
            Ok(room)
        };
        timeout(patience, both).await.unwrap_or(Err(busy().into()))
    }

    /// Room for `bytes` that aren't there yet: [`Room::grow`] it before they come.
    pub async fn announced(&self, bytes: u64, patience: Duration) -> Done<Room<'a>> {
        let mut room = Room {
            memory: self.memory,
            own: None,
            common: None,
        };
        if bytes > FREE {
            let wanted = kib(bytes).min(self.memory.share);
            let own = self.own.clone().acquire_many_owned(wanted);
            let own = timeout(patience, own).await.ok().and_then(Result::ok);
            room.own = Some(own.ok_or_else(busy)?);
        }
        Ok(room)
    }
}

/// Some of what all connections may hold at once, until it's dropped.
pub(crate) struct Room<'a> {
    memory: &'a Memory,
    own: Option<OwnedSemaphorePermit>,
    common: Option<SemaphorePermit<'a>>,
}

impl Room<'_> {
    /// Waits until there's common room for `bytes` in all.
    async fn grow(&mut self, bytes: u64, patience: Duration) -> Done<()> {
        let have = self.common.as_ref().map_or(0, SemaphorePermit::num_permits);
        let wanted = kib(bytes).min(self.memory.share) as usize;
        if bytes <= FREE || wanted <= have {
            return Ok(());
        }
        let more = u32::try_from(wanted - have).unwrap_or(u32::MAX);
        let more = timeout(patience, self.memory.common.acquire_many(more)).await;
        let more = more.ok().and_then(Result::ok).ok_or_else(busy)?;
        match &mut self.common {
            Some(common) => common.merge(more),
            None => self.common = Some(more),
        }
        Ok(())
    }

    /// The same for who holds some already, and so doesn't wait for long.
    pub async fn more(&mut self, bytes: u64, patience: Duration) -> Done<()> {
        self.grow(bytes, patience.min(MORE)).await
    }

    /// Gives back all but `bytes`.
    pub fn keep(&mut self, bytes: u64) {
        let keep = if bytes > FREE { kib(bytes) as usize } else { 0 };
        if keep == 0 {
            (self.own, self.common) = (None, None);
        }
        if let Some(own) = &mut self.own {
            drop(own.split(own.num_permits().saturating_sub(keep)));
        }
        if let Some(common) = &mut self.common {
            drop(common.split(common.num_permits().saturating_sub(keep)));
        }
    }

    /// Whether it's counted at all.
    pub fn is_counted(&self) -> bool {
        self.own.is_some()
    }
}

/// What a string takes beside its characters, and what a block in memory does.
const STRING: usize = 40;

fn of_strings<'a>(all: impl IntoIterator<Item = &'a String>) -> usize {
    all.into_iter().map(|s| s.len() + STRING).sum()
}

fn of_pairs(all: &[(String, String)]) -> usize {
    all.iter()
        .map(|(a, b)| a.len() + b.len() + 2 * STRING)
        .sum()
}

/// About how much memory a summary takes.
pub(crate) fn of_summary(summary: &Summary) -> u64 {
    let people = [
        &summary.from,
        &summary.sender,
        &summary.reply_to,
        &summary.to,
        &summary.cc,
        &summary.bcc,
    ];
    let of_group = |group: &AddressGroup| {
        let people = group.addresses.iter();
        let people = people.map(|a| of_strings(&a.name) + of_strings([&a.address]) + STRING);
        of_strings(&group.name) + STRING + people.sum::<usize>()
    };
    let people: usize = people.into_iter().flatten().map(of_group).sum();
    let ids = [
        &summary.message_id,
        &summary.in_reply_to,
        &summary.references,
    ];
    let ids: usize = ids.into_iter().map(of_strings).sum();
    let texts = of_strings(&summary.subject) + summary.preview.len();
    (size_of::<Summary>() + people + ids + texts) as u64
}

/// About how much memory a part takes, with all that's in it.
pub(crate) fn of_part(part: &Part) -> u64 {
    let texts = [
        &part.file_name,
        &part.content_id,
        &part.description,
        &part.location,
        &part.md5,
    ];
    let texts: usize = texts.into_iter().map(of_strings).sum();
    let names = [&part.id.0, &part.media_type, &part.subtype];
    let headers = part.headers.iter().map(|h| h.name.len() + STRING + 32);
    let disposition = part.disposition.as_ref();
    let disposition = disposition.map_or(0, |d| d.kind.len() + of_pairs(&d.parameters));
    let own = size_of::<Part>()
        + texts
        + of_strings(names)
        + headers.sum::<usize>()
        + of_pairs(&part.parameters)
        + of_strings(&part.language)
        + disposition;
    let inside = match &part.inside {
        PartBody::Leaf => 0,
        PartBody::Multipart(parts) => parts.iter().map(of_part).sum(),
        PartBody::Message(nested) => of_summary(&nested.summary) + of_part(&nested.root),
    };
    own as u64 + inside
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOON: Duration = Duration::from_millis(1);

    fn memory() -> Memory {
        Memory::new(&Settings::new("mail.example.org", 1 << 20))
    }

    /// An account that takes all it can leaves room for the next.
    #[tokio::test(start_paused = true)]
    async fn an_account_has_a_share_of_the_room() {
        let memory = memory();
        let most = u64::from(memory.share) << 10;
        let [ada, eve] = [1, 2].map(|n| AccountId::from_bytes([n; 16]));
        let (one, two) = (memory.of(ada), memory.of(ada));
        let held = one.room(most, SOON).await.unwrap();
        assert!(two.room(FREE + 1, SOON).await.is_err());
        assert!(two.room(FREE, SOON).await.is_ok());
        assert!(memory.of(eve).room(most, SOON).await.is_ok());
        drop(held);
        assert!(two.room(u64::MAX, SOON).await.is_ok());
        drop((one, two));
        memory.of(eve);
        assert_eq!(memory.accounts.lock().unwrap().len(), 1);
    }

    /// What's only announced takes nothing from others.
    #[tokio::test(start_paused = true)]
    async fn common_room_is_taken_as_it_is_used() {
        let memory = memory();
        let all = memory.common.available_permits();
        let share = memory.of(AccountId::from_bytes([1; 16]));
        let mut room = share.announced(1 << 20, SOON).await.unwrap();
        assert_eq!(memory.common.available_permits(), all);
        room.more(100 << 10, SOON).await.unwrap();
        room.more(200 << 10, SOON).await.unwrap();
        assert_eq!(memory.common.available_permits(), all - 200);
        room.keep(70 << 10);
        assert_eq!(memory.common.available_permits(), all - 70);
        assert_eq!(share.own.available_permits(), memory.share as usize - 70);
        room.keep(1);
        assert!(!room.is_counted());
        assert_eq!(memory.common.available_permits(), all);
    }

    #[test]
    fn reading_counts_what_is_found() {
        // Two bytes can be a word, and a word is a string.
        let (words, each) = (1 << 20, size_of::<String>() as u64 + 32);
        assert!(reading(2 * words) >= 2 * words + words * each);
        assert_eq!(reading(1 << 30), (2 << 30) + MAX_FOUND);
    }
}
