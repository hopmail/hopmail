//! One account, by one protocol, until it ends.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use hopmail_model::{
    ByteRange, Commit, DeliveryFacts, Ended, Error, Filter, Listing, Mail, MailChange, MailChanges,
    MailWrite, MailboxId, Mailboxes, Message, MessageId, ObjectId, ObjectInfo, Objects, Placed,
    Plaintext, Profile, Protocol, Query, QueryAnswer, Result, Session, Snippet, State, Summary,
    Thread, ThreadId, Time, Uid, WriteId, Written,
};
use tokio::sync::watch;

use crate::account::{Account, described};
use crate::mail::New;
use crate::mail::search::{self, Brief, Content, Needs, Words};
use crate::object::Commitment;
use crate::world::{Opened, World};

/// Runs what blocks where that's allowed. It ends even if nobody waits for it any more.
pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let done = tokio::task::spawn_blocking(work).await;
    // It panicked, or the process is ending.
    done.unwrap_or(Err(Error::Unavailable))
}

pub(crate) struct AccountSession {
    world: Arc<World>,
    account: Arc<Account>,
    protocol: Protocol,
    ended: watch::Receiver<Option<Ended>>,
    commits: watch::Receiver<Commit>,
}

impl AccountSession {
    pub fn new(world: Arc<World>, opened: Opened, protocol: Protocol) -> Self {
        let Opened { account, ended } = opened;
        Self {
            world,
            protocol,
            ended,
            commits: account.ledger().moved(),
            account,
        }
    }

    /// The account, unless the session is over.
    fn account(&self) -> Result<&Arc<Account>> {
        match *self.ended.borrow() {
            Some(why) => Err(Error::SessionEnded(why)),
            None => Ok(&self.account),
        }
    }

    async fn read(
        &self,
        object: ObjectId,
        commitment: Commitment,
        range: ByteRange,
    ) -> Result<Plaintext> {
        let account = self.account()?.clone();
        blocking(move || account.read(object, &commitment, range)).await
    }

    /// Reads and parses a message, or an object that's to be one.
    async fn content(&self, object: ObjectId, commitment: Commitment) -> Result<Content> {
        let raw = self.read(object, commitment, ByteRange::WHOLE).await?;
        let parsed = self.account.parser().parse(raw.clone()).await;
        Ok(Content { raw, parsed })
    }

    async fn brief(&self, object: ObjectId, commitment: Commitment) -> Result<Arc<Brief>> {
        if let Some(brief) = self.account.brief(object) {
            return Ok(brief);
        }
        let content = self.content(object, commitment).await?;
        Ok(self.account.keep_brief(object, &content))
    }

    /// The object and commitment of each message that's there.
    fn objects_of(&self, ids: &[MessageId]) -> Result<Vec<Option<(ObjectId, Commitment)>>> {
        let state = self.account()?.ledger().state();
        let object = |id: &MessageId| {
            let letter = state.letter(*id)?;
            Some((letter.message.object, letter.commitment))
        };
        Ok(ids.iter().map(object).collect())
    }
}

#[async_trait]
impl Session for AccountSession {
    fn protocol(&self) -> Protocol {
        self.protocol
    }

    async fn profile(&self) -> Result<Profile> {
        let info = self.world.info(self.account()?.id())?;
        Ok(Profile {
            account: info.id,
            name: info.name,
            addresses: info.addresses,
        })
    }

    async fn ended(&self) -> Ended {
        let mut ended = self.ended.clone();
        let why = ended.wait_for(Option::is_some).await;
        why.ok().and_then(|why| *why).unwrap_or(Ended::Closed)
    }

    async fn state(&self) -> Result<State> {
        Ok(self.account()?.ledger().state().now())
    }

    async fn changed(&self, after: Commit) -> Result<Commit> {
        let mut commits = self.commits.clone();
        tokio::select! {
            biased;
            why = self.ended() => Err(Error::SessionEnded(why)),
            newest = commits.wait_for(|c| *c > after) => {
                newest.map(|c| *c).map_err(|_| Error::SessionEnded(Ended::Closed))
            }
        }
    }

    fn objects(&self) -> &dyn Objects {
        self
    }

    fn mail(&self) -> Result<&dyn Mail> {
        match self.protocol {
            Protocol::Mail => Ok(self),
            _ => Err(Error::Unsupported),
        }
    }
}

#[async_trait]
impl Objects for AccountSession {
    async fn upload(&self, id: WriteId, bytes: Plaintext) -> Result<ObjectInfo> {
        let account = self.account()?.clone();
        let protocol = self.protocol;
        blocking(move || account.upload(id, &bytes, protocol, Time::now())).await
    }

    async fn info(&self, object: ObjectId) -> Result<ObjectInfo> {
        let (_, size) = self.account()?.object(object, self.protocol)?;
        Ok(ObjectInfo { id: object, size })
    }

    async fn read(&self, object: ObjectId, range: ByteRange) -> Result<Plaintext> {
        let (commitment, size) = self.account()?.object(object, self.protocol)?;
        if range.start >= size || range.len == 0 {
            return Ok(Plaintext::default());
        }
        // All of it, however that was asked for, is checked to the end.
        let whole = range.start == 0 && range.len >= size;
        let range = if whole { ByteRange::WHOLE } else { range };
        self.read(object, commitment, range).await
    }
}

#[async_trait]
impl Mail for AccountSession {
    async fn mailboxes(&self) -> Result<Mailboxes> {
        let state = self.account()?.ledger().state();
        Ok(Mailboxes {
            state: state.now(),
            mailboxes: state.mailboxes(),
        })
    }

    async fn list(&self, mailbox: MailboxId, after: Option<Uid>, limit: usize) -> Result<Listing> {
        let state = self.account()?.ledger().state();
        let mut listed = state.listed(mailbox, after).ok_or(Error::NotFound)?;
        let placed = listed.by_ref().take(limit).filter_map(|letter| {
            let message = &letter.message;
            let place = message.places.get(&mailbox)?;
            Some(Placed {
                uid: place.uid,
                deleted: place.deleted,
                message: message.id,
                keywords: message.keywords.clone(),
                modified: message.modified,
            })
        });
        Ok(Listing {
            messages: placed.collect(),
            more: listed.next().is_some(),
            state: state.now(),
        })
    }

    async fn messages(&self, ids: &[MessageId]) -> Result<Vec<Option<Message>>> {
        let state = self.account()?.ledger().state();
        let get = |id: &MessageId| state.letter(*id).map(|l| l.message.clone());
        Ok(ids.iter().map(get).collect())
    }

    async fn summaries(&self, ids: &[MessageId]) -> Result<Vec<Option<Summary>>> {
        let mut summaries = Vec::with_capacity(ids.len());
        for object in self.objects_of(ids)? {
            summaries.push(match object {
                Some((object, commitment)) => {
                    let brief = self.brief(object, commitment).await?;
                    Some(brief.summary.clone())
                }
                None => None,
            });
        }
        Ok(summaries)
    }

    async fn threads(&self, ids: &[ThreadId]) -> Result<Vec<Option<Thread>>> {
        let state = self.account()?.ledger().state();
        let get = |id: &ThreadId| {
            let messages: Vec<_> = state.thread(*id).iter().map(|l| l.message.id).collect();
            (!messages.is_empty()).then_some(Thread { id: *id, messages })
        };
        Ok(ids.iter().map(get).collect())
    }

    async fn holding(&self, objects: &[ObjectId]) -> Result<Vec<Vec<MessageId>>> {
        let state = self.account()?.ledger().state();
        let holding = |object: &ObjectId| state.users(*object).collect();
        Ok(objects.iter().map(holding).collect())
    }

    async fn delivery(&self, message: MessageId) -> Result<Option<DeliveryFacts>> {
        let account = self.account()?.clone();
        blocking(move || account.facts(message)).await
    }

    async fn changes(&self, since: State, limit: Option<usize>) -> Result<MailChanges> {
        self.account()?.changes(since, limit)
    }

    async fn query(&self, query: &Query) -> Result<QueryAnswer> {
        query.filter.check()?;
        let words = Words::of(&query.filter, &**self.account()?.parser()).await;
        let (state, candidates) = {
            let state = self.account()?.ledger().state();
            (state.now(), search::candidates(&state, query))
        };
        let (mut found, mut partial) = (Vec::new(), false);
        for mut candidate in candidates {
            let needs = candidate.needs();
            if needs == Needs::Nothing {
                found.push(candidate);
                continue;
            }
            let letter = &candidate.letter;
            let (object, commitment) = (letter.message.object, letter.commitment);
            let read = if needs == Needs::Brief {
                let brief = self.brief(object, commitment).await;
                brief.map(|brief| (brief, None))
            } else {
                let content = self.content(object, commitment).await;
                content.map(|c| (self.account.keep_brief(object, &c), Some(c)))
            };
            match read {
                Ok((brief, content)) => {
                    if candidate.settle(&query.sort, &words, &brief, content.as_ref()) {
                        found.push(candidate);
                    }
                }
                Err(over @ Error::SessionEnded(_)) => return Err(over),
                // It's been logged. The others can still be found.
                Err(_) => partial = true,
            }
        }
        search::answer(found, query, state, partial)
    }

    async fn snippets(
        &self,
        filter: &Filter,
        messages: &[MessageId],
    ) -> Result<Vec<Option<Snippet>>> {
        filter.check()?;
        let words = Words::of(filter, &**self.account()?.parser()).await;
        let mut snippets = Vec::with_capacity(messages.len());
        for object in self.objects_of(messages)? {
            snippets.push(match object {
                Some((object, commitment)) => {
                    let content = self.content(object, commitment).await?;
                    Some(search::snippet(&content.parsed, filter, &words))
                }
                None => None,
            });
        }
        Ok(snippets)
    }

    async fn write(&self, write: &MailWrite) -> Result<Written> {
        if let Some(first) = self.account()?.ledger().state().answered(write.id) {
            return Ok(first.clone());
        }
        // Reading and parsing take a while, so they're done before anything is locked.
        let mut new = BTreeMap::new();
        for change in &write.changes {
            let MailChange::AddMessage(message) = change else {
                continue;
            };
            let id = message.object;
            if new.contains_key(&id) {
                continue;
            }
            let Ok((commitment, size)) = self.account()?.object(id, Protocol::Mail) else {
                continue;
            };
            let raw = self.read(id, commitment, ByteRange::WHOLE).await?;
            let parsed = self.account.parse(raw.clone()).await;
            let content = Content { raw, parsed };
            self.account.keep_brief(id, &content);
            let made = New {
                commitment,
                size,
                ..described(&content.parsed)
            };
            new.insert(id, made);
        }
        let (account, write) = (self.account()?.clone(), write.clone());
        blocking(move || account.write(&write, &new, Time::now())).await
    }
}
