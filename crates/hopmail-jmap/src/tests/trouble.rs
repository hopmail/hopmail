//! A store that loses answers, or writes something else just before.

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use hopmail_model::{
    ByteRange, Client, Commit, Credential, DeliveryFacts, Ended, Error, Filter, Listing, Mail,
    MailChange, MailChanges, MailWrite, MailboxId, Mailboxes, Message, MessageId, NewMailbox,
    ObjectId, ObjectInfo, Objects, Plaintext, Profile, Protocol, Query, QueryAnswer, Result,
    Session, SignIn, Snippet, State, Summary, Thread, ThreadId, Uid, WriteId, Written,
};
use hopmail_parse::MessageReader;
use serde_json::json;

use super::Setup;
use crate::{Jmap, Limits};

#[derive(Default)]
struct Trouble {
    /// How many answers to writes and uploads are still to be lost.
    lose: AtomicUsize,
    /// How many writes are still to come second.
    late: AtomicUsize,
    writes: Mutex<Vec<WriteId>>,
}

impl Trouble {
    fn next(counter: &AtomicUsize) -> bool {
        let left = counter.load(SeqCst);
        counter.store(left.saturating_sub(1), SeqCst);
        left > 0
    }

    fn answer<T>(&self, id: WriteId, answer: Result<T>) -> Result<T> {
        self.writes.lock().unwrap().push(id);
        if Self::next(&self.lose) {
            Err(Error::Unavailable)
        } else {
            answer
        }
    }
}

struct Troubled {
    session: Arc<dyn Session>,
    trouble: Arc<Trouble>,
}

struct Door(Arc<dyn SignIn>, Arc<Trouble>);

#[async_trait]
impl SignIn for Door {
    async fn sign_in(
        &self,
        who: &Credential,
        what: Protocol,
        from: &Client,
    ) -> Result<Arc<dyn Session>> {
        let session = self.0.sign_in(who, what, from).await?;
        let trouble = self.1.clone();
        Ok(Arc::new(Troubled { session, trouble }))
    }
}

#[async_trait]
impl Session for Troubled {
    fn protocol(&self) -> Protocol {
        self.session.protocol()
    }
    async fn profile(&self) -> Result<Profile> {
        self.session.profile().await
    }
    async fn ended(&self) -> Ended {
        self.session.ended().await
    }
    async fn state(&self) -> Result<State> {
        self.session.state().await
    }
    async fn changed(&self, after: Commit) -> Result<Commit> {
        self.session.changed(after).await
    }
    fn objects(&self) -> &dyn Objects {
        self
    }
    fn mail(&self) -> Result<&dyn Mail> {
        Ok(self)
    }
}

#[async_trait]
impl Objects for Troubled {
    async fn upload(&self, id: WriteId, bytes: Plaintext) -> Result<ObjectInfo> {
        let answer = self.session.objects().upload(id, bytes).await;
        self.trouble.answer(id, answer)
    }
    async fn info(&self, object: ObjectId) -> Result<ObjectInfo> {
        self.session.objects().info(object).await
    }
    async fn read(&self, object: ObjectId, range: ByteRange) -> Result<Plaintext> {
        self.session.objects().read(object, range).await
    }
}

#[async_trait]
impl Mail for Troubled {
    async fn mailboxes(&self) -> Result<Mailboxes> {
        self.session.mail()?.mailboxes().await
    }
    async fn list(&self, mailbox: MailboxId, after: Option<Uid>, limit: usize) -> Result<Listing> {
        self.session.mail()?.list(mailbox, after, limit).await
    }
    async fn messages(&self, ids: &[MessageId]) -> Result<Vec<Option<Message>>> {
        self.session.mail()?.messages(ids).await
    }
    /// An answer for more than two doesn't fit.
    async fn summaries(&self, ids: &[MessageId]) -> Result<Vec<Option<Summary>>> {
        if ids.len() > 2 {
            return Err(Error::TooLarge { max: 2 });
        }
        self.session.mail()?.summaries(ids).await
    }
    async fn threads(&self, ids: &[ThreadId]) -> Result<Vec<Option<Thread>>> {
        self.session.mail()?.threads(ids).await
    }
    async fn holding(&self, objects: &[ObjectId]) -> Result<Vec<Vec<MessageId>>> {
        self.session.mail()?.holding(objects).await
    }
    async fn delivery(&self, message: MessageId) -> Result<Option<DeliveryFacts>> {
        self.session.mail()?.delivery(message).await
    }
    async fn changes(&self, since: State, limit: Option<usize>) -> Result<MailChanges> {
        self.session.mail()?.changes(since, limit).await
    }
    async fn query(&self, query: &Query) -> Result<QueryAnswer> {
        self.session.mail()?.query(query).await
    }
    async fn snippets(&self, filter: &Filter, ids: &[MessageId]) -> Result<Vec<Option<Snippet>>> {
        self.session.mail()?.snippets(filter, ids).await
    }
    async fn write(&self, write: &MailWrite) -> Result<Written> {
        let mail = self.session.mail()?;
        if Trouble::next(&self.trouble.late) {
            let name = WriteId::random().to_string().parse().unwrap();
            let other = MailChange::CreateMailbox(NewMailbox::new(name));
            mail.write(&MailWrite::new(vec![other])).await?;
        }
        self.trouble.answer(write.id, mail.write(write).await)
    }
}

async fn troubled() -> (Setup, Arc<Trouble>) {
    let mut setup = Setup::new().await;
    let trouble = Arc::new(Trouble::default());
    let door = Arc::new(Door(setup.store.clone(), trouble.clone()));
    let parsers = Arc::new(MessageReader::new());
    setup.jmap = Jmap::new("https://x", Limits::new(1 << 20), door, parsers);
    (setup, trouble)
}

/// FLO.9: an answer that was lost is asked for again, and nothing is done twice.
#[tokio::test]
async fn a_lost_answer_is_asked_for_again() {
    let (setup, trouble) = troubled().await;
    trouble.lose.store(1, SeqCst);
    let args = json!({"create": {"a": {"name": "A"}}});
    let set = setup.call("Mailbox/set", args).await;
    assert!(set["created"]["a"]["id"].is_string(), "{set}");
    let writes = std::mem::take(&mut *trouble.writes.lock().unwrap());
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[0], writes[1]);

    trouble.lose.store(1, SeqCst);
    let args = json!({"create": {"b": {"data": [{"data:asText": "x"}]}}});
    let made = setup.call("Blob/upload", args).await;
    assert!(made["created"]["b"]["id"].is_string());
    let writes = std::mem::take(&mut *trouble.writes.lock().unwrap());
    assert_eq!(writes[0], writes[1]);

    // Twice is more than bad luck.
    trouble.lose.store(2, SeqCst);
    let args = json!({"create": {"a": {"name": "B"}}});
    assert_eq!(setup.fails("Mailbox/set", args).await, "serverUnavailable");
}

/// FLO.6: the old state is the one right before, also if something else came in between.
#[tokio::test]
async fn a_write_that_comes_second_is_planned_anew() {
    let (setup, trouble) = troubled().await;
    let id = setup.mail("one").await.to_string();
    for late in [1, 6, 7] {
        trouble.late.store(late, SeqCst);
        let args = json!({"update": {&id: {format!("keywords/k{late}"): true}}});
        let set = setup.call("Email/set", args).await;
        assert_eq!(set["updated"], json!({&id: null}));
        assert_eq!(set["newState"], setup.state().await);
        let old = set["oldState"].as_str();
        assert_eq!(
            old.is_some(),
            late < 7,
            "the eighth try goes ahead without knowing the old state"
        );
        if let Some(old) = old {
            let args = json!({"sinceState": old});
            let boxes = setup.call("Mailbox/changes", args.clone()).await;
            assert_eq!(boxes["created"], json!([]));
            let emails = setup.call("Email/changes", args).await;
            assert_eq!(emails["updated"], json!([&id]));
        }
    }
    // Mailboxes that were made meanwhile make the state of no email stale, but that of mailboxes.
    trouble.late.store(1, SeqCst);
    let state = setup.state().await;
    let args = json!({"ifInState": state, "update": {&id: {"keywords": {}}}});
    setup.call("Email/set", args).await;
    trouble.late.store(1, SeqCst);
    let state = setup.state().await;
    let args = json!({"ifInState": state, "create": {"a": {"name": "A"}}});
    assert_eq!(setup.fails("Mailbox/set", args).await, "stateMismatch");
}

#[tokio::test]
async fn what_does_not_fit_one_answer_is_asked_for_in_halves() {
    let (setup, _) = troubled().await;
    for n in 0..5 {
        setup.mail(&n.to_string()).await;
    }
    let got = setup
        .call("Email/get", json!({"properties": ["subject"]}))
        .await;
    let list = got["list"].as_array().unwrap();
    let mut subjects: Vec<_> = list
        .iter()
        .map(|e| e["subject"].as_str().unwrap())
        .collect();
    subjects.sort_unstable();
    assert_eq!(subjects, ["0", "1", "2", "3", "4"]);
}
