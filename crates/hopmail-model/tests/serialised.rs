//! What the contract passes around survives being written down, as CBOR and as JSON: stores keep
//! some of it, and the parser's process sends the rest.

use std::fmt::Debug;

use hopmail_model::{
    Applied, Commit, Contents, Credential, Ended, Error, Filter, Incarnation, Keyword, MailChange,
    MailWrite, MailboxId, MailboxUpdate, Matching, MessageId, MessageUpdate, NewMailbox,
    NewMessage, ObjectId, OnRefusal, Parsed, Part, PartBody, PartId, Plaintext, Query, Refusal,
    Role, SetChange, Sort, SortKey, State, TextField, Time, Uid, UidSet, Window, Written,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

#[allow(clippy::unwrap_used, reason = "clippy doesn't see that it's a test")]
fn survives<T: Serialize + DeserializeOwned + PartialEq + Debug>(value: &T) {
    let mut cbor = Vec::new();
    ciborium::into_writer(value, &mut cbor).unwrap();
    assert_eq!(&ciborium::from_reader::<T, _>(&cbor[..]).unwrap(), value);
    let json = serde_json::to_string(value).unwrap();
    assert_eq!(&serde_json::from_str::<T>(&json).unwrap(), value);
}

#[test]
fn a_write() {
    let (mailbox, message) = (MailboxId::random(), MessageId::random());
    let unchanged_since = Some(Commit(7));
    let seen: Keyword = Keyword::SEEN.parse().unwrap();
    let mut new = NewMailbox::new("Calf\u{e9}".parse().unwrap());
    new.role = Some(Role::Archive);
    let mut to_top = MailboxUpdate::new(mailbox);
    to_top.parent = Some(None);
    to_top.role = Some(None);
    let mut into_other = MailboxUpdate::new(mailbox);
    into_other.parent = Some(Some(new.id));
    let mut patch = MessageUpdate::new(message);
    patch.mailboxes = SetChange::add([mailbox]);
    patch.deleted = Some((mailbox, true));
    let mut replace = MessageUpdate::new(message);
    replace.keywords = SetChange::Replace([seen].into());
    let mut write = MailWrite::new(vec![
        MailChange::CreateMailbox(new),
        MailChange::UpdateMailbox(to_top),
        MailChange::UpdateMailbox(into_other),
        MailChange::UpdateMailbox(MailboxUpdate::new(mailbox)),
        MailChange::RemoveMailbox {
            mailbox,
            contents: Contents::TakeOut,
            unchanged_since,
        },
        MailChange::AddMessage(NewMessage::new(ObjectId::random(), mailbox)),
        MailChange::UpdateMessage(patch),
        MailChange::UpdateMessage(replace),
        MailChange::TakeOut {
            message,
            mailbox,
            unchanged_since,
        },
        MailChange::RemoveMessage {
            message,
            unchanged_since: None,
        },
    ]);
    write.on_refusal = OnRefusal::MakeNone;
    write.if_state = Some(State {
        incarnation: Incarnation::random(),
        commit: Commit(u64::MAX),
    });
    survives(&write);
}

#[test]
fn a_query() {
    let uid = |n| Uid::new(n).unwrap();
    let mailbox = MailboxId::random();
    let text = Filter::Text {
        field: TextField::Anywhere,
        text: "calf\u{e9}".into(),
        matching: Matching::Substring,
    };
    let mut query = Query::new(Filter::And(vec![
        Filter::Not(Box::new(Filter::Or(vec![text, Filter::Visible]))),
        Filter::Uids(mailbox, UidSet(vec![(uid(1), uid(u32::MAX))])),
        Filter::ReceivedBefore(Time(-1)),
    ]));
    query.sort = vec![Sort {
        key: SortKey::Uid(mailbox),
        descending: true,
    }];
    query.window = Window::Around(MessageId::random(), -3);
    survives(&query);
}

#[test]
fn an_answer() {
    let state = State {
        incarnation: Incarnation::random(),
        commit: Commit(1),
    };
    survives(&Written {
        state,
        answers: vec![Ok(Applied::Removed), Err(Refusal::Changed)],
    });
    survives(&Err::<(), _>(Error::SessionEnded(Ended::Revoked)));
}

#[test]
fn what_a_parser_read() {
    let inner = Part {
        id: PartId("1.1".into()),
        ..Part::default()
    };
    let root = Part {
        inside: PartBody::Multipart(vec![inner]),
        ..Part::default()
    };
    survives(&Parsed {
        root: Some(root),
        ..Parsed::default()
    });
}

/// These show nothing of themselves to compare, or can't be compared at all.
#[test]
fn secrets() {
    let all: Vec<u8> = (0..=255).collect();
    let mut cbor = Vec::new();
    ciborium::into_writer(&Plaintext::from(all.clone()), &mut cbor).unwrap();
    let read: Plaintext = ciborium::from_reader(&cbor[..]).unwrap();
    assert_eq!(read.to_vec(), all);

    let credential = Credential::AppPassword {
        user: "ada".into(),
        password: "secret".into(),
    };
    let json = serde_json::to_string(&credential).unwrap();
    let Credential::AppPassword { user, password } = serde_json::from_str(&json).unwrap() else {
        panic!("another kind of credential");
    };
    assert_eq!((user.as_str(), password.expose()), ("ada", "secret"));
}
