//! The tests every implementation of the store contract must pass.
//!
//! [`contract_tests!`](crate::contract_tests) turns them into one `#[tokio::test]` each. It takes
//! an async function that makes a new store without a volume, which reads messages with a
//! [`FakeParser`](crate::memory::FakeParser):
//!
//! ```
//! # use std::sync::Arc;
//! # use hopmail_model::{Store, memory::{FakeParser, MemoryStore}};
//! async fn empty() -> Arc<dyn Store> {
//!     Arc::new(MemoryStore::new(Arc::new(FakeParser)))
//! }
//! hopmail_model::contract_tests!(empty);
//! # fn main() {}
//! ```
//!
//! What a test needs kept alive, such as a temporary directory, goes inside the store it returns.
//! The crate that uses the macro needs `tokio` with `macros` and `rt`.
//!
//! To add a test, write it in the module of its concern and name it in the macro's list. A test
//! here fails if the two differ.
//!
//! The rest of this module fills a store, for the tests of front ends too: [`ready`], [`person`],
//! [`Person::sign_in`], [`message`].

// A failed expectation is how a test reports, every test needs most of this module, and a test's
// name says what it checks.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    clippy::wildcard_imports
)]

use std::sync::Arc;

use crate::{
    AccountId, Address, Applied, ByteRange, Client, Confirmation, Credential, EdgeName, Error,
    Inbound, Keyword, Mail, MailChange, MailWrite, Mailbox, MailboxId, Message, MessageId,
    MessageUpdate, NewAccount, NewAppPassword, NewMailbox, NewMessage, ObjectId, Protocol, Query,
    Refusal, Role, SecretText, Session, SetChange, Store, WriteId, Written,
};

pub mod admin;
pub mod commits;
pub mod delivery;
pub mod mail;
pub mod objects;
pub mod search;
pub mod sign_in;
pub mod writes;

/// Runs the whole suite. See [`contract`](crate::contract).
#[macro_export]
macro_rules! contract_tests {
    ($empty:path) => {
        $crate::contract_tests! { @tests $empty;
            admin: [
                a_volume_is_ready_once_its_recovery_key_is_typed_back,
                a_wrong_recovery_key_is_told_from_a_mistyped_one,
                nothing_works_before_the_volume_is_ready,
                an_unconfirmed_volume_can_be_made_again,
                a_name_or_address_belongs_to_one_account,
                addresses_can_be_changed,
                an_app_password_is_listed_without_its_secret,
                a_revoked_password_is_gone,
            ]
            sign_in: [
                a_password_opens_its_own_account,
                every_wrong_credential_gets_the_same_answer,
                a_password_opens_only_its_protocols,
                wrong_guesses_never_lock_out_the_right_password,
                revoking_a_password_ends_its_sessions_only,
                suspending_ends_every_session_until_lifted,
            ]
            delivery: [
                a_recipient_exists_or_not,
                each_recipient_is_answered_separately,
                what_the_edge_said_is_kept,
                junk_is_filed_as_junk,
                a_repeat_is_recognised,
                only_the_same_delivery_is_a_repeat,
                an_unparsed_message_is_stored_all_the_same,
                a_suspended_account_still_receives,
                an_edge_is_believed_once_its_check_passed,
                a_check_is_completed_by_its_own_token,
            ]
            mail: [
                a_new_account_has_a_mailbox_for_each_role,
                a_mailbox_can_be_made_changed_and_removed,
                a_mailbox_name_is_taken_once,
                mailboxes_nest_without_loops,
                the_inbox_stays,
                a_mailbox_made_again_has_another_uid_validity,
                a_mailbox_with_messages_is_removed_only_when_told_to,
                a_message_in_two_mailboxes_is_one_message_with_two_uids,
                a_uid_is_never_used_again,
                a_listing_goes_page_by_page,
                keywords_are_added_taken_out_and_replaced,
                marked_deleted_is_about_one_mailbox,
                a_message_taken_out_of_its_last_mailbox_is_gone,
                a_message_stays_in_some_mailbox,
                counts_are_what_imap_and_jmap_count,
                the_trash_counts_its_unread_threads_apart,
                a_reply_joins_its_thread,
                another_subject_starts_a_thread,
                a_summary_shows_what_the_parser_read,
            ]
            objects: [
                an_object_is_read_whole_or_in_part,
                an_upload_is_no_message_until_it_is_added,
                an_upload_retried_is_the_same_object,
                an_upload_outlives_its_message,
                objects_are_their_own_accounts,
                an_object_tells_what_it_is_in,
            ]
            commits: [
                every_change_counts_up_one_counter,
                changes_say_what_was_made_changed_and_removed,
                what_came_and_went_is_not_mentioned,
                changes_name_the_uids_that_are_gone,
                changes_come_in_pages_of_whole_commits,
                changes_since_an_unknown_state_cannot_be_calculated,
                a_mailbox_whose_counts_changed_is_listed_apart,
                a_reply_elsewhere_changes_the_counts_of_its_thread,
                a_commit_wakes_whoever_waits,
                a_wait_ends_with_its_session,
            ]
            writes: [
                several_changes_are_one_commit,
                a_change_sees_the_ones_before_it,
                a_refused_change_leaves_the_others_alone,
                all_or_none_makes_none,
                a_write_from_a_stale_state_is_refused,
                a_stale_message_is_refused_alone,
                a_retry_gets_the_first_answer,
                a_write_that_changes_nothing_makes_no_commit,
                a_message_needs_an_object_and_a_mailbox,
                an_id_is_used_once,
            ]
            search: [
                finds_by_place_and_state,
                finds_by_time_size_and_attachment,
                finds_words_in_their_fields,
                finds_phrases_and_beginnings,
                finds_substrings,
                finds_header_fields,
                finds_by_thread,
                combines_filters,
                refuses_a_filter_nested_too_deep,
                sorts_by_every_key,
                gives_the_window_asked_for,
                collapses_threads,
                marks_matches,
                finds_only_in_its_own_account,
            ]
        }
    };
    (@tests $empty:path; $($module:ident: [$($test:ident,)*])*) => {$(
        mod $module {
            #[allow(unused_imports)]
            use super::*;
            $(
                #[::tokio::test]
                async fn $test() {
                    $crate::contract::$module::$test($empty().await).await;
                }
            )*
        }
    )*};
}

/// Makes the store's volume and types its recovery key back.
pub async fn ready(store: &dyn Store) {
    let key = store.create_volume().await.unwrap();
    let confirmed = store.confirm_recovery_key(&key).await.unwrap();
    assert_eq!(confirmed, Confirmation::Confirmed);
}

/// An account with an app password for everything.
#[derive(Clone, Debug)]
pub struct Person {
    /// The account.
    pub account: AccountId,
    /// Its name.
    pub name: String,
    /// Its address, `<name>@example.org`.
    pub address: Address,
    /// The app password's id.
    pub password_id: String,
    /// The app password.
    pub password: SecretText,
}

/// Makes an account called `name` in a store that's [`ready`].
pub async fn person(store: &dyn Store, name: &str) -> Person {
    let address = address(&format!("{name}@example.org"));
    let new = NewAccount::new(name, [address.clone()]);
    let account = store.create_account(&new).await.unwrap();
    let everything = [
        Protocol::Mail,
        Protocol::Sending,
        Protocol::Calendars,
        Protocol::Contacts,
    ];
    let new = NewAppPassword::new("a device", everything);
    let made = store.create_app_password(account, &new).await.unwrap();
    Person {
        account,
        name: name.to_owned(),
        address,
        password_id: made.info.id,
        password: made.password,
    }
}

impl Person {
    /// What the person's device presents.
    pub fn credential(&self) -> Credential {
        Credential::AppPassword {
            user: self.address.as_str().to_owned(),
            password: self.password.clone(),
        }
    }

    /// Signs in.
    pub async fn sign_in(&self, store: &dyn Store, protocol: Protocol) -> Arc<dyn Session> {
        let client = Client::default();
        let session = store.sign_in(&self.credential(), protocol, &client).await;
        session.unwrap_or_else(|e| panic!("sign-in: {e}"))
    }
}

/// An address.
pub fn address(text: &str) -> Address {
    text.parse().unwrap()
}

/// A keyword.
pub fn keyword(text: &str) -> Keyword {
    text.parse().unwrap()
}

/// A message's bytes, with these header lines and this body.
pub fn message(headers: &[&str], body: &str) -> Vec<u8> {
    format!("{}\r\n\r\n{body}\r\n", headers.join("\r\n")).into_bytes()
}

/// A message from the edge `mx`, with an edge id.
pub fn inbound(id: &str, message: Vec<u8>) -> Inbound {
    let mut mail = Inbound::new(EdgeName("mx".into()), message);
    mail.edge_id = Some(id.to_owned());
    mail
}

/// A ready store with one person, signed in for mail. Most tests start from it.
pub struct Desk {
    /// The store.
    pub store: Arc<dyn Store>,
    /// The person.
    pub ada: Person,
    /// Their session.
    pub session: Arc<dyn Session>,
}

impl Desk {
    /// Sets one up in an empty store.
    pub async fn new(store: Arc<dyn Store>) -> Self {
        ready(&*store).await;
        let ada = person(&*store, "ada").await;
        let session = ada.sign_in(&*store, Protocol::Mail).await;
        Self {
            store,
            ada,
            session,
        }
    }

    /// The person's mail.
    pub fn mail(&self) -> &dyn Mail {
        self.session.mail().unwrap()
    }

    /// Delivers a message to the person, and gives its id.
    pub async fn deliver(&self, headers: &[&str], body: &str) -> MessageId {
        let before = self.session.state().await.unwrap();
        let mail = inbound(&WriteId::random().to_string(), message(headers, body));
        let to = [self.ada.address.clone()];
        let answers = self.store.deliver(&mail, &to).await;
        assert!(!answers[0].as_ref().unwrap().repeated);
        let changes = self.mail().changes(before, None).await.unwrap();
        changes.messages.created[0]
    }

    /// Uploads some bytes.
    pub async fn upload(&self, bytes: Vec<u8>) -> ObjectId {
        let objects = self.session.objects();
        let info = objects.upload(WriteId::random(), bytes.into()).await;
        info.unwrap().id
    }

    /// Uploads a message and adds it to a mailbox.
    pub async fn append(&self, mailbox: MailboxId, bytes: Vec<u8>) -> Message {
        let new = NewMessage::new(self.upload(bytes).await, mailbox);
        self.changed_message(MailChange::AddMessage(new)).await
    }

    /// Makes one write.
    pub async fn write(&self, changes: Vec<MailChange>) -> Written {
        let write = MailWrite::new(changes);
        self.mail().write(&write).await.unwrap()
    }

    /// Makes one change, and gives what became of it.
    pub async fn change(&self, change: MailChange) -> Result<Applied, Refusal> {
        self.write(vec![change]).await.answers.remove(0)
    }

    /// Makes one change to a message, and gives the message after it.
    pub async fn changed_message(&self, change: MailChange) -> Message {
        match self.change(change).await {
            Ok(Applied::Message(message)) => *message,
            other => panic!("expected a message, got {other:?}"),
        }
    }

    /// Makes one change to a mailbox, and gives the mailbox after it.
    pub async fn changed_mailbox(&self, change: MailChange) -> Mailbox {
        match self.change(change).await {
            Ok(Applied::Mailbox(mailbox)) => *mailbox,
            other => panic!("expected a mailbox, got {other:?}"),
        }
    }

    /// Makes a mailbox at the top.
    pub async fn make_mailbox(&self, name: &str) -> MailboxId {
        let new = NewMailbox::new(name.parse().unwrap());
        self.changed_mailbox(MailChange::CreateMailbox(new))
            .await
            .id
    }

    /// The mailbox with this id.
    pub async fn mailbox(&self, id: MailboxId) -> Option<Mailbox> {
        let all = self.mail().mailboxes().await.unwrap().mailboxes;
        all.into_iter().find(|m| m.id == id)
    }

    /// The mailbox with this role.
    pub async fn role(&self, role: Role) -> MailboxId {
        let all = self.mail().mailboxes().await.unwrap().mailboxes;
        all.iter().find(|m| m.role == Some(role)).unwrap().id
    }

    /// A message that must be there.
    pub async fn message(&self, id: MessageId) -> Message {
        self.find(id).await.expect("the message is there")
    }

    /// A message, if it's there.
    pub async fn find(&self, id: MessageId) -> Option<Message> {
        self.mail().messages(&[id]).await.unwrap().remove(0)
    }

    /// A message's bytes.
    pub async fn bytes(&self, id: MessageId) -> Vec<u8> {
        let object = self.message(id).await.object;
        let objects = self.session.objects();
        let bytes = objects.read(object, ByteRange::WHOLE).await;
        bytes.unwrap().to_vec()
    }

    /// Adds keywords to a message.
    pub async fn mark(&self, id: MessageId, keywords: &[&str]) -> Message {
        let mut update = MessageUpdate::new(id);
        update.keywords = SetChange::add(keywords.iter().map(|k| keyword(k)));
        self.changed_message(MailChange::UpdateMessage(update))
            .await
    }

    /// Puts a message in another mailbox too.
    pub async fn copy(&self, id: MessageId, mailbox: MailboxId) -> Message {
        let mut update = MessageUpdate::new(id);
        update.mailboxes = SetChange::add([mailbox]);
        self.changed_message(MailChange::UpdateMessage(update))
            .await
    }

    /// Searches.
    pub async fn query(&self, query: &Query) -> Result<Vec<MessageId>, Error> {
        Ok(self.mail().query(query).await?.messages)
    }
}
