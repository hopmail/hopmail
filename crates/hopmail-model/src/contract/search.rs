//! Finding messages.

use super::*;
use crate::{Error, Filter, Matching, Sort, SortKey, TextField, Time, UidSet, Window};

fn words(field: TextField, text: &str) -> Filter {
    Filter::Text {
        field,
        text: text.into(),
        matching: Matching::Words,
    }
}

fn substring(field: TextField, text: &str) -> Filter {
    Filter::Text {
        field,
        text: text.into(),
        matching: Matching::Substring,
    }
}

fn not(filter: Filter) -> Filter {
    Filter::Not(Box::new(filter))
}

/// A desk with three messages in the drafts, made so that they're ordered differently by every
/// key, and received 1000, 2000 and 3000 ms after 1970.
async fn three(store: Arc<dyn Store>) -> (Desk, [MessageId; 3]) {
    let desk = Desk::new(store).await;
    let drafts = desk.role(Role::Drafts).await;
    let mut ids = Vec::new();
    for (received, headers, body) in [
        (
            1000,
            &[
                "From: Carol <c@example.org>",
                "To: Zoe <z@example.org>",
                "Subject: Green tea",
                "Date: 9000",
                "X-Colour: Dark Green",
            ][..],
            "The kettle is on. Warm water, not boiling.",
        ),
        (
            2000,
            &[
                "From: Bob <b@example.org>",
                "To: ada@example.org",
                "Subject: Re: apples",
                "Date: 7000",
            ],
            "Green ones",
        ),
        (
            3000,
            &[
                "From: Ann <a@example.org>",
                "To: Max <m@example.org>",
                "Cc: Bob <b@example.org>",
                "Subject: Report",
                "Date: 8000",
                "X-Fake-Attachment: teapot.pdf",
            ],
            "Teatime at four, as the boiling kettle shows",
        ),
    ] {
        let mut new = NewMessage::new(desk.upload(message(headers, body)).await, drafts);
        new.received = Some(Time(received));
        ids.push(new.id);
        desk.changed_message(MailChange::AddMessage(new)).await;
    }
    (desk, ids.try_into().unwrap())
}

impl Desk {
    /// Which of `ids`, by place, the filter finds.
    async fn found(&self, ids: &[MessageId], filter: Filter) -> Vec<usize> {
        let found = self.query(&Query::new(filter)).await.unwrap();
        let mut places: Vec<_> = found
            .iter()
            .map(|id| ids.iter().position(|i| i == id).unwrap())
            .collect();
        places.sort_unstable();
        places
    }
}

pub async fn finds_by_place_and_state(store: Arc<dyn Store>) {
    let (desk, ids) = three(store).await;
    let (drafts, work) = (
        desk.role(Role::Drafts).await,
        desk.make_mailbox("Work").await,
    );
    let before = desk.session.state().await.unwrap().commit;
    desk.copy(ids[1], work).await;
    desk.mark(ids[2], &[Keyword::FLAGGED]).await;
    let mut update = MessageUpdate::new(ids[0]);
    update.deleted = Some((drafts, true));
    desk.changed_message(MailChange::UpdateMessage(update))
        .await;
    let uid = |n| crate::Uid::new(n).unwrap();
    for (n, (filter, expected)) in [
        (Filter::ALL, vec![0, 1, 2]),
        (Filter::InMailbox(drafts), vec![0, 1, 2]),
        (Filter::InMailbox(work), vec![1]),
        (Filter::InMailbox(MailboxId::random()), vec![]),
        (Filter::InMailboxOtherThan(vec![drafts]), vec![1]),
        (Filter::InMailboxOtherThan(vec![drafts, work]), vec![]),
        (
            Filter::Uids(drafts, UidSet(vec![(uid(2), uid(9))])),
            vec![1, 2],
        ),
        (Filter::Uids(work, UidSet(vec![(uid(2), uid(9))])), vec![]),
        (Filter::MarkedDeleted(drafts), vec![0]),
        (Filter::MarkedDeleted(work), vec![]),
        (Filter::Visible, vec![1, 2]),
        (Filter::Keyword(keyword(Keyword::FLAGGED)), vec![2]),
        (Filter::ChangedAfter(before.next()), vec![0, 2]),
    ]
    .into_iter()
    .enumerate()
    {
        let found = desk.found(&ids, filter).await;
        assert_eq!(found, expected, "filter {n}");
    }
}

pub async fn finds_by_time_size_and_attachment(store: Arc<dyn Store>) {
    let (desk, ids) = three(store).await;
    let size = desk.message(ids[1]).await.size;
    for (n, (filter, expected)) in [
        (Filter::ReceivedBefore(Time(2000)), vec![0]),
        (Filter::ReceivedSince(Time(2000)), vec![1, 2]),
        (Filter::SentBefore(Time(8000)), vec![1]),
        (Filter::SentSince(Time(8000)), vec![0, 2]),
        (Filter::SizeAtLeast(size), vec![0, 1, 2]),
        (Filter::SizeAtLeast(size + 1), vec![0, 2]),
        (Filter::SizeBelow(size), vec![]),
        (Filter::SizeBelow(size + 1), vec![1]),
        (Filter::HasAttachment, vec![2]),
    ]
    .into_iter()
    .enumerate()
    {
        let found = desk.found(&ids, filter).await;
        assert_eq!(found, expected, "filter {n}");
    }
    let undated = desk.deliver(&["Subject: hi"], "").await;
    for filter in [Filter::SentBefore(Time(0)), Filter::SentSince(Time(0))] {
        let found = desk.query(&Query::new(filter)).await.unwrap();
        assert!(!found.contains(&undated));
    }
}

pub async fn finds_words_in_their_fields(store: Arc<dyn Store>) {
    let (desk, ids) = three(store).await;
    for (field, text, expected) in [
        (TextField::Anywhere, "GREEN", vec![0, 1]),
        (TextField::Subject, "green", vec![0]),
        (TextField::Body, "green", vec![1]),
        (TextField::From, "bob", vec![1]),
        (TextField::From, "b@example.org", vec![1]),
        (TextField::Cc, "bob", vec![2]),
        (TextField::To, "zoe", vec![0]),
        (TextField::Bcc, "bob", vec![]),
        (TextField::FileName, "teapot", vec![2]),
        (TextField::Body, "teapot", vec![2]),
        (TextField::Anywhere, "kettle green", vec![0]),
        (TextField::Anywhere, "kettle purple", vec![]),
    ] {
        let found = desk.found(&ids, words(field, text)).await;
        assert_eq!(found, expected, "{field:?} {text}");
    }
}

/// `docs/mail/search.md`, "What you can ask".
pub async fn finds_phrases_and_beginnings(store: Arc<dyn Store>) {
    let (desk, ids) = three(store).await;
    for (text, expected) in [
        ("\"green tea\"", vec![0]),
        ("\"tea green\"", vec![]),
        ("tea green", vec![0]),
        ("tea", vec![0, 2]),
        ("\"tea\"", vec![0]),
        ("tea four", vec![]),
        ("four tea", vec![2]),
        ("\"boiling kettle\" teat", vec![2]),
    ] {
        let found = desk.found(&ids, words(TextField::Anywhere, text)).await;
        assert_eq!(found, expected, "{text}");
    }
}

/// SEA.7.
pub async fn finds_substrings(store: Arc<dyn Store>) {
    let (desk, ids) = three(store).await;
    for (field, text, expected) in [
        (TextField::Body, "ETTLE is", vec![0]),
        (TextField::Body, "kettle on", vec![]),
        (TextField::Subject, "een t", vec![0]),
        (TextField::Body, "een t", vec![]),
        (TextField::Anywhere, "colour: dark", vec![0]),
        (TextField::Anywhere, "een", vec![0, 1]),
        (TextField::Body, "", vec![0, 1, 2]),
    ] {
        let found = desk.found(&ids, substring(field, text)).await;
        assert_eq!(found, expected, "{field:?} {text}");
    }
}

pub async fn finds_header_fields(store: Arc<dyn Store>) {
    let (desk, ids) = three(store).await;
    for (name, value, expected) in [
        ("x-colour", "", vec![0]),
        ("X-Colour", "green", vec![0]),
        ("X-Colour", "red", vec![]),
        ("Cc", "", vec![2]),
        ("Subject", "re", vec![0, 1, 2]),
    ] {
        let filter = Filter::Header {
            name: name.into(),
            value: value.into(),
        };
        assert_eq!(desk.found(&ids, filter).await, expected, "{name}: {value}");
    }
}

pub async fn finds_by_thread(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let ids = [
        desk.deliver(&["Subject: tea", "Message-ID: <1@x>"], "")
            .await,
        desk.deliver(&["Subject: tea", "References: <1@x>"], "")
            .await,
        desk.deliver(&["Subject: other"], "").await,
    ];
    let seen = || keyword(Keyword::SEEN);
    desk.mark(ids[0], &[Keyword::SEEN]).await;
    desk.mark(ids[2], &[Keyword::SEEN]).await;
    let some = desk.found(&ids, Filter::SomeInThread(seen())).await;
    assert_eq!(some, [0, 1, 2]);
    let all = desk.found(&ids, Filter::AllInThread(seen())).await;
    assert_eq!(all, [2]);
    let none = desk.found(&ids, not(Filter::SomeInThread(seen()))).await;
    assert_eq!(none, vec![0; 0]);
}

pub async fn combines_filters(store: Arc<dyn Store>) {
    let (desk, ids) = three(store).await;
    let green = || words(TextField::Anywhere, "green");
    let kettle = || words(TextField::Body, "kettle");
    for (n, (filter, expected)) in [
        (Filter::And(vec![green(), kettle()]), vec![0]),
        (Filter::Or(vec![green(), kettle()]), vec![0, 1, 2]),
        (Filter::Or(vec![]), vec![]),
        (not(green()), vec![2]),
        (
            not(Filter::Or(vec![green(), Filter::HasAttachment])),
            vec![],
        ),
        (Filter::And(vec![kettle(), not(green())]), vec![2]),
    ]
    .into_iter()
    .enumerate()
    {
        let found = desk.found(&ids, filter).await;
        assert_eq!(found, expected, "filter {n}");
    }
}

pub async fn refuses_a_filter_nested_too_deep(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let nested = |n| (1..n).fold(Filter::Visible, |f, _| not(f));
    let deepest = Query::new(nested(Filter::MAX_DEPTH));
    assert!(desk.query(&deepest).await.is_ok());
    let deeper = nested(Filter::MAX_DEPTH + 1);
    let refused = desk.query(&Query::new(deeper.clone())).await;
    assert!(matches!(refused, Err(Error::Invalid(_))));
    let refused = desk.mail().snippets(&deeper, &[]).await;
    assert!(matches!(refused, Err(Error::Invalid(_))));
}

pub async fn sorts_by_every_key(store: Arc<dyn Store>) {
    let (desk, ids) = three(store).await;
    let drafts = desk.role(Role::Drafts).await;
    let work = desk.make_mailbox("Work").await;
    desk.copy(ids[2], work).await;
    desk.copy(ids[0], work).await;
    desk.mark(ids[1], &[Keyword::FLAGGED]).await;
    let flagged = || keyword(Keyword::FLAGGED);
    let sorted = async |key, descending, then| {
        let mut query = Query::new(Filter::ALL);
        query.sort = vec![Sort { key, descending }];
        query.sort.extend(then);
        desk.query(&query).await.unwrap()
    };
    let received = || {
        Some(Sort {
            key: SortKey::Received,
            descending: false,
        })
    };
    for (key, expected) in [
        (SortKey::Received, [0, 1, 2]),
        (SortKey::Sent, [1, 2, 0]),
        (SortKey::From, [2, 1, 0]),
        (SortKey::To, [1, 2, 0]),
        (SortKey::Subject, [1, 0, 2]),
        (SortKey::Uid(drafts), [0, 1, 2]),
        (SortKey::Uid(work), [1, 2, 0]),
    ] {
        let expected = expected.map(|i| ids[i]);
        let found = sorted(key.clone(), false, None).await;
        assert_eq!(found, expected, "{key:?}");
        let mut backwards = expected;
        backwards.reverse();
        let found = sorted(key.clone(), true, None).await;
        assert_eq!(found, backwards, "{key:?}");
    }
    let by_size = sorted(SortKey::Size, false, None).await;
    assert_eq!(by_size[0], ids[1]);
    for key in [
        SortKey::Keyword(flagged()),
        SortKey::AllInThread(flagged()),
        SortKey::SomeInThread(flagged()),
    ] {
        let found = sorted(key.clone(), false, received()).await;
        assert_eq!(found, [ids[0], ids[2], ids[1]], "{key:?}");
        let found = sorted(key, true, received()).await;
        assert_eq!(found, [ids[1], ids[0], ids[2]], "flagged first");
    }
}

pub async fn gives_the_window_asked_for(store: Arc<dyn Store>) {
    let (desk, ids) = three(store).await;
    let window = async |window, limit| {
        let mut query = Query::new(Filter::ALL);
        query.sort = vec![Sort {
            key: SortKey::Received,
            descending: false,
        }];
        (query.window, query.limit, query.count) = (window, limit, true);
        let answer = desk.mail().query(&query).await?;
        assert_eq!(answer.total, Some(3));
        assert!(!answer.partial);
        Ok((answer.position, answer.messages))
    };
    for (at, limit, position, expected) in [
        (Window::At(0), None, 0, &ids[..]),
        (Window::At(1), Some(1), 1, &ids[1..2]),
        (Window::At(-1), None, 2, &ids[2..]),
        (Window::At(-9), Some(1), 0, &ids[..1]),
        (Window::At(9), None, 3, &[]),
        (Window::At(0), Some(0), 0, &[]),
        (Window::Around(ids[1], 0), None, 1, &ids[1..]),
        (Window::Around(ids[1], -1), Some(1), 0, &ids[..1]),
        (Window::Around(ids[1], -9), Some(1), 0, &ids[..1]),
        (Window::Around(ids[1], 1), None, 2, &ids[2..]),
    ] {
        let found = window(at, limit).await;
        assert_eq!(found, Ok((position, expected.to_vec())), "{at:?}");
    }
    let missing = window(Window::Around(MessageId::random(), 0), None).await;
    assert_eq!(missing, Err(Error::NotFound));

    let answer = desk.mail().query(&Query::new(Filter::ALL)).await.unwrap();
    assert_eq!(answer.total, None, "not counted unless asked");
    assert_eq!(answer.state, desk.session.state().await.unwrap());
}

pub async fn collapses_threads(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let drafts = desk.role(Role::Drafts).await;
    let mut ids = Vec::new();
    for (received, headers) in [
        (1, ["Subject: tea", "Message-ID: <1@x>"]),
        (2, ["Subject: other", "Message-ID: <2@x>"]),
        (3, ["Subject: tea", "References: <1@x>"]),
    ] {
        let mut new = NewMessage::new(desk.upload(message(&headers, "")).await, drafts);
        new.received = Some(Time(received));
        ids.push(new.id);
        desk.changed_message(MailChange::AddMessage(new)).await;
    }
    let mut query = Query::new(Filter::ALL);
    query.collapse_threads = true;
    query.count = true;
    for (descending, expected) in [(false, [ids[0], ids[1]]), (true, [ids[2], ids[1]])] {
        query.sort = vec![Sort {
            key: SortKey::Received,
            descending,
        }];
        let answer = desk.mail().query(&query).await.unwrap();
        assert_eq!(answer.messages, expected);
        assert_eq!(answer.total, Some(2));
    }
}

pub async fn marks_matches(store: Arc<dyn Store>) {
    let (desk, ids) = three(store).await;
    let marked = async |filter: &Filter, id| {
        let snippets = desk.mail().snippets(filter, &[id]).await.unwrap();
        let snippet = snippets[0].clone().unwrap();
        [snippet.subject, snippet.body].map(|marked| {
            marked.map(|m| {
                let piece = |&(from, to): &(usize, usize)| m.text[from..to].to_lowercase();
                m.marks.iter().map(piece).collect::<Vec<_>>()
            })
        })
    };
    let green = words(TextField::Anywhere, "\"green\"");
    let once = || Some(vec!["green".to_owned()]);
    assert_eq!(marked(&green, ids[0]).await, [once(), None]);
    assert_eq!(marked(&green, ids[1]).await, [None, once()]);
    assert_eq!(marked(&green, ids[2]).await, [None, None]);
    assert_eq!(marked(&Filter::ALL, ids[0]).await, [None, None]);
    let unknown = desk.mail().snippets(&green, &[MessageId::random()]).await;
    assert_eq!(unknown, Ok(vec![None]));
}

/// SEA.2.
pub async fn finds_only_in_its_own_account(store: Arc<dyn Store>) {
    let (desk, ids) = three(store).await;
    let bob = person(&*desk.store, "bob").await;
    let bobs = bob.sign_in(&*desk.store, Protocol::Mail).await;
    let mail = bobs.mail().unwrap();
    let all = mail.query(&Query::new(Filter::ALL)).await.unwrap();
    assert_eq!(all.messages, vec![]);
    assert_eq!(mail.messages(&ids).await, Ok(vec![None, None, None]));
    assert_eq!(mail.summaries(&ids).await, Ok(vec![None, None, None]));
    let update = MessageUpdate::new(ids[0]);
    let write = MailWrite::new(vec![MailChange::UpdateMessage(update)]);
    let written = mail.write(&write).await.unwrap();
    assert_eq!(written.answers, [Err(Refusal::NotFound)]);
}
