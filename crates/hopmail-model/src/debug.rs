//! `Debug` for what may hold an address, a subject, a query or content: none of it is ever logged
//! (OBS.4, SEA.9), and a `{:?}` is how it would get there.

/// Writes a `Debug` that shows only the fields named, and that there are others. Name none for an
/// enum.
macro_rules! debug_shows_only {
    ($($type:ident { $($field:ident),* })*) => {$(
        impl std::fmt::Debug for $type {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($type))
                    $(.field(stringify!($field), &self.$field))*
                    .finish_non_exhaustive()
            }
        }
    )*};
}

pub(crate) use debug_shows_only;

#[cfg(all(test, feature = "memory"))]
mod tests {
    use std::fmt::Debug;

    use crate::memory::FakeParser;
    use crate::{
        AccountId, AccountInfo, Credential, DeliveryFacts, Disposition, EdgeName, Filter,
        HeaderForm, HeaderValue, Inbound, Marked, Matching, NewAccount, Parser as _, Part,
        Plaintext, Profile, Query, Snippet, TextField, Time,
    };

    fn hides(what: &dyn Debug) {
        let shown = format!("{what:?}");
        assert!(!shown.contains("canary"), "{shown}");
    }

    #[tokio::test]
    async fn what_a_message_says_is_hidden() {
        let message = b"Authentication-Results: canary.example; smtp.mailfrom=canary\r\n\
            X-Canary: canary\r\nX-Fake-Attachment: canary.pdf\r\n\
            From: canary <canary@example.org>\r\nTo: canary@example.org\r\n\
            Subject: canary\r\nMessage-ID: <canary@x>\r\n\r\ncanary\r\n";
        let parsed = FakeParser.parse(Plaintext::from(&message[..])).await;
        assert_eq!(parsed.summary.subject.as_deref(), Some("canary"));
        hides(&parsed);
        let raw = Plaintext::from(&b"canary"[..]);
        for form in [HeaderForm::Text, HeaderForm::Addresses, HeaderForm::Urls] {
            hides(&FakeParser.header(form, raw.clone()).await);
        }
        hides(&HeaderValue::MessageIds(Some(vec!["canary".into()])));
        hides(&parsed.summary.from[0]);
        hides(&parsed.summary.from[0].addresses[0]);
        let disposition = Disposition {
            kind: "attachment".into(),
            parameters: vec![("filename".into(), "canary".into())],
        };
        hides(&disposition);
        hides(&Part {
            parameters: vec![("name".into(), "canary".into())],
            disposition: Some(disposition),
            file_name: Some("canary".into()),
            description: Some("canary".into()),
            ..Part::default()
        });
    }

    #[test]
    fn what_someone_looks_for_is_hidden() {
        let text = Filter::Text {
            field: TextField::Subject,
            text: "canary".into(),
            matching: Matching::Words,
        };
        let header = Filter::Header {
            name: "canary".into(),
            value: "canary".into(),
        };
        hides(&Query::new(Filter::Or(vec![text, header])));
        let marked = Marked {
            text: "canary".into(),
            marks: vec![(0, 6)],
        };
        hides(&Snippet {
            subject: Some(marked.clone()),
            body: Some(marked),
        });
    }

    #[test]
    fn who_someone_is_is_hidden() {
        let address: crate::Address = "canary@example.org".parse().unwrap();
        let mut mail = Inbound::new(EdgeName("mx".into()), &b"canary"[..]);
        mail.sender = Some(address.clone());
        mail.results = Some("mx; smtp.mailfrom=canary@example.org".into());
        hides(&mail);
        hides(&DeliveryFacts {
            edge: mail.edge,
            edge_id: None,
            sender: mail.sender,
            recipient: address.clone(),
            results: mail.results,
            tls: mail.tls,
            internationalized: false,
        });
        hides(&Credential::AppPassword {
            user: "canary@example.org".into(),
            password: "canary".into(),
        });
        let addresses = vec![address];
        hides(&NewAccount::new("canary", addresses.clone()));
        hides(&Profile {
            account: AccountId::random(),
            name: "canary".into(),
            addresses: addresses.clone(),
        });
        hides(&AccountInfo {
            id: AccountId::random(),
            name: "canary".into(),
            addresses,
            suspended: false,
            created: Time(0),
        });
    }

    #[test]
    fn what_is_safe_is_shown() {
        let mut mail = Inbound::new(EdgeName("mx".into()), &b"hi"[..]);
        mail.edge_id = Some("4XyZ".into());
        let shown = format!("{mail:?}");
        for safe in ["Inbound", "mx", "4XyZ", "2 bytes", ".."] {
            assert!(shown.contains(safe), "{shown}");
        }
    }
}
