//! An administrator's commands. They go to the running server's store; the config only says which
//! domains and peers there are.

use std::io::Write;

use clap::{Subcommand, ValueEnum};
use hopmail_core::secret::Zeroizing;
use hopmail_model::{
    AccountInfo, Address, AppPasswordInfo, EdgeCheck, EdgeName, Error, NewAccount, NewAppPassword,
    Protocol, Store, Time,
};

use crate::config::{Config, PeerRole};

/// The header that carries a check's token through an edge (INB.25).
pub const CHECK_HEADER: &str = "Hopmail-Edge-Check";

/// What can be asked of a running server.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Accounts and their addresses.
    #[command(subcommand)]
    Account(AccountCommand),
    /// App passwords.
    #[command(subcommand)]
    Password(PasswordCommand),
    /// The deployment check of an inbound edge or the drain.
    #[command(subcommand)]
    Edge(EdgeCommand),
}

/// About accounts. `ACCOUNT` is its name or one of its addresses.
#[derive(Debug, Subcommand)]
pub enum AccountCommand {
    /// Make one.
    Add {
        /// What it's called, and what its owner can sign in as.
        name: String,
        /// Its addresses, the one to show first.
        #[arg(required = true)]
        addresses: Vec<Address>,
    },
    /// Show them all.
    List,
    /// Give one exactly these addresses. Mail that's there stays.
    SetAddresses {
        /// Which.
        account: String,
        /// Its addresses, the one to show first.
        #[arg(required = true)]
        addresses: Vec<Address>,
    },
    /// End every session of one and refuse new ones. Its mail still arrives.
    Suspend {
        /// Which.
        account: String,
    },
    /// Lift that.
    Resume {
        /// Which.
        account: String,
    },
}

/// About app passwords. `ACCOUNT` is the account's name or one of its addresses.
#[derive(Debug, Subcommand)]
pub enum PasswordCommand {
    /// Make one, and print it this once.
    Add {
        /// Whose.
        account: String,
        /// What to call the device it's for.
        name: String,
        /// What it may be used for.
        #[arg(
            long = "for",
            value_enum,
            value_delimiter = ',',
            default_value = "mail"
        )]
        uses: Vec<Use>,
    },
    /// Show an account's, without the passwords.
    List {
        /// Whose.
        account: String,
    },
    /// Revoke one, and end its sessions at once.
    Revoke {
        /// Whose.
        account: String,
        /// Its id, as `list` shows it.
        id: String,
    },
}

/// What an app password is for (PWD.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Use {
    /// Reading and filing mail.
    Mail,
    /// Sending it.
    Sending,
    /// Calendars.
    Calendars,
    /// Address books.
    Contacts,
}

impl Use {
    fn of(protocol: Protocol) -> Option<Self> {
        let all = Self::value_variants().iter();
        all.copied().find(|u| u.protocol() == protocol)
    }

    fn protocol(self) -> Protocol {
        match self {
            Self::Mail => Protocol::Mail,
            Self::Sending => Protocol::Sending,
            Self::Calendars => Protocol::Calendars,
            Self::Contacts => Protocol::Contacts,
        }
    }
}

/// About edges. `NAME` is as in `server.lmtp.peer`.
#[derive(Debug, Subcommand)]
pub enum EdgeCommand {
    /// Start a check, and print the message to send through the edge. Until it arrives without its
    /// planted result, the edge's own results count for nothing.
    Check {
        /// Which.
        name: String,
    },
    /// Show where a check stands.
    Status {
        /// Which.
        name: String,
    },
}

/// Does what `command` says, and writes what there is to show to `out`.
pub async fn run(
    command: Command,
    config: &Config,
    store: &dyn Store,
    out: &mut (dyn Write + Send),
) -> Result<(), String> {
    match command {
        Command::Account(command) => account(command, config, store, out).await,
        Command::Password(command) => password(command, store, out).await,
        Command::Edge(command) => edge(command, config, store, out).await,
    }
}

fn say(out: &mut dyn Write, line: &str) -> Result<(), String> {
    writeln!(out, "{line}").map_err(|e| e.to_string())
}

fn store_says(e: Error) -> String {
    match e {
        Error::Unavailable => "the server stopped answering".to_owned(),
        other => other.to_string(),
    }
}

/// A name someone chose, without what would move a terminal's cursor.
fn plain(text: &str) -> String {
    let safe = |c: char| if c.is_control() { '\u{fffd}' } else { c };
    text.chars().map(safe).collect()
}

fn time(at: Time) -> String {
    use time::format_description::well_known::Rfc3339;
    let at = time::OffsetDateTime::from_unix_timestamp(at.0.div_euclid(1000));
    let at = at.ok().and_then(|at| at.format(&Rfc3339).ok());
    at.unwrap_or_else(|| "?".to_owned())
}

async fn find(store: &dyn Store, wanted: &str) -> Result<AccountInfo, String> {
    let all = store.accounts().await.map_err(store_says)?;
    let name = wanted.to_lowercase();
    let address = wanted.parse::<Address>().ok().map(|a| a.lookup_key());
    let named = all.iter().find(|a| a.name.to_lowercase() == name);
    let found = named.or_else(|| {
        let has = |a: &&AccountInfo| {
            let mut keys = a.addresses.iter().map(Address::lookup_key);
            keys.any(|key| Some(key) == address)
        };
        all.iter().find(has)
    });
    found
        .cloned()
        .ok_or_else(|| format!("there's no account `{}`", plain(wanted)))
}

fn ours(config: &Config, addresses: &[Address]) -> Result<(), String> {
    match addresses.iter().find(|a| !config.is_ours(a.domain())) {
        None => Ok(()),
        Some(other) => Err(format!(
            "`{}` isn't in `server.domains`",
            plain(other.domain())
        )),
    }
}

async fn account(
    command: AccountCommand,
    config: &Config,
    store: &dyn Store,
    out: &mut (dyn Write + Send),
) -> Result<(), String> {
    match command {
        AccountCommand::Add { name, addresses } => {
            ours(config, &addresses)?;
            let new = NewAccount::new(name, addresses);
            let made = store.create_account(&new).await;
            made.map(|_| ()).map_err(|e| match e {
                Error::AlreadyExists => "another account has that name or address".to_owned(),
                other => store_says(other),
            })
        }
        AccountCommand::List => {
            for account in store.accounts().await.map_err(store_says)? {
                let addresses: Vec<_> = account.addresses.iter().map(Address::as_str).collect();
                let line = [
                    plain(&account.name),
                    plain(&addresses.join(",")),
                    time(account.created),
                    if account.suspended {
                        "suspended".to_owned()
                    } else {
                        "active".to_owned()
                    },
                ];
                say(out, &line.join("\t"))?;
            }
            Ok(())
        }
        AccountCommand::SetAddresses { account, addresses } => {
            ours(config, &addresses)?;
            let id = find(store, &account).await?.id;
            let set = store.set_addresses(id, &addresses).await;
            set.map_err(|e| match e {
                Error::AlreadyExists => "another account has one of them".to_owned(),
                other => store_says(other),
            })
        }
        AccountCommand::Suspend { account } => {
            let id = find(store, &account).await?.id;
            store.set_suspended(id, true).await.map_err(store_says)
        }
        AccountCommand::Resume { account } => {
            let id = find(store, &account).await?.id;
            store.set_suspended(id, false).await.map_err(store_says)
        }
    }
}

fn shown(password: &AppPasswordInfo) -> String {
    let uses = password.protocols.iter().copied().filter_map(Use::of);
    let uses = uses.filter_map(|u| u.to_possible_value());
    let uses: Vec<_> = uses.map(|u| u.get_name().to_owned()).collect();
    let used = match &password.last_use {
        None => "never used".to_owned(),
        Some(last) => match &last.network {
            None => format!("used {}", time(last.at)),
            Some(network) => format!("used {} from {}", time(last.at), plain(network)),
        },
    };
    let (name, made) = (plain(&password.name), time(password.created));
    [password.id.clone(), name, uses.join(","), made, used].join("\t")
}

async fn password(
    command: PasswordCommand,
    store: &dyn Store,
    out: &mut (dyn Write + Send),
) -> Result<(), String> {
    match command {
        PasswordCommand::Add {
            account,
            name,
            uses,
        } => {
            let id = find(store, &account).await?.id;
            let new = NewAppPassword::new(name, uses.into_iter().map(Use::protocol));
            let made = store.create_app_password(id, &new).await;
            let made = made.map_err(store_says)?;
            let line = Zeroizing::new(format!("{}\n", made.password.expose()));
            out.write_all(line.as_bytes()).map_err(|e| e.to_string())
        }
        PasswordCommand::List { account } => {
            let id = find(store, &account).await?.id;
            for password in store.app_passwords(id).await.map_err(store_says)? {
                say(out, &shown(&password))?;
            }
            Ok(())
        }
        PasswordCommand::Revoke { account, id } => {
            let account = find(store, &account).await?.id;
            let revoked = store.revoke_app_password(account, &id).await;
            revoked.map_err(|e| match e {
                Error::NotFound => "that account has no such app password".to_owned(),
                other => store_says(other),
            })
        }
    }
}

async fn edge(
    command: EdgeCommand,
    config: &Config,
    store: &dyn Store,
    out: &mut (dyn Write + Send),
) -> Result<(), String> {
    let (EdgeCommand::Check { name } | EdgeCommand::Status { name }) = &command;
    let peer = config
        .peer(name)
        .filter(|p| p.role != PeerRole::Mta)
        .ok_or_else(|| {
            let name = plain(name);
            format!("`{name}` is no edge or drain in `server.lmtp.peer`")
        })?;
    let edge = EdgeName(peer.name.clone());
    match command {
        EdgeCommand::Check { .. } => {
            let token = store.start_edge_check(&edge).await.map_err(store_says)?;
            let (domain, name) = (&config.domains[0], &peer.name);
            // The edge must take out results in its own name (INB.22), so that's what's planted.
            let message = [
                format!("Authentication-Results: {name}; spf=pass smtp.mailfrom={domain};"),
                format!("\tdkim=pass header.d={domain}; dmarc=pass header.from={domain}"),
                format!("{CHECK_HEADER}: {}", token.0),
                format!("From: <check@{domain}>"),
                "Subject: hopmail edge check".to_owned(),
                String::new(),
                "This tests that an edge takes out results it didn't make.".to_owned(),
            ];
            for line in &message {
                say(out, line)?;
            }
            Ok(())
        }
        EdgeCommand::Status { .. } => {
            let check = store.edge_check(&edge).await.map_err(store_says)?;
            say(out, &status(check))
        }
    }
}

fn status(check: EdgeCheck) -> String {
    match check {
        EdgeCheck::Never => "never checked: its results count for nothing".to_owned(),
        EdgeCheck::Waiting { since } => format!(
            "waiting since {} for the test message: its results count for nothing",
            time(since)
        ),
        EdgeCheck::Passed { at } => format!("passed {}", time(at)),
        EdgeCheck::Failed { at } => format!(
            "failed {}: the planted result came through, and its results count for nothing",
            time(at)
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use clap::Parser;
    use hopmail_model::memory::{FakeParser, MemoryStore};
    use hopmail_model::{Client, Credential, EdgeChecks as _, SignIn as _, Volumes as _};

    use super::*;

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        command: Command,
    }

    struct Server {
        store: MemoryStore,
        config: Config,
    }

    async fn server() -> Server {
        let store = MemoryStore::new(Arc::new(FakeParser));
        let key = store.create_volume().await.unwrap();
        store.confirm_recovery_key(&key).await.unwrap();
        let example = include_str!("../../../examples/server.toml");
        let config = Config::parse(example).unwrap();
        Server { store, config }
    }

    impl Server {
        async fn run(&self, line: &str) -> Result<String, String> {
            let cli = Cli::try_parse_from(["x"].into_iter().chain(line.split(' ')));
            let command = cli.map_err(|e| e.to_string())?.command;
            let mut out = Vec::new();
            run(command, &self.config, &self.store, &mut out).await?;
            Ok(String::from_utf8(out).unwrap())
        }

        async fn signs_in(&self, user: &str, password: &str) -> bool {
            let credential = Credential::AppPassword {
                user: user.into(),
                password: password.trim().into(),
            };
            let client = Client::default();
            let session = self.store.sign_in(&credential, Protocol::Mail, &client);
            session.await.is_ok()
        }
    }

    #[tokio::test]
    async fn an_account_from_start_to_finish() {
        let server = server().await;
        let made = server.run("account add ada ada@example.org hi@example.org");
        assert_eq!(made.await, Ok(String::new()));
        let list = server.run("account list").await.unwrap();
        assert!(
            list.starts_with("ada\tada@example.org,hi@example.org\t"),
            "{list}"
        );
        assert!(list.ends_with("\tactive\n"));
        assert!(server.run("account add ADA b@example.org").await.is_err());

        let password = server
            .run("password add hi@example.org phone")
            .await
            .unwrap();
        assert!(password.starts_with("hop_") && password.lines().count() == 1);
        assert!(server.signs_in("ada", &password).await);
        let list = server.run("password list Ada").await.unwrap();
        assert!(list.contains("\tphone\tmail\t"), "{list}");
        assert!(!list.contains(password.trim()));

        server.run("account suspend ada").await.unwrap();
        assert!(!server.signs_in("ada", &password).await);
        assert!(
            server
                .run("account list")
                .await
                .unwrap()
                .ends_with("\tsuspended\n")
        );
        server.run("account resume ada").await.unwrap();
        assert!(server.signs_in("ada", &password).await);

        let id = list.split('\t').next().unwrap();
        let revoke = format!("password revoke ada {id}");
        server.run(&revoke).await.unwrap();
        assert!(!server.signs_in("ada", &password).await);
        assert!(server.run(&revoke).await.unwrap_err().contains("no such"));

        server
            .run("account set-addresses ada new@example.org")
            .await
            .unwrap();
        assert!(server.run("password list hi@example.org").await.is_err());
        assert!(server.run("password list new@example.org").await.is_ok());
    }

    #[tokio::test]
    async fn a_password_is_for_what_is_asked() {
        let server = server().await;
        server.run("account add ada ada@example.org").await.unwrap();
        let add = "password add ada tablet --for calendars,contacts";
        let password = server.run(add).await.unwrap();
        let list = server.run("password list ada").await.unwrap();
        assert!(list.contains("\tcalendars,contacts\t"), "{list}");
        assert!(!server.signs_in("ada", &password).await, "not for mail");
    }

    #[tokio::test]
    async fn addresses_elsewhere_are_refused() {
        let server = server().await;
        for line in [
            "account add ada ada@example.net",
            "account add ada ada",
            "account add ada",
            "password list nobody",
        ] {
            assert!(server.run(line).await.is_err(), "{line}");
        }
    }

    /// INB.25.
    #[tokio::test]
    async fn an_edge_is_checked_with_a_planted_result() {
        let server = server().await;
        let peers = &server.config.lmtp.as_ref().unwrap().peers;
        let name = |role| peers.iter().find(|p| p.role == role).unwrap().name.clone();
        let (edge, mta) = (name(PeerRole::Edge), name(PeerRole::Mta));
        let status = format!("edge status {edge}");
        assert!(server.run(&status).await.unwrap().starts_with("never"));
        let message = server.run(&format!("edge check {edge}")).await.unwrap();
        let planted = format!("Authentication-Results: {edge}; ");
        assert!(message.starts_with(&planted), "{message}");
        assert!(server.run(&status).await.unwrap().starts_with("waiting"));
        let token = message
            .lines()
            .find_map(|l| l.strip_prefix("Hopmail-Edge-Check: "));
        let token = hopmail_model::CheckToken(token.unwrap().to_owned());
        let edge = EdgeName(edge);
        let completed = server.store.complete_edge_check(&edge, &token, true);
        assert!(completed.await.unwrap().passed());
        assert!(server.run(&status).await.unwrap().starts_with("passed"));
        assert!(server.run(&format!("edge check {mta}")).await.is_err());
        assert!(server.run("edge check elsewhere.example").await.is_err());
    }

    #[test]
    fn what_is_shown_moves_no_cursor() {
        assert_eq!(plain("a\x1b[2Jb\n"), "a\u{fffd}[2Jb\u{fffd}");
    }
}
