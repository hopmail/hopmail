//! The conversation that makes a volume and its keys (KEY.5): the recovery key is shown once, and
//! typed back before the volume can be used.

use std::io::{self, IsTerminal as _, Write as _};

use hopmail_core::secret::Zeroizing;
use hopmail_model::{Confirmation, SecretText, VolumeStatus, Volumes};

/// The person at the other end.
pub trait Terminal {
    /// Shows a line.
    fn show(&mut self, line: &str) -> io::Result<()>;
    /// Asks for a line. `None` once there are no more.
    fn ask(&mut self, prompt: &str) -> io::Result<Option<SecretText>>;
    /// Takes what was shown off the screen, where there is one.
    fn clear(&mut self) -> io::Result<()>;
}

/// The longest line taken: a recovery key is far shorter.
const LINE: usize = 1024;

/// This process's own terminal, or whatever stands in for it.
pub struct Console;

impl Terminal for Console {
    fn show(&mut self, line: &str) -> io::Result<()> {
        writeln!(io::stdout(), "{line}")
    }

    /// Byte by byte, since the standard library's buffer would keep the key.
    fn ask(&mut self, prompt: &str) -> io::Result<Option<SecretText>> {
        let mut out = io::stdout();
        write!(out, "{prompt}")?;
        out.flush()?;
        let mut line = Zeroizing::new(Vec::with_capacity(LINE));
        loop {
            let mut byte = [0];
            if rustix::io::read(rustix::stdio::stdin(), &mut byte)? == 0 {
                if line.is_empty() {
                    return Ok(None);
                }
                break;
            }
            if byte[0] == b'\n' {
                break;
            }
            if line.len() == LINE {
                return Err(io::Error::other("the line is too long"));
            }
            line.push(byte[0]);
        }
        let text = std::str::from_utf8(&line).map_err(io::Error::other)?;
        Ok(Some(text.trim().into()))
    }

    fn clear(&mut self) -> io::Result<()> {
        let mut out = io::stdout();
        if out.is_terminal() {
            // What's scrolled out of sight as well.
            write!(out, "\x1b[2J\x1b[3J\x1b[H")?;
            out.flush()?;
        }
        Ok(())
    }
}

const GONE: &str = "the recovery key wasn't typed back, so the volume can't be used. Start \
     again: there will be another key, and the one you wrote down is worthless";

/// Makes the volume, unless it's there already, and has the recovery key typed back.
pub async fn converse(volumes: &dyn Volumes, terminal: &mut dyn Terminal) -> Result<(), String> {
    let store = |e: hopmail_model::Error| format!("the store: {e}");
    let io = |e: io::Error| format!("the terminal: {e}");
    if volumes.volume().await.map_err(store)? == VolumeStatus::Ready {
        return Err("the volume is there already and ready: nothing was changed".to_owned());
    }
    let key = volumes.create_volume().await.map_err(store)?;
    for line in [
        "This is the recovery key. It opens every backup if the root key is lost,",
        "and it is shown this once. Write it down, on paper:",
        "",
        key.expose(),
        "",
    ] {
        terminal.show(line).map_err(io)?;
    }
    drop(key);
    let ready = terminal.ask("Press Enter once it's written down. ");
    if ready.map_err(io)?.is_none() {
        return Err(GONE.to_owned());
    }
    terminal.clear().map_err(io)?;
    loop {
        let typed = terminal.ask("Type it back: ").map_err(io)?;
        let typed = typed.ok_or(GONE)?;
        let answer = volumes.confirm_recovery_key(&typed).await.map_err(store)?;
        // It may have been typed where others can see.
        terminal.clear().map_err(io)?;
        let said = match answer {
            Confirmation::Confirmed => {
                return terminal
                    .show("That's it. Keep it offline. The volume is ready.")
                    .map_err(io);
            }
            Confirmation::Mistyped => "There's a typing error in it. Once more.",
            Confirmation::Wrong => {
                "That's a recovery key, but of another volume. Type the one you were just shown."
            }
        };
        terminal.show(said).map_err(io)?;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::VecDeque;
    use std::sync::Arc;

    use hopmail_model::memory::{FakeParser, MemoryStore};

    use super::*;

    /// What a person does when asked.
    pub(crate) enum Does {
        PressesEnter,
        TypesIt,
        Types(String),
    }

    #[derive(Default)]
    pub(crate) struct Person {
        does: VecDeque<Does>,
        screen: Vec<String>,
        /// What was on the screen when it was cleared.
        before: Vec<String>,
        noted: String,
    }

    impl Terminal for Person {
        fn show(&mut self, line: &str) -> io::Result<()> {
            self.screen.push(line.to_owned());
            Ok(())
        }
        fn ask(&mut self, _: &str) -> io::Result<Option<SecretText>> {
            Ok(self.does.pop_front().map(|does| match does {
                Does::PressesEnter => {
                    self.noted = self.screen[3].clone();
                    "".into()
                }
                Does::TypesIt => self.noted.as_str().into(),
                Does::Types(text) => text.into(),
            }))
        }
        fn clear(&mut self) -> io::Result<()> {
            self.before.append(&mut self.screen);
            Ok(())
        }
    }

    pub(crate) fn person(does: impl IntoIterator<Item = Does>) -> Person {
        Person {
            does: does.into_iter().collect(),
            ..Person::default()
        }
    }

    fn store() -> MemoryStore {
        MemoryStore::new(Arc::new(FakeParser))
    }

    #[tokio::test]
    async fn the_right_key_makes_it_ready() {
        let (store, mut person) = (store(), person([Does::PressesEnter, Does::TypesIt]));
        converse(&store, &mut person).await.unwrap();
        assert_eq!(store.volume().await, Ok(VolumeStatus::Ready));
        assert_ne!(person.noted, "");
        assert!(
            !person.screen.contains(&person.noted),
            "the key is off the screen"
        );
        let again = converse(&store, &mut person).await;
        assert!(again.unwrap_err().contains("already"));
    }

    #[tokio::test]
    async fn a_typo_and_another_key_are_told_apart_and_asked_again() {
        let other = store().create_volume().await.unwrap();
        let store = store();
        let mut person = person([
            Does::PressesEnter,
            Does::Types("nonsense".into()),
            Does::Types(other.expose().to_owned()),
            Does::TypesIt,
        ]);
        converse(&store, &mut person).await.unwrap();
        assert_eq!(store.volume().await, Ok(VolumeStatus::Ready));
        let said = person.before.join("\n");
        let typo = said.find("typing error").unwrap();
        assert!(typo < said.find("another volume").unwrap(), "{said}");
    }

    #[tokio::test]
    async fn whoever_leaves_has_no_volume() {
        for does in [vec![], vec![Does::PressesEnter]] {
            let (store, mut person) = (store(), person(does));
            assert!(converse(&store, &mut person).await.is_err());
            assert_eq!(store.volume().await, Ok(VolumeStatus::Unconfirmed));
        }
    }
}
