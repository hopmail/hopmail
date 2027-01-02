//! Undoing a part's encoding piece by piece, so that no more than one piece is held however slowly
//! the client reads. The parser decodes each as if it were a part of its own.

use hopmail_model::{ByteRange, Encoding, Error, ObjectId, Part, Plaintext};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::reply::Done;
use crate::session::Signed;

/// The most read of an object at once.
pub(crate) const CHUNK: u64 = 256 << 10;

/// Where a piece begins: in the message, and in the part's content.
#[derive(Clone, Copy, Debug)]
struct Piece {
    from: u64,
    at: u64,
    /// Whether its content has a NUL.
    nul: bool,
}

/// A part's content, as it was before it was encoded. Only where the pieces begin is kept.
pub(crate) struct Pieces {
    encoding: Encoding,
    /// Where the part's body ends in the message.
    end: u64,
    all: Vec<Piece>,
    /// How long the content is.
    pub size: u64,
}

/// The piece that was decoded last, and where it's from. Clients ask for one range after another.
pub(crate) type Last = Option<(u64, Plaintext)>;

impl Pieces {
    /// The pieces that have some of the content from `start` to `end`.
    fn within(&self, start: u64, end: u64) -> &[Piece] {
        let first = self.all.partition_point(|p| p.at <= start);
        let last = self.all.partition_point(|p| p.at < end);
        self.all
            .get(first.saturating_sub(1)..last)
            .unwrap_or_default()
    }
}

/// How much of `bytes`, which more follows, can be decoded without what follows.
fn whole(encoding: &Encoding, bytes: &[u8]) -> usize {
    let is_symbol = |b: &u8| b.is_ascii_alphanumeric() || b"+/=".contains(b);
    let end = match encoding {
        // Four symbols are three bytes. Whatever else there is counts for nothing.
        Encoding::Base64 => {
            let symbols = bytes.iter().enumerate().filter(|(_, b)| is_symbol(b));
            let fourths = symbols.skip(3).step_by(4);
            fourths.last().map(|(at, _)| at + 1)
        }
        // A line, or if it has no end, up to where no escape and no space is cut off.
        Encoding::QuotedPrintable => {
            let line = bytes.iter().rposition(|b| *b == b'\n').map(|at| at + 1);
            line.or_else(|| {
                let apart = |w: &[u8]| !w.contains(&b'=') && !w[2].is_ascii_whitespace();
                bytes.windows(3).rposition(apart).map(|at| at + 3)
            })
        }
        _ => None,
    };
    end.unwrap_or(bytes.len())
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> Signed<'_, S> {
    /// All of these bytes at once: not more than a [`CHUNK`], or what there's room for.
    pub(crate) async fn bytes(
        &self,
        object: ObjectId,
        range: ByteRange,
    ) -> Result<Plaintext, Error> {
        let objects = self.session.objects();
        let mut all =
            hopmail_core::secret::SecretVec::with_capacity(usize::try_from(range.len).unwrap_or(0));
        let end = range.start.saturating_add(range.len);
        while range.start + (all.len() as u64) < end {
            let start = range.start + all.len() as u64;
            let len = CHUNK.min(end - start);
            let bytes = objects.read(object, ByteRange { start, len }).await?;
            if bytes.is_empty() {
                return Err(Error::Damaged);
            }
            all.extend_from_slice(&bytes);
            tokio::task::yield_now().await;
        }
        Ok(all.into())
    }

    /// Decodes the piece that begins at `from`. Also gives where the next one does.
    async fn piece(
        &self,
        object: ObjectId,
        encoding: &Encoding,
        from: u64,
        end: u64,
    ) -> Result<(Plaintext, u64), Error> {
        let mut body = ByteRange {
            start: from,
            len: CHUNK.min(end - from),
        };
        let mut bytes = self.bytes(object, body).await?;
        if from + body.len < end {
            body.len = whole(encoding, &bytes) as u64;
            bytes = bytes.slice(ByteRange {
                start: 0,
                len: body.len,
            });
        }
        // Text would also be turned into UTF-8, which nobody asked for.
        let part = Part {
            media_type: "application".into(),
            subtype: "octet-stream".into(),
            encoding: encoding.clone(),
            body,
            ..Part::default()
        };
        let decoded = self.parser.decode(&part, bytes).await.content;
        Ok((decoded, from + body.len))
    }

    /// Goes through a part's body once, to know where everything is.
    pub(crate) async fn pieces(
        &self,
        object: ObjectId,
        encoding: Encoding,
        body: ByteRange,
    ) -> Result<Pieces, Error> {
        let end = body.start.saturating_add(body.len);
        let (mut all, mut size, mut from) = (Vec::new(), 0, body.start);
        while from < end {
            let (content, next) = self.piece(object, &encoding, from, end).await?;
            all.push(Piece {
                from,
                at: size,
                nul: content.contains(&0),
            });
            size += content.len() as u64;
            from = next;
        }
        Ok(Pieces {
            encoding,
            end,
            all,
            size,
        })
    }

    /// Sends the content in `range` as a string.
    pub(crate) async fn put_pieces(
        &mut self,
        object: ObjectId,
        pieces: &Pieces,
        range: ByteRange,
        last: &mut Last,
    ) -> Done<()> {
        let start = range.start.min(pieces.size);
        let end = start.saturating_add(range.len).min(pieces.size);
        let here = if start < end {
            pieces.within(start, end)
        } else {
            &[]
        };
        let of = |piece: &Piece| ByteRange {
            start: start.saturating_sub(piece.at),
            len: end - start.max(piece.at),
        };
        // What has a NUL in it fits no other string, and who has no NUL needn't know of this one.
        let nul = match here {
            [one] if one.nul => {
                let content = self.content(object, pieces, *one, last).await?;
                content[of(one).within(content.len())].contains(&0)
            }
            more => more.iter().any(|p| p.nul),
        };
        let mark = if nul { "~" } else { "" };
        self.conn.put(format_args!("{mark}{{{}}}\r\n", end - start));
        for piece in here {
            let content = self.content(object, pieces, *piece, last).await?;
            for chunk in content[of(piece).within(content.len())].chunks(64 << 10) {
                self.conn.put_bytes(chunk);
                self.conn.flush_some().await?;
            }
        }
        Ok(())
    }

    async fn content(
        &self,
        object: ObjectId,
        pieces: &Pieces,
        piece: Piece,
        last: &mut Last,
    ) -> Result<Plaintext, Error> {
        if let Some((from, content)) = last
            && *from == piece.from
        {
            return Ok(content.clone());
        }
        // Not two at once.
        *last = None;
        let content = self.piece(object, &pieces.encoding, piece.from, pieces.end);
        let content = content.await?.0;
        *last = Some((piece.from, content.clone()));
        Ok(content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hopmail_model::Parser as _;
    use hopmail_parse::MessageReader;
    use proptest::prelude::*;

    async fn decode(encoding: &Encoding, bytes: &[u8]) -> Vec<u8> {
        let part = Part {
            media_type: "application".into(),
            encoding: encoding.clone(),
            ..Part::default()
        };
        let decoded = MessageReader::new().decode(&part, bytes.into()).await;
        decoded.content.to_vec()
    }

    /// Decoded in pieces of at most `most` bytes.
    fn in_pieces(encoding: &Encoding, mut body: &[u8], most: usize) -> (Vec<u8>, Vec<u8>) {
        let runtime = tokio::runtime::Builder::new_current_thread();
        let runtime = { runtime }.build().unwrap();
        runtime.block_on(async {
            let at_once = decode(encoding, body).await;
            let mut all = Vec::new();
            while !body.is_empty() {
                let end = if body.len() <= most {
                    body.len()
                } else {
                    whole(encoding, &body[..most])
                };
                assert!(end > 0);
                let (piece, rest) = body.split_at(end);
                all.extend(decode(encoding, piece).await);
                body = rest;
            }
            (all, at_once)
        })
    }

    proptest! {
        #[test]
        fn base64_in_pieces_is_what_it_is_at_once(
            content in proptest::collection::vec(any::<u8>(), 0..300),
            line in 1_usize..80,
            // At least four symbols, each on a line of its own.
            most in 12_usize..100,
        ) {
            use base64::Engine as _;
            let coded = base64::engine::general_purpose::STANDARD.encode(&content);
            let lines: Vec<_> = coded.as_bytes().chunks(line).map(<[u8]>::to_vec).collect();
            let (pieces, at_once) = in_pieces(&Encoding::Base64, &lines.join(&b"\r\n"[..]), most);
            prop_assert_eq!(&pieces, &at_once);
            prop_assert_eq!(pieces, content);
        }

        #[test]
        fn quoted_printable_in_pieces_is_what_it_is_at_once(
            body in "([a-z ]{0,9}|=[0-9A-F]{2}|=\r\n|[a-z]\r\n){0,40}",
            most in 16_usize..100,
        ) {
            let (pieces, at_once) = in_pieces(&Encoding::QuotedPrintable, body.as_bytes(), most);
            prop_assert_eq!(pieces, at_once);
        }
    }

    #[test]
    fn a_range_is_in_few_pieces() {
        let piece = |at| Piece {
            from: at * 2,
            at,
            nul: false,
        };
        let pieces = Pieces {
            encoding: Encoding::Base64,
            end: 60,
            all: vec![piece(0), piece(10), piece(10), piece(20)],
            size: 30,
        };
        let within = |start, end| {
            let here = pieces.within(start, end);
            here.iter().map(|p| p.at).collect::<Vec<_>>()
        };
        assert_eq!(within(0, 30), [0, 10, 10, 20]);
        assert_eq!(within(9, 10), [0]);
        assert_eq!(within(10, 11), [10]);
        assert_eq!(within(25, 30), [20]);
    }
}
