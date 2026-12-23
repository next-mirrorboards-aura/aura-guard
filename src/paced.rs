//! Odpowiedź po jednej ramce: następną bierze od usługi dopiero, gdy poprzednia wyszła do gniazda
//! dzwoniącego. Biblioteka HTTP sama trzymałaby kilkaset kilobajtów na strumień, którego nikt nie
//! odbiera, i nie ma na to ustawienia.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use futures::task::AtomicWaker;
use http_body::{Body, Frame, SizeHint};

/// Ciało `B`, którego ramki z danymi wychodzą pojedynczo.
pub(crate) struct Paced<B> {
    body: B,
    out: Arc<Out>,
}

/// Ramka z danymi, która jest w drodze.
#[derive(Default)]
struct Out {
    held: AtomicBool,
    waker: AtomicWaker,
}

/// Dane ramki: gdy biblioteka HTTP je porzuci, wyszły albo strumienia już nie ma.
struct Data {
    bytes: Bytes,
    out: Arc<Out>,
}

impl AsRef<[u8]> for Data {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for Data {
    fn drop(&mut self) {
        self.out.held.store(false, Ordering::Release);
        self.out.waker.wake();
    }
}

impl<B> Paced<B> {
    pub(crate) fn new(body: B) -> Self {
        Self {
            body,
            out: Arc::default(),
        }
    }
}

impl<B: Body<Data = Bytes> + Unpin> Body for Paced<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        if self.out.held.load(Ordering::Acquire) {
            self.out.waker.register(context.waker());
            // Ramka mogła wyjść między odczytem a zapisaniem, kogo budzić.
            if self.out.held.load(Ordering::Acquire) {
                return Poll::Pending;
            }
        }
        let polled = Pin::new(&mut self.body).poll_frame(context);
        polled.map_ok(|frame| {
            frame.map_data(|bytes| {
                self.out.held.store(true, Ordering::Release);
                Bytes::from_owner(Data {
                    bytes,
                    out: Arc::clone(&self.out),
                })
            })
        })
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use http_body_util::{BodyExt as _, StreamBody};

    use super::{Bytes, Frame, Paced};

    #[tokio::test]
    async fn the_next_frame_waits_until_the_last_one_is_gone() {
        let frames = [&b"one"[..], b"two"]
            .map(|data| Ok::<_, Infallible>(Frame::data(Bytes::from_static(data))));
        let mut body = Paced::new(StreamBody::new(futures::stream::iter(frames)));
        let one = body.frame().await.unwrap().unwrap().into_data().unwrap();
        let part = one.slice(1..);
        drop(one);
        let next = tokio::spawn(async move {
            let two = body.frame().await.unwrap().unwrap().into_data().unwrap();
            drop(two);
            (body.frame().await.is_none(), body.frame().await.is_none())
        });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(
            !next.is_finished(),
            "a part of the first frame is still out"
        );
        assert_eq!(part, b"ne".as_slice());
        drop(part);
        assert_eq!(next.await.unwrap(), (true, true));
    }
}
