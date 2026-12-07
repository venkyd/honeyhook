// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! The body types the middleware hands on: the request body after screening,
//! and the response body.

use std::collections::VecDeque;
use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use http_body::{Body, Frame, SizeHint};
use pin_project_lite::pin_project;

/// Turns a frame of any buffer type into a frame of [`Bytes`]. No bytes are
/// copied when the buffer is already `Bytes`.
pub(crate) fn into_bytes_frame<D: Buf>(frame: Frame<D>) -> Frame<Bytes> {
    frame.map_data(|mut data| data.copy_to_bytes(data.remaining()))
}

/// A request body that has been screened, as the inner service receives it.
///
/// It yields the same frames, in the same order, as the body the client sent:
/// first the frames that were held back while they were scanned, then, only
/// when the request was let through without being read to its end (an
/// oversized or encoded body under the fail-open policy, or a dry-run hit),
/// the rest of the original body as it arrives. The one difference is that a
/// data frame with no bytes in it, read while screening, is not passed on.
pub struct ScreenedBody<B> {
    held: VecDeque<Frame<Bytes>>,
    rest: Option<Pin<Box<B>>>,
}

impl<B> ScreenedBody<B> {
    pub(crate) fn new(held: VecDeque<Frame<Bytes>>, rest: Option<Pin<Box<B>>>) -> Self {
        Self { held, rest }
    }

    fn held_bytes(&self) -> u64 {
        self.held
            .iter()
            .filter_map(Frame::data_ref)
            .map(|data| data.len() as u64)
            .sum()
    }
}

impl<B: Body> Body for ScreenedBody<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let this = self.get_mut();
        if let Some(frame) = this.held.pop_front() {
            return Poll::Ready(Some(Ok(frame)));
        }
        let Some(rest) = &mut this.rest else {
            return Poll::Ready(None);
        };
        match ready!(rest.as_mut().poll_frame(cx)) {
            Some(Ok(frame)) => Poll::Ready(Some(Ok(into_bytes_frame(frame)))),
            Some(Err(error)) => Poll::Ready(Some(Err(error))),
            None => {
                this.rest = None;
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.held.is_empty() && self.rest.as_ref().is_none_or(|rest| rest.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        let held = self.held_bytes();
        let mut hint = SizeHint::new();
        match &self.rest {
            None => hint.set_exact(held),
            Some(rest) => {
                let rest = rest.size_hint();
                hint.set_lower(held.saturating_add(rest.lower()));
                if let Some(upper) = rest.upper().and_then(|upper| upper.checked_add(held)) {
                    hint.set_upper(upper);
                }
            }
        }
        hint
    }
}

/// Shows how much is held, never the bytes: a body let through in dry-run
/// mode can hold a token.
impl<B> fmt::Debug for ScreenedBody<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScreenedBody")
            .field("held_frames", &self.held.len())
            .field("held_bytes", &self.held_bytes())
            .field("more_to_come", &self.rest.is_some())
            .finish()
    }
}

pin_project! {
    /// The body of a response from [`Screen`](crate::Screen): the inner
    /// service's own body, or the short JSON reply the middleware wrote when
    /// it refused the request.
    pub struct ResponseBody<B> {
        #[pin]
        kind: Kind<B>,
    }
}

pin_project! {
    #[project = KindProj]
    enum Kind<B> {
        Inner {
            #[pin]
            body: B,
        },
        Refused {
            reply: Option<Bytes>,
        },
    }
}

impl<B> ResponseBody<B> {
    pub(crate) fn inner(body: B) -> Self {
        Self {
            kind: Kind::Inner { body },
        }
    }

    pub(crate) fn refused(reply: Bytes) -> Self {
        Self {
            kind: Kind::Refused { reply: Some(reply) },
        }
    }

    /// Whether the middleware wrote this body, which means the inner service
    /// was not called.
    pub fn is_refusal(&self) -> bool {
        matches!(self.kind, Kind::Refused { .. })
    }
}

impl<B: Body> Body for ResponseBody<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        match self.project().kind.project() {
            KindProj::Inner { body } => {
                Poll::Ready(ready!(body.poll_frame(cx)).map(|frame| frame.map(into_bytes_frame)))
            }
            KindProj::Refused { reply } => {
                Poll::Ready(reply.take().map(|reply| Ok(Frame::data(reply))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.kind {
            Kind::Inner { body } => body.is_end_stream(),
            Kind::Refused { reply } => reply.is_none(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.kind {
            Kind::Inner { body } => body.size_hint(),
            Kind::Refused { reply } => {
                SizeHint::with_exact(reply.as_ref().map_or(0, |reply| reply.len() as u64))
            }
        }
    }
}

/// Never shows the bytes: with the echo option on, a refusal names the token.
impl<B> fmt::Debug for ResponseBody<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseBody")
            .field("refusal", &self.is_refusal())
            .finish_non_exhaustive()
    }
}
