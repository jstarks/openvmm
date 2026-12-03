// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use futures::task::AtomicWaker;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::Waker;

const NOTIFY: u8 = 1;
const RESET: u8 = 2;

#[derive(Default)]
struct Pending {
    bits: AtomicU8,
    waker: AtomicWaker,
}

/// Device-to-adapter requests. Publishing config data does not send an event.
#[derive(Clone)]
pub struct ConfigEventSender(Arc<Pending>);

/// Single adapter endpoint. Requests of the same kind coalesce.
pub struct ConfigEventReceiver(Arc<Pending>);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ConfigEvent {
    Notify,
    NeedsReset,
}

pub fn config_event_channel() -> (ConfigEventSender, ConfigEventReceiver) {
    let pending = Arc::<Pending>::default();
    (
        ConfigEventSender(pending.clone()),
        ConfigEventReceiver(pending),
    )
}

impl ConfigEventSender {
    pub fn notify(&self) {
        self.raise(NOTIFY);
    }

    pub fn request_reset(&self) {
        self.raise(RESET | NOTIFY);
    }

    fn raise(&self, bits: u8) {
        if self.0.bits.fetch_or(bits, Ordering::Release) & bits != bits {
            self.0.waker.wake();
        }
    }
}

impl ConfigEventReceiver {
    pub(crate) fn register(&self, waker: &Waker) {
        self.0.waker.register(waker);
    }

    /// Peek without consuming the request. Failure takes priority.
    pub fn pending(&self) -> Option<ConfigEvent> {
        Self::decode(self.0.bits.load(Ordering::Acquire))
    }

    /// Take all requests up to this point.
    pub fn take(&self) -> Option<ConfigEvent> {
        Self::decode(self.0.bits.swap(0, Ordering::AcqRel))
    }

    fn decode(bits: u8) -> Option<ConfigEvent> {
        if bits & RESET != 0 {
            Some(ConfigEvent::NeedsReset)
        } else if bits & NOTIFY != 0 {
            Some(ConfigEvent::Notify)
        } else {
            None
        }
    }
}
