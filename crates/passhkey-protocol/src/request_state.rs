//! Phone-side replay protection and live approvals. Each desktop has one
//! counter stream across operations and transports. Only work that is still
//! cancellable needs an individual record; completion never reopens a counter.

use crate::{Stamp, counter::ReplayWindow};
use std::collections::HashMap;

/// Maximum configured request lifetime (10 minutes).
pub const MAX_ACCEPTED_REQUEST_TTL_SECS: u64 = 600;
pub const MAX_CLOCK_SKEW_SECS: u64 = 60;
pub const MAX_ACCEPTED_FUTURE_EXPIRES_SECS: u64 =
    MAX_ACCEPTED_REQUEST_TTL_SECS + MAX_CLOCK_SKEW_SECS;
pub const MAX_ACTIVE_REQUESTS_PER_PAIRING: usize = 8;
pub const MAX_ACTIVE_REQUESTS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestLifecycle {
    Pending,
    /// Still cancellable while the native biometric prompt is open.
    Authorizing,
    /// A one-shot import may be awaiting certificate approval.
    ImportPending,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignArrivalAction {
    ShowPrompt,
    IgnoreDuplicate,
    RejectLimitExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelArrivalAction {
    DismissActivePrompt,
    RecordedPreemptiveCancel,
    NoOp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySyncArrivalAction {
    Process,
    IgnoreDuplicate,
    RejectLimitExceeded,
}

#[derive(Debug, Clone)]
struct RequestEntry {
    state: RequestLifecycle,
    expires_at: u64,
}

#[derive(Debug, Default, Clone)]
pub struct RequestTracker {
    windows: HashMap<[u8; 16], ReplayWindow>,
    requests: HashMap<([u8; 16], [u8; 16]), RequestEntry>,
}

impl RequestTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn restore(highest: &HashMap<[u8; 16], u128>) -> Self {
        Self {
            windows: highest
                .iter()
                .map(|(&p, &n)| (p, ReplayWindow::restore(n)))
                .collect(),
            requests: HashMap::new(),
        }
    }

    pub fn high_water_marks(&self) -> HashMap<[u8; 16], u128> {
        self.windows
            .iter()
            .map(|(&p, w)| (p, w.highest()))
            .collect()
    }

    pub fn retain_pairings(&mut self, keep: impl Fn([u8; 16]) -> bool) {
        self.windows.retain(|&p, _| keep(p));
        self.requests.retain(|&(p, _), _| keep(p));
    }

    fn claim(&mut self, pairing: [u8; 16], id: [u8; 16]) -> bool {
        self.windows
            .entry(pairing)
            .or_default()
            .accept(u128::from_le_bytes(id), Stamp::now())
    }

    pub fn seen(&self, pairing: [u8; 16], id: [u8; 16]) -> bool {
        self.windows
            .get(&pairing)
            .is_some_and(|w| w.contains(u128::from_le_bytes(id)))
    }

    fn has_capacity(&self, pairing: [u8; 16], import: bool) -> bool {
        let mut total = 0;
        let mut for_pairing = 0;
        for (&(p, _), entry) in &self.requests {
            if (entry.state == RequestLifecycle::ImportPending) == import {
                total += 1;
                for_pairing += usize::from(p == pairing);
            }
        }
        total < MAX_ACTIVE_REQUESTS && for_pairing < MAX_ACTIVE_REQUESTS_PER_PAIRING
    }

    /// A policy rejection consumes the same number as an accepted request.
    pub fn record_rejected_sign_request(&mut self, pairing: [u8; 16], id: [u8; 16]) -> bool {
        self.claim(pairing, id)
    }

    pub fn consume_import(
        &mut self,
        pairing: [u8; 16],
        id: [u8; 16],
        expires_at: u64,
        now: u64,
    ) -> bool {
        self.prune_expired(now);
        if now > expires_at
            || expires_at > now.saturating_add(MAX_ACCEPTED_FUTURE_EXPIRES_SECS)
            || !self.has_capacity(pairing, true)
            || !self.claim(pairing, id)
        {
            return false;
        }
        self.requests.insert(
            (pairing, id),
            RequestEntry {
                state: RequestLifecycle::ImportPending,
                expires_at,
            },
        );
        true
    }

    pub fn on_key_sync_request(
        &mut self,
        pairing: [u8; 16],
        id: [u8; 16],
        expires_at: u64,
        now: u64,
    ) -> KeySyncArrivalAction {
        if expires_at > now.saturating_add(MAX_ACCEPTED_FUTURE_EXPIRES_SECS) {
            return KeySyncArrivalAction::RejectLimitExceeded;
        }
        if now > expires_at || !self.claim(pairing, id) {
            return KeySyncArrivalAction::IgnoreDuplicate;
        }
        KeySyncArrivalAction::Process
    }

    pub fn on_sign_request(
        &mut self,
        pairing: [u8; 16],
        id: [u8; 16],
        expires_at: u64,
        now: u64,
    ) -> SignArrivalAction {
        self.prune_expired(now);
        if expires_at > now.saturating_add(MAX_ACCEPTED_FUTURE_EXPIRES_SECS) {
            return SignArrivalAction::RejectLimitExceeded;
        }
        if now > expires_at || !self.claim(pairing, id) {
            return SignArrivalAction::IgnoreDuplicate;
        }
        if !self.has_capacity(pairing, false) {
            return SignArrivalAction::RejectLimitExceeded;
        }
        self.requests.insert(
            (pairing, id),
            RequestEntry {
                state: RequestLifecycle::Pending,
                expires_at,
            },
        );
        SignArrivalAction::ShowPrompt
    }

    /// Cancellation of live work is always allowed, even below the floor. If
    /// it arrives first, consume the target number before a delayed request.
    pub fn on_cancel_request(&mut self, pairing: [u8; 16], id: [u8; 16]) -> CancelArrivalAction {
        if self.requests.remove(&(pairing, id)).is_some() {
            CancelArrivalAction::DismissActivePrompt
        } else if self.claim(pairing, id) {
            CancelArrivalAction::RecordedPreemptiveCancel
        } else {
            CancelArrivalAction::NoOp
        }
    }

    /// At most one native biometric operation may be outstanding.
    pub fn begin_authorizing(&mut self, pairing: [u8; 16], id: [u8; 16], now: u64) -> bool {
        self.prune_expired(now);
        if self
            .requests
            .values()
            .any(|e| e.state == RequestLifecycle::Authorizing)
        {
            return false;
        }
        if let Some(e) = self.requests.get_mut(&(pairing, id))
            && e.state == RequestLifecycle::Pending
        {
            e.state = RequestLifecycle::Authorizing;
            return true;
        }
        false
    }

    pub fn revert_authorizing_to_pending(&mut self, pairing: [u8; 16], id: [u8; 16]) -> bool {
        if let Some(e) = self.requests.get_mut(&(pairing, id))
            && e.state == RequestLifecycle::Authorizing
        {
            e.state = RequestLifecycle::Pending;
            return true;
        }
        false
    }

    pub fn complete_authorizing(&mut self, pairing: [u8; 16], id: [u8; 16]) -> bool {
        self.state(pairing, &id) == Some(RequestLifecycle::Authorizing)
            && self.finish_request(pairing, id)
    }

    pub fn finish_request(&mut self, pairing: [u8; 16], id: [u8; 16]) -> bool {
        self.requests.remove(&(pairing, id)).is_some()
    }

    pub fn state(&self, pairing: [u8; 16], id: &[u8; 16]) -> Option<RequestLifecycle> {
        self.requests.get(&(pairing, *id)).map(|e| e.state)
    }

    pub fn prune_expired(&mut self, now: u64) {
        self.requests.retain(|_, entry| entry.expires_at >= now);
    }
}
