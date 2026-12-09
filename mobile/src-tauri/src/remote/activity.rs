//! FCM carries no request identity. Observe in-band work without using the
//! push to construct, accept, or retry a request.
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::watch;

// A warm socket often finishes before the parallel FCM push arrives.
// Don't tie up Firebase's serial worker for seven seconds when every eligible
// pairing already completed recently.
const RECENT: Duration = Duration::from_secs(3);
const HANDSHAKE_WINDOW: Duration = Duration::from_secs(7);
const ENTRY_TTL: Duration = Duration::from_secs(60);

#[derive(Clone, Default)]
struct Status {
    active: usize,
    completed: HashMap<[u8; 16], Instant>,
    handshake: HashMap<[u8; 16], Instant>,
}

pub(super) struct Activity(watch::Sender<Status>);

impl Default for Activity {
    fn default() -> Self {
        Self(watch::channel(Status::default()).0)
    }
}

impl Activity {
    pub(super) fn is_active(&self) -> bool {
        self.0.borrow().active > 0
    }

    pub(super) fn watch(&self) -> WakeWaiter {
        let mut status = self.0.subscribe();
        let baseline = status.borrow_and_update().completed.clone();
        WakeWaiter { status, baseline }
    }

    pub(super) fn begin(&self, pairing: [u8; 16]) -> Work<'_> {
        self.0.send_modify(|status| status.active += 1);
        Work {
            activity: self,
            pairing,
            progress: Progress::Aborted,
        }
    }
}

pub(super) struct WakeWaiter {
    status: watch::Receiver<Status>,
    baseline: HashMap<[u8; 16], Instant>,
}

impl WakeWaiter {
    pub(super) async fn wait(mut self, pairings: &[[u8; 16]]) {
        // Don't leave just because it was idle when the socket probe returned.
        // An offer may still be on its way. A completion during initialization
        // or probing is visible even if all the work has already drained.
        let recent = !pairings.is_empty()
            && pairings
                .iter()
                .all(|p| self.baseline.get(p).is_some_and(|at| at.elapsed() < RECENT));
        let _ = self
            .status
            .wait_for(|status| {
                if status.active != 0 {
                    return false;
                }
                let pending_handshake = status.handshake.iter().any(|(p, hs)| {
                    hs.elapsed() < HANDSHAKE_WINDOW
                        && status.completed.get(p).is_none_or(|done| done < hs)
                });
                if pending_handshake {
                    return false;
                }
                recent
                    || status
                        .completed
                        .iter()
                        .any(|(p, at)| self.baseline.get(p) != Some(at))
            })
            .await;
    }
}

enum Progress {
    Aborted,
    Handshake,
    Complete,
}

pub(super) struct Work<'a> {
    activity: &'a Activity,
    pairing: [u8; 16],
    progress: Progress,
}

impl Work<'_> {
    pub(super) fn intermediate(mut self) {
        self.progress = Progress::Handshake;
    }

    pub(super) fn complete(mut self) {
        self.progress = Progress::Complete;
    }
}

impl Drop for Work<'_> {
    fn drop(&mut self) {
        let now = Instant::now();
        self.activity.0.send_modify(|status| {
            status.active -= 1;
            match self.progress {
                Progress::Aborted => {}
                Progress::Handshake => {
                    status.handshake.insert(self.pairing, now);
                }
                Progress::Complete => {
                    status.completed.insert(self.pairing, now);
                }
            }
            status
                .completed
                .retain(|_, at| now.saturating_duration_since(*at) <= ENTRY_TTL);
            status
                .handshake
                .retain(|_, at| now.saturating_duration_since(*at) <= ENTRY_TTL);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::Future,
        task::{Context, Waker},
    };

    const P1: [u8; 16] = [1; 16];
    const P2: [u8; 16] = [2; 16];

    #[test]
    fn sees_work_completed_before_the_wake_waits() {
        let activity = Activity::default();
        let already_running = activity.begin(P1);
        assert!(activity.is_active());
        let waiter = activity.watch();
        let during_init = activity.begin(P1);
        already_running.complete();
        during_init.complete();
        assert!(!activity.is_active());
        let mut wait = std::pin::pin!(waiter.wait(&[P1]));
        assert!(
            wait.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        );
    }

    #[test]
    fn late_push_after_warm_reply_does_not_block_subsequent_pushes() {
        let activity = Activity::default();
        activity.begin(P1).complete();
        let mut wait = std::pin::pin!(activity.watch().wait(&[P1]));
        let mut cx = Context::from_waker(Waker::noop());
        let active = activity.begin(P1);
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        drop(active);
        assert!(wait.as_mut().poll(&mut cx).is_ready());
    }

    #[test]
    fn recent_completion_on_one_pairing_does_not_short_circuit_another() {
        let activity = Activity::default();
        activity.begin(P1).complete();
        let mut wait = std::pin::pin!(activity.watch().wait(&[P1, P2]));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        activity.begin(P2).complete();
        assert!(wait.as_mut().poll(&mut cx).is_ready());
    }

    #[test]
    fn handshake_flights_do_not_finish_a_wake_even_after_recent_application_work() {
        let activity = Activity::default();
        activity.begin(P1).complete();
        let first_flight = activity.begin(P1);
        let mut wait = std::pin::pin!(activity.watch().wait(&[P1]));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        first_flight.intermediate();
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        activity.begin(P1).intermediate();
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        activity.begin(P1).complete();
        assert!(wait.as_mut().poll(&mut cx).is_ready());
    }

    #[test]
    fn a_delayed_wake_does_not_consume_stale_or_aborted_work() {
        let activity = Activity::default();
        if let Some(stale) = Instant::now().checked_sub(RECENT) {
            activity.0.send_modify(|status| {
                status.completed.insert(P1, stale);
            });
        }
        let mut wait = std::pin::pin!(activity.watch().wait(&[P1]));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        drop(activity.begin(P1));
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        let other = activity.begin(P1);
        activity.begin(P1).complete();
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        drop(other);
        assert!(wait.as_mut().poll(&mut cx).is_ready());
    }
}
