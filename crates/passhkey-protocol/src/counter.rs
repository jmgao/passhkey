//! A single sequence per pairing for signing, import and key-sync pages.
//! The logical request ID is authenticated inside TLS. Retries, both transports
//! and the corresponding cancellation all refer to the same number.
use crate::Stamp;
use std::collections::BTreeMap;
use std::time::Duration;

const GAP_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_SPARSE: usize = 512;

/// Only `highest()` goes on disk. On restart, every gap below it closes.
#[derive(Clone, Debug, Default)]
pub struct ReplayWindow {
    floor: u128,
    received: BTreeMap<u128, Stamp>,
}

impl ReplayWindow {
    pub fn restore(highest: u128) -> Self {
        Self {
            floor: highest,
            received: BTreeMap::new(),
        }
    }

    pub fn highest(&self) -> u128 {
        self.received
            .last_key_value()
            .map_or(self.floor, |(&n, _)| n)
    }

    pub fn contains(&self, counter: u128) -> bool {
        counter <= self.floor || self.received.contains_key(&counter)
    }

    /// Call under the admission lock, after authentication. Expire gaps lazily
    /// using local suspend-safe time (`max(monotonic, wall)`), never a sender
    /// timestamp. A newer arrival must not postpone expiry of an older gap or
    /// refresh a duplicate's age.
    pub fn accept(&mut self, counter: u128, now: Stamp) -> bool {
        if let Some((&aged, _)) = self
            .received
            .iter()
            .rev()
            .find(|(_, at)| now.elapsed_since(**at) >= GAP_TIMEOUT)
        {
            self.floor = aged;
            self.received.retain(|&n, _| n > aged);
            self.advance();
        }
        if self.contains(counter) {
            return false;
        }
        self.received.insert(counter, now);
        // Bound memory even for a paired sender deliberately skipping numbers.
        // Close the lowest gap early rather than forget any accepted number.
        if self.received.len() > MAX_SPARSE {
            self.floor = self.received.pop_first().unwrap().0;
        }
        self.advance();
        true
    }

    fn advance(&mut self) {
        while let Some(next) = self.floor.checked_add(1)
            && self.received.remove(&next).is_some()
        {
            self.floor = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn reordered_arrivals_collapse_the_prefix_and_restart_closes_gaps() {
        let now = Stamp::at(Instant::now(), 1_000);
        let mut w = ReplayWindow::default();
        assert!(!w.accept(0, now));
        assert!(w.accept(3, now));
        assert!(!w.accept(3, now));
        assert!(w.accept(1, now));
        assert_eq!(w.floor, 1);
        let mut restarted = ReplayWindow::restore(w.highest());
        assert!(!restarted.accept(2, now));
        assert!(!restarted.accept(3, now));
        assert!(restarted.accept(4, now));
        assert!(w.accept(2, now));
        assert_eq!(w.floor, 3);
        assert!(w.received.is_empty());
        assert!(!w.accept(1, now));
    }

    #[test]
    fn age_is_measured_from_first_arrival_and_only_closes_old_gaps() {
        let t0 = Instant::now();
        let now = Stamp::at(t0, 1_000);
        let mut w = ReplayWindow::default();
        assert!(w.accept(4, now));
        let later = Stamp::at(t0 + Duration::from_secs(59), 1_059);
        assert!(w.accept(2, later));
        assert!(!w.accept(4, later));
        assert!(w.accept(7, later));
        let expired = Stamp::at(t0 + GAP_TIMEOUT, 1_060);
        assert!(!w.accept(3, expired));
        assert_eq!(w.floor, 4);
        assert!(w.accept(5, expired));
        let later_expired = Stamp::at(later.mono + GAP_TIMEOUT, 1_119);
        assert!(!w.accept(6, later_expired));
        assert_eq!(w.floor, 7);
    }

    #[test]
    fn gaps_close_across_suspend_and_ignore_backward_ntp_jumps() {
        let t0 = Instant::now();
        let mut w = ReplayWindow::default();
        assert!(w.accept(4, Stamp::at(t0, 1_000)));
        // Monotonic clock paused during suspend while wall clock advanced 60 s.
        assert!(!w.accept(2, Stamp::at(t0, 1_060)));
        assert_eq!(w.floor, 4);

        // Backward NTP jump must not extend the gap beyond monotonic GAP_TIMEOUT.
        assert!(w.accept(8, Stamp::at(t0, 1_060)));
        assert!(!w.accept(6, Stamp::at(t0 + GAP_TIMEOUT, 500)));
        assert_eq!(w.floor, 8);
    }

    #[test]
    fn sparse_input_is_bounded_and_never_wraps_or_reopens() {
        let t0 = Instant::now();
        let now = Stamp::at(t0, 1_000);
        let mut w = ReplayWindow::default();
        for n in 1..=MAX_SPARSE as u128 + 1 {
            assert!(w.accept(2 * n, now));
        }
        assert!(w.received.len() <= MAX_SPARSE);
        assert!(!w.accept(2, now));
        assert!(w.accept(u128::MAX, now));
        let after = Stamp::at(t0 + GAP_TIMEOUT, 1_060);
        assert!(!w.accept(1, after));
        assert!(!w.accept(u128::MAX, after));
    }
}
