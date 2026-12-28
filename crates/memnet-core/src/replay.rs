//! 64-packet sliding anti-replay window with strict check-before-commit discipline.

/// 64-packet sliding anti-replay window with separate `check` and `commit`
/// steps so invalid or unauthenticated frames cannot advance the window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplayWindow64 {
    initialized: bool,
    highest_seq: u64,
    bitmap: u64,
}

impl ReplayWindow64 {
    /// Create a fresh empty anti-replay window.
    #[must_use]
    pub const fn new() -> Self {
        Self { initialized: false, highest_seq: 0, bitmap: 0 }
    }

    /// Highest accepted sequence number (or `0` before initialization).
    #[must_use]
    pub const fn highest_seq(&self) -> u64 {
        self.highest_seq
    }

    /// Check whether `seq` is fresh (not a duplicate and not older than the 64-packet window).
    #[must_use]
    pub const fn check(&self, seq: u64) -> bool {
        if !self.initialized {
            return true;
        }
        if seq > self.highest_seq {
            return true;
        }
        let delta = self.highest_seq - seq;
        if delta >= 64 {
            return false;
        }
        ((self.bitmap >> delta) & 1) == 0
    }

    /// Commit an already-verified `seq` into the 64-packet sliding window.
    pub fn commit(&mut self, seq: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.bitmap = 1;
            return;
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest_seq = seq;
        } else {
            let delta = self.highest_seq - seq;
            if delta < 64 {
                self.bitmap |= 1u64 << delta;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliding_window_accepts_out_of_order_and_rejects_replays() {
        let mut w = ReplayWindow64::new();
        assert!(w.check(0));
        w.commit(0);
        assert!(!w.check(0));

        assert!(w.check(10));
        w.commit(10);
        assert!(w.check(5));
        w.commit(5);
        assert!(!w.check(5));

        assert!(w.check(100));
        w.commit(100);
        assert!(!w.check(36)); // delta == 64 -> expired
        assert!(w.check(37)); // delta == 63 -> still inside window
        w.commit(37);
        assert!(!w.check(37));
    }
}
