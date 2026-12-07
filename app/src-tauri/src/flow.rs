//! Frame backpressure between a session's pump and its window.
//!
//! `Channel::send` never blocks: a frame message waits in the Rust heap until the window's script
//! fetches it. So the pump counts the frame bytes it sent and the window reports the bytes it
//! painted (`frames_painted`). While too much is outstanding the pump stops taking events from
//! the session; the session's bounded event channel then fills and the backend stops reading
//! from the server.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use tokio::sync::Notify;

/// Pause above this many unpainted frame bytes...
pub(crate) const HIGH_WATER: u64 = 16 * 1024 * 1024;
/// ...and resume once the window is back down to this many.
pub(crate) const LOW_WATER: u64 = 8 * 1024 * 1024;
/// While paused, a window that reports nothing painted for this long is taken to be gone.
pub(crate) const ACK_TIMEOUT: Duration = Duration::from_secs(30);

/// Frame bytes sent to the window and not yet painted, with high/low water hysteresis.
#[derive(Debug)]
pub(crate) struct InFlight {
    bytes: u64,
    high: u64,
    low: u64,
    paused: bool,
}

impl InFlight {
    pub(crate) fn new(high: u64, low: u64) -> Self {
        Self { bytes: 0, high, low: low.min(high), paused: false }
    }

    pub(crate) fn add(&mut self, bytes: u64) {
        self.bytes = self.bytes.saturating_add(bytes);
    }

    /// The window painted `bytes`. A wrong or oversized count cannot underflow.
    pub(crate) fn ack(&mut self, bytes: u64) {
        self.bytes = self.bytes.saturating_sub(bytes);
    }

    pub(crate) fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Whether to wait before taking more frames: from above the high mark until back at or
    /// below the low mark.
    pub(crate) fn should_wait(&mut self) -> bool {
        if self.bytes > self.high {
            self.paused = true;
        } else if self.bytes <= self.low {
            self.paused = false;
        }
        self.paused
    }
}

/// How waiting for the window ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Wait {
    /// Below the low mark: go on.
    Ready,
    /// The session is being closed; stop forwarding frames.
    Closing,
    /// No paint report for the whole timeout.
    Stalled,
}

/// One session's flow state, shared by its pump and the `frames_painted` / `disconnect` commands.
#[derive(Debug)]
pub(crate) struct FrameFlow {
    in_flight: Mutex<InFlight>,
    /// Woken by every paint report and by close. One waiter (the pump), so `notify_one`'s stored
    /// permit means a report between the check and the wait is never missed.
    wake: Notify,
    closing: AtomicBool,
}

impl Default for FrameFlow {
    fn default() -> Self {
        Self::new(HIGH_WATER, LOW_WATER)
    }
}

impl FrameFlow {
    pub(crate) fn new(high: u64, low: u64) -> Self {
        Self { in_flight: Mutex::new(InFlight::new(high, low)), wake: Notify::new(), closing: AtomicBool::new(false) }
    }

    fn in_flight(&self) -> std::sync::MutexGuard<'_, InFlight> {
        self.in_flight.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn sent(&self, bytes: u64) {
        self.in_flight().add(bytes);
    }

    pub(crate) fn painted(&self, bytes: u64) {
        self.in_flight().ack(bytes);
        self.wake.notify_one();
    }

    pub(crate) fn outstanding(&self) -> u64 {
        self.in_flight().bytes()
    }

    pub(crate) fn must_wait(&self) -> bool {
        self.in_flight().should_wait()
    }

    /// The session is ending: frames are no longer forwarded or counted, and a waiting pump
    /// stops waiting.
    pub(crate) fn close(&self) {
        self.closing.store(true, Ordering::SeqCst);
        self.wake.notify_one();
    }

    pub(crate) fn is_closing(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }

    /// Wait until the window is back below the low mark. Every paint report restarts the
    /// `timeout`.
    pub(crate) async fn wait_until_caught_up(&self, timeout: Duration) -> Wait {
        loop {
            if self.is_closing() {
                return Wait::Closing;
            }
            if !self.must_wait() {
                return Wait::Ready;
            }
            if tokio::time::timeout(timeout, self.wake.notified()).await.is_err() {
                return Wait::Stalled;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn pauses_above_high_and_resumes_at_low() {
        let mut f = InFlight::new(100, 50);
        f.add(100);
        assert!(!f.should_wait(), "at the high mark is still fine");
        f.add(1);
        assert!(f.should_wait());
        f.ack(30);
        assert_eq!(f.bytes(), 71);
        assert!(f.should_wait(), "between the marks: still paused");
        f.ack(21);
        assert!(!f.should_wait(), "at the low mark: resume");
        f.add(40);
        assert_eq!(f.bytes(), 90);
        assert!(!f.should_wait(), "between the marks after resuming: keep going");
    }

    #[test]
    fn oversized_acks_cannot_underflow() {
        let mut f = InFlight::new(100, 50);
        f.add(10);
        f.ack(u64::MAX);
        assert_eq!(f.bytes(), 0);
        f.add(u64::MAX);
        f.add(5);
        assert_eq!(f.bytes(), u64::MAX);
    }

    #[test]
    fn default_marks() {
        let flow = FrameFlow::default();
        flow.sent(HIGH_WATER + 1);
        assert!(flow.must_wait());
        flow.painted(HIGH_WATER + 1 - LOW_WATER);
        assert_eq!(flow.outstanding(), LOW_WATER);
        assert!(!flow.must_wait());
    }

    #[tokio::test]
    async fn ready_without_waiting_when_below_high() {
        let flow = FrameFlow::new(100, 50);
        flow.sent(100);
        assert_eq!(flow.wait_until_caught_up(Duration::from_secs(30)).await, Wait::Ready);
    }

    #[tokio::test(start_paused = true)]
    async fn stalls_when_the_window_never_reports() {
        let flow = FrameFlow::new(100, 50);
        flow.sent(101);
        let started = tokio::time::Instant::now();
        assert_eq!(flow.wait_until_caught_up(ACK_TIMEOUT).await, Wait::Stalled);
        assert_eq!(started.elapsed(), ACK_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn each_report_restarts_the_timeout() {
        let flow = Arc::new(FrameFlow::new(100, 50));
        flow.sent(200);
        let window = flow.clone();
        tokio::spawn(async move {
            // Slow but alive: a little every 20 s, well past one 30 s timeout in total.
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_secs(20)).await;
                window.painted(40);
            }
        });
        let started = tokio::time::Instant::now();
        assert_eq!(flow.wait_until_caught_up(ACK_TIMEOUT).await, Wait::Ready);
        assert_eq!(started.elapsed(), Duration::from_secs(80));
        assert_eq!(flow.outstanding(), 40);
    }

    #[tokio::test(start_paused = true)]
    async fn close_ends_the_wait() {
        let flow = Arc::new(FrameFlow::new(100, 50));
        flow.sent(200);
        let ui = flow.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            ui.close();
        });
        assert_eq!(flow.wait_until_caught_up(ACK_TIMEOUT).await, Wait::Closing);
        assert!(flow.is_closing());
    }
}
