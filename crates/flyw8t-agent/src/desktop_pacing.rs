//! Adapt at the capture boundary. Dropping an encoded reference picture would
//! invalidate subsequent deltas. Never build a queue of overdue captures.
use std::time::Duration;

const IDLE: Duration = Duration::from_millis(125);
const FAST: Duration = Duration::from_micros(41_667);
const SLOW: Duration = Duration::from_millis(250);
const INTERACTIVE: Duration = Duration::from_secs(2);

pub(crate) struct Pacer {
    active_until: Duration,
    interval: Duration,
    next: Duration,
}

impl Default for Pacer {
    fn default() -> Self {
        Self {
            active_until: Duration::ZERO,
            interval: FAST,
            next: Duration::ZERO,
        }
    }
}

impl Pacer {
    pub(crate) fn input(&mut self, now: Duration) {
        self.active_until = now + INTERACTIVE;
        self.next = self.next.min(now + self.interval);
    }
    pub(crate) fn wait(&self, now: Duration) -> Duration {
        self.next.saturating_sub(now)
    }
    pub(crate) fn congested(&mut self, now: Duration) {
        self.interval = (self.interval * 2).min(SLOW);
        self.next = now + self.interval;
    }
    pub(crate) fn captured(&mut self, start: Duration, end: Duration) {
        let cost = end.saturating_sub(start);
        let floor = if end < self.active_until { FAST } else { IDLE };
        self.interval = self
            .interval
            .saturating_sub(Duration::from_millis(5))
            .max(cost + cost / 3)
            .clamp(FAST, SLOW);
        self.next = (start + self.interval.max(floor)).max(end + Duration::from_millis(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_idle_and_congestion_have_bounded_cost() {
        let mut pace = Pacer::default();
        let mut now = Duration::ZERO;
        let mut count = 0;
        while now < Duration::from_secs(1) {
            pace.input(now);
            pace.captured(now, now + Duration::from_millis(10));
            now += pace.wait(now);
            count += 1;
        }
        assert_eq!(count, 24);
        pace.congested(now);
        assert!(pace.wait(now) >= FAST * 2);
        for _ in 0..20 {
            pace.congested(now);
        }
        assert_eq!(pace.wait(now), SLOW);
        now += Duration::from_secs(3);
        assert!(pace.wait(now).is_zero());
        for _ in 0..50 {
            pace.captured(now, now + Duration::from_millis(5));
            assert!(pace.wait(now) >= IDLE);
            now += pace.wait(now);
        }
        pace.input(now);
        assert_eq!(pace.wait(now - IDLE), IDLE);
    }

    #[test]
    fn slow_encoding_leaves_a_turn_for_input_and_never_catches_up() {
        let mut pace = Pacer::default();
        pace.input(Duration::ZERO);
        let end = Duration::from_millis(390);
        pace.captured(Duration::ZERO, end);
        assert_eq!(pace.wait(end), Duration::from_millis(1));
        pace.captured(end, end + Duration::from_millis(60));
        assert!(pace.wait(end) >= Duration::from_millis(80));
    }
}
