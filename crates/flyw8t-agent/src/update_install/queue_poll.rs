use std::time::{Duration, Instant};

const MINIMUM_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct Poll {
    next: Option<Instant>,
    active: bool,
}

impl Poll {
    pub const fn new() -> Self {
        Self {
            next: None,
            active: false,
        }
    }

    pub fn start(&mut self, now: Instant) -> bool {
        if self.active || self.next.is_some_and(|next| now < next) {
            return false;
        }
        self.active = true;
        self.next = Some(now + MINIMUM_INTERVAL);
        true
    }

    pub fn finish(&mut self) {
        self.active = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnects_cannot_start_concurrent_or_unbounded_update_checks() {
        let mut poll = Poll::new();
        let now = Instant::now();
        assert!(poll.start(now));
        assert!(!poll.start(now));
        assert!(!poll.start(now + MINIMUM_INTERVAL));
        poll.finish();
        assert!(!poll.start(now + Duration::from_secs(5)));
        assert!(poll.start(now + MINIMUM_INTERVAL));
    }
}
