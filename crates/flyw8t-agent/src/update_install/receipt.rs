use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Attempt {
    pub(super) id: Uuid,
    pub(super) version: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    pub(super) attempt: Uuid,
    pub(super) device: Uuid,
    pub(super) version: String,
    pub(super) pid: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CandidateProgress {
    Staged,
    Moved,
    Unknown,
}

impl CandidateProgress {
    pub(super) fn inspect(staged: bool, recorded_move: bool) -> Self {
        match (staged, recorded_move) {
            (true, _) => Self::Staged,
            (false, true) => Self::Moved,
            (false, false) => Self::Unknown,
        }
    }
}

impl Receipt {
    pub(super) fn matches(&self, attempt: &Attempt, device: Uuid, pid: u32) -> bool {
        self.attempt == attempt.id
            && self.device == device
            && self.version == attempt.version
            && pid != 0
            && self.pid == pid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pending_record_or_move_intent_alone_never_establishes_candidate_replacement() {
        assert_eq!(
            CandidateProgress::inspect(true, false),
            CandidateProgress::Staged
        );
        assert_eq!(
            CandidateProgress::inspect(true, true),
            CandidateProgress::Staged
        );
        assert_eq!(
            CandidateProgress::inspect(false, false),
            CandidateProgress::Unknown
        );
        assert_eq!(
            CandidateProgress::inspect(false, true),
            CandidateProgress::Moved
        );
    }

    #[test]
    fn reconnect_must_match_the_attempt_device_version_and_service_process() {
        let attempt = Attempt {
            id: Uuid::new_v4(),
            version: "0.3.1".into(),
        };
        let device = Uuid::new_v4();
        let mut receipt = Receipt {
            attempt: attempt.id,
            device,
            version: attempt.version.clone(),
            pid: 42,
        };
        assert!(receipt.matches(&attempt, device, 42));
        assert!(!receipt.matches(&attempt, device, 43));
        assert!(!receipt.matches(&attempt, device, 0));
        assert!(!receipt.matches(&attempt, Uuid::new_v4(), 42));
        receipt.attempt = Uuid::new_v4();
        assert!(!receipt.matches(&attempt, device, 42));
        receipt.attempt = attempt.id;
        receipt.version = "0.3.0".into();
        assert!(!receipt.matches(&attempt, device, 42));
    }
}
