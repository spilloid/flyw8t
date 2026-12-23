//! Send evidence from a local provider over exactly one enrolled connection.
//! Nothing here starts a worker, consents to capture or enables input.

use anyhow::{ensure, Result};
use flyw8t_protocol::desktop::{Binding, EndReason, EndpointReport};
use tokio::sync::mpsc;

type Receipt = (Binding, EndpointReport);

/// Created after handshake and inventory. The sender becomes unusable when
/// that socket closes. Never put desktop evidence into the durable job queue.
pub struct Reporter(mpsc::Sender<Receipt>);

pub struct Started {
    binding: Binding,
    sender: mpsc::Sender<Receipt>,
}

pub(crate) fn channel() -> (Reporter, mpsc::Receiver<Receipt>) {
    let (tx, rx) = mpsc::channel(2);
    (Reporter(tx), rx)
}

impl Reporter {
    /// Call after the first successful media write to the verified transport.
    /// Queue admission is local. Only the server can confirm durable delivery.
    pub fn first_frame_sent(&self, binding: Binding, observed_peer: [u8; 32]) -> Result<Started> {
        ensure!(
            binding.peer_sha256 == observed_peer,
            "desktop viewer changed before the first frame"
        );
        self.0
            .try_send((binding, EndpointReport::FirstFrameSent))
            .map_err(|_| anyhow::anyhow!("desktop receipt channel unavailable"))?;
        Ok(Started {
            binding,
            sender: self.0.clone(),
        })
    }
}

impl Started {
    /// Consume the original binding once, after observed worker cleanup.
    /// Dropping this handle alone cannot establish that cleanup happened.
    pub fn ended(self, reason: EndReason) -> Result<()> {
        self.sender
            .try_send((self.binding, EndpointReport::Ended(reason)))
            .map_err(|_| anyhow::anyhow!("desktop receipt channel unavailable"))
    }
}

#[cfg(test)]
mod tests {
    use super::{channel, Binding, EndReason, EndpointReport};
    use flyw8t_protocol::desktop::{Capability, PhysicalDesktop, Technician};
    use tokio::sync::mpsc::error::TryRecvError;
    use uuid::Uuid;

    fn binding(attempt_id: u128) -> Binding {
        Binding {
            attempt_id: Uuid::from_u128(attempt_id),
            technician: Technician {
                user_id: Uuid::from_u128(10),
                browser_session_id: Uuid::from_u128(11),
            },
            desktop: PhysicalDesktop::SignedIn,
            desktop_incarnation: Uuid::from_u128(12),
            capability: Capability::ViewScreen,
            peer_sha256: [1; 32],
        }
    }

    #[test]
    fn reports_first_frame_then_end_with_the_same_binding() {
        let (reporter, mut receipts) = channel();
        let binding = binding(1);
        let started = reporter
            .first_frame_sent(binding, binding.peer_sha256)
            .unwrap();
        started.ended(EndReason::LocalStop).unwrap();

        assert_eq!(
            receipts.try_recv(),
            Ok((binding, EndpointReport::FirstFrameSent))
        );
        assert_eq!(
            receipts.try_recv(),
            Ok((binding, EndpointReport::Ended(EndReason::LocalStop)))
        );
        assert_eq!(receipts.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn rejects_a_different_peer_without_queueing_a_receipt() {
        let (reporter, mut receipts) = channel();

        assert!(reporter.first_frame_sent(binding(1), [2; 32]).is_err());
        assert_eq!(receipts.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn closed_connection_does_not_replay_to_its_replacement() {
        let (reporter, receipts) = channel();
        let original = binding(1);
        let started = reporter
            .first_frame_sent(original, original.peer_sha256)
            .unwrap();
        drop(receipts);

        let (replacement, mut receipts) = channel();
        assert!(reporter
            .first_frame_sent(original, original.peer_sha256)
            .is_err());
        assert!(started.ended(EndReason::TransportLost).is_err());
        assert_eq!(receipts.try_recv(), Err(TryRecvError::Empty));

        let current = binding(2);
        let _started = replacement
            .first_frame_sent(current, current.peer_sha256)
            .unwrap();
        assert_eq!(
            receipts.try_recv(),
            Ok((current, EndpointReport::FirstFrameSent))
        );
        assert_eq!(receipts.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn full_queue_rejects_reports_without_fabricating_an_end() {
        let (reporter, mut receipts) = channel();
        let first = binding(1);
        let second = binding(2);
        let first_started = reporter.first_frame_sent(first, first.peer_sha256).unwrap();
        let second_started = reporter
            .first_frame_sent(second, second.peer_sha256)
            .unwrap();

        assert!(first_started.ended(EndReason::LocalStop).is_err());
        let third = binding(3);
        assert!(reporter.first_frame_sent(third, third.peer_sha256).is_err());
        assert_eq!(
            receipts.try_recv(),
            Ok((first, EndpointReport::FirstFrameSent))
        );
        assert_eq!(
            receipts.try_recv(),
            Ok((second, EndpointReport::FirstFrameSent))
        );
        drop(second_started);
        assert_eq!(receipts.try_recv(), Err(TryRecvError::Empty));
    }
}
