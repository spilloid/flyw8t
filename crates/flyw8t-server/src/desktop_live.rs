//! Browser relay for an enrolled physical console. The authenticated gateway owns
//! the route. A browser can neither supply an endpoint grant nor report its outcome.
use crate::auth::Principal;
use crate::desktop_admission::{recheck, Request};
use crate::desktop_audit::{self, AttemptKey, ResultOfObservation};
use crate::{desktop_receipts, Shared};
use axum::extract::ws::{Message, WebSocket};
use base64::{engine::general_purpose::STANDARD, Engine};
use flyw8t_domain::desktop::{Attempt, ConsentFailure, Endpoint, Event, State};
use flyw8t_protocol::desktop::{
    Binding, Capability, ConsentGrant, ConsentMode, DesktopEvent, DesktopInput, EndReason,
    PhysicalDesktop, Technician, CAP_DESKTOP_PROMPT_OUTCOME, MAX_DESKTOP_FRAME,
};
use flyw8t_protocol::ServerMsg;
use serde_json::json;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::{mpsc, watch};
use tokio::time::{timeout, Instant, MissedTickBehavior};
use uuid::Uuid;

const IO: Duration = Duration::from_secs(2);
const START: Duration = Duration::from_secs(60);
const ACTIVE: Duration = Duration::from_secs(300);
// Independent of the viewer timeout. A suspended tab cannot enforce the lease.
const FRAME_GAP: Duration = Duration::from_secs(10);

async fn send(ws: &mut WebSocket, message: Message) -> bool {
    matches!(timeout(IO, ws.send(message)).await, Ok(Ok(())))
}
pub(crate) async fn ended(ws: &mut WebSocket, reason: &str) {
    send(
        ws,
        Message::Text(json!({"type":"ended","reason":reason}).to_string().into()),
    )
    .await;
    send(ws, Message::Close(None)).await;
}

struct Live {
    state: Shared,
    viewer: Principal,
    request: Request,
    binding: Binding,
    start: Instant,
    stop_sent: bool,
}
impl Drop for Live {
    fn drop(&mut self) {
        if !self.stop_sent {
            self.input(DesktopInput::Stop);
        }
    }
}

pub(crate) async fn run(
    mut ws: WebSocket,
    state: Shared,
    viewer: Principal,
    r: Request,
    ticket: Uuid,
) {
    let now = OffsetDateTime::now_utc();
    let binding = Binding {
        attempt_id: Uuid::new_v4(),
        technician: Technician {
            user_id: viewer.user_id,
            browser_session_id: r.session,
        },
        desktop: r.desktop,
        desktop_incarnation: r.target,
        capability: if r.control {
            Capability::ControlInput
        } else {
            Capability::ViewScreen
        },
        // The peer for this relay is the authenticated browser which spent this ticket.
        peer_sha256: crate::auth::digest(&ticket.to_string())
            .try_into()
            .expect("SHA-256"),
    };
    let attempt = Attempt {
        endpoint: Endpoint {
            organization_id: r.organization,
            device_id: r.device,
            connection_id: r.connection,
        },
        binding,
        start_before: now + START,
    };
    let mut policy = r.policy.applied();
    policy.mode = r.consent;
    let grant = ConsentGrant {
        organization_id: r.organization,
        device_id: r.device,
        binding,
        policy,
        start_before: attempt.start_before,
        active_until: now + ACTIVE,
    };
    let mut live = Live {
        state,
        viewer,
        request: r,
        binding,
        start: Instant::now(),
        stop_sent: false,
    };
    let Ok(Ok(mut evidence)) = timeout(
        IO,
        desktop_receipts::reserve_live(&live.state, attempt, &live.viewer),
    )
    .await
    else {
        ended(&mut ws, "unavailable").await;
        return;
    };
    let Some(mut rx) = live
        .state
        .registry
        .desktop_stream(r.device, r.connection, binding)
    else {
        ended(&mut ws, "unavailable").await;
        return;
    };
    if let Err(reason) = recheck(&live.state, &live.viewer, r, true).await {
        ended(&mut ws, reason).await;
        return;
    }
    let Ok(signature) = live
        .state
        .config
        .desktop_signer
        .as_ref()
        .filter(|s| s.applies_to(grant.device_id))
        .map(|key| key.sign(&grant, &live.viewer.email))
        .transpose()
    else {
        ended(&mut ws, "unavailable").await;
        return;
    };
    if r.desktop == PhysicalDesktop::SignIn && signature.is_none() {
        ended(&mut ws, "unavailable").await;
        return;
    }
    let open = ServerMsg::DesktopOpen {
        signature,
        grant: Box::new(grant),
        technician: live.viewer.email.clone(),
    };
    if !live.state.registry.send_on(r.device, r.connection, open) {
        ended(&mut ws, "unavailable").await;
        return;
    }
    let reason = live.relay(&mut ws, &mut rx, &mut evidence).await;
    // An endpoint can acknowledge our Stop as Revoked even after a transport
    // failure. Keep the relay outcome separate from that cleanup receipt.
    live.stop_sent = live.input(DesktopInput::Stop);
    tracing::info!(
        attempt_id = %binding.attempt_id,
        reason,
        elapsed_ms = live.start.elapsed().as_millis() as u64,
        "desktop relay ended"
    );
    ended(&mut ws, reason).await;
    // A Stop request is not evidence of endpoint cleanup. Leave unknown outcomes
    // to the durable observer if the device never acknowledges the stop.
    if matches!(*evidence.borrow(), State::Started | State::Stopping) {
        let _ = timeout(
            Duration::from_secs(5),
            evidence.wait_for(|s| matches!(s, State::Ended(_) | State::OutcomeUnknown)),
        )
        .await;
    }
}

impl Live {
    fn input(&self, input: DesktopInput) -> bool {
        self.state.registry.send_on(
            self.request.device,
            self.request.connection,
            ServerMsg::DesktopInput {
                binding: self.binding,
                input,
            },
        )
    }
    // Only the registry's stream for this authenticated agent and exact grant
    // can reach this method. Neither browser messages nor relay timers qualify.
    async fn consent_failed(&self, reason: ConsentFailure) -> &'static str {
        let r = self.request;
        if r.consent != ConsentMode::AskFirst
            || !self.state.registry.has_capability(
                r.device,
                r.connection,
                CAP_DESKTOP_PROMPT_OUTCOME,
            )
        {
            return "unavailable";
        }
        if let Err(reason) = recheck(&self.state, &self.viewer, r, false).await {
            return reason;
        }
        let key = AttemptKey {
            organization_id: r.organization,
            device_id: r.device,
            attempt_id: self.binding.attempt_id,
        };
        let event = Event::ConsentFailed {
            from: Endpoint {
                organization_id: r.organization,
                device_id: r.device,
                connection_id: r.connection,
            },
            binding: self.binding,
            reason,
        };
        let record = desktop_audit::observe(&self.state, key, event, Some(&self.viewer));
        match timeout(IO, record).await {
            Ok(Ok(ResultOfObservation::Applied(State::ConsentFailed(confirmed)))) => {
                // Release this attempt before the browser can reconnect. The
                // observer's cleanup also checks the attempt ID, so it cannot
                // remove a replacement route or rewrite the terminal decision.
                self.state.registry.remove_desktop(r.device, key.attempt_id);
                match confirmed {
                    ConsentFailure::Declined => "denied",
                    ConsentFailure::TimedOut => "timeout",
                }
            }
            _ => "start_unconfirmed",
        }
    }

    async fn relay(
        &self,
        ws: &mut WebSocket,
        rx: &mut mpsc::Receiver<DesktopEvent>,
        proof: &mut watch::Receiver<State>,
    ) -> &'static str {
        let approval = self.request.consent == ConsentMode::AskFirst;
        let waiting = json!({"type":"waiting","approval":approval});
        if !send(ws, Message::Text(waiting.to_string().into())).await {
            return "closed";
        }
        let mut tick = tokio::time::interval(Duration::from_millis(750));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let r = self.request;
        let mut frame_deadline = None;
        loop {
            if self.state.registry.current_conn(r.device) != Some(r.connection) {
                return "transport_lost";
            }
            let observed = *proof.borrow_and_update();
            match observed {
                State::Ended(EndReason::LocalStop) => return "local_stop",
                State::Ended(EndReason::DesktopChanged) => return "session_changed",
                State::Ended(EndReason::TransportLost) => return "transport_lost",
                State::Ended(EndReason::WorkerExited) => return "worker_exited",
                State::Ended(EndReason::Revoked) => return "endpoint_stopped",
                State::Stopping | State::OutcomeUnknown => return "unavailable",
                _ => {}
            }
            let ready = frame_deadline.is_some();
            let deadline = frame_deadline.unwrap_or(self.start + START);
            if self.start.elapsed() >= ACTIVE {
                return "reauthenticate";
            }
            if Instant::now() >= deadline {
                return if ready {
                    "media_stalled"
                } else {
                    "start_unconfirmed"
                };
            }
            // Keep browser Stop and input eligible even with a full video queue.
            tokio::select! {
                _ = tokio::time::sleep_until(self.start + ACTIVE) => return "reauthenticate",
                _ = tokio::time::sleep_until(deadline) => continue,
                changed = proof.changed() => {
                    if changed.is_err() { return "unavailable" }
                }
                _ = tick.tick() => {
                    if let Err(reason) = recheck(&self.state, &self.viewer, r, false).await {
                        return reason
                    }
                    if Instant::now() >= deadline || self.start.elapsed() >= ACTIVE { continue }
                    let renew = ServerMsg::DesktopKeepAlive { binding: self.binding };
                    if !self.state.registry.send_on(r.device, r.connection, renew) {
                        return "unavailable"
                    }
                }
                event = rx.recv() => {
                    // A confirmed end closes the frame queue too. Preserve the
                    // receipt even when both futures become ready together.
                    if matches!(*proof.borrow(), State::Ended(_) | State::OutcomeUnknown) { continue }
                    let failure = match event {
                        Some(DesktopEvent::Declined) => Some(ConsentFailure::Declined),
                        Some(DesktopEvent::Timeout) => Some(ConsentFailure::TimedOut),
                        _ => None,
                    };
                    if let Some(reason) = failure {
                        if ready || *proof.borrow() != State::AwaitingEndpoint {
                            return "unavailable"
                        }
                        return self.consent_failed(reason).await
                    }
                    let frame = match picture(event, proof).await {
                        Ok(bytes) => bytes,
                        Err(reason) => return reason,
                    };
                    if !ready {
                        if let Err(reason) = recheck(&self.state, &self.viewer, r, false).await {
                            return reason
                        }
                        if *proof.borrow() != State::Started || Instant::now() >= deadline { continue }
                        let response = json!({"type":"ready","control":r.control});
                        if !send(ws, Message::Text(response.to_string().into())).await {
                            return "closed"
                        }
                    }
                    if *proof.borrow() != State::Started { return "access_revoked" }
                    if self.start.elapsed() >= ACTIVE { return "reauthenticate" }
                    if Instant::now() >= deadline { continue }
                    if !send(ws, Message::Binary(frame.into())).await { return "closed" }
                    // A slow socket write must not renew an already expired lease.
                    let sent = Instant::now();
                    if sent < deadline && *proof.borrow() == State::Started {
                        frame_deadline = Some(sent + FRAME_GAP);
                    }
                }
                msg = ws.recv() => {
                    let text = match msg {
                        Some(Ok(Message::Text(text))) => text,
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                        _ => return "closed",
                    };
                    let Ok(input) = serde_json::from_str::<DesktopInput>(&text) else { return "closed" };
                    if matches!(input, DesktopInput::Stop) { return "closed" }
                    if !ready || !r.control || *proof.borrow() != State::Started {
                        return "access_revoked"
                    }
                    if Instant::now() >= deadline || self.start.elapsed() >= ACTIVE { continue }
                    if !self.input(input) { return "unavailable" }
                }
            }
        }
    }
}

async fn picture(
    event: Option<DesktopEvent>,
    proof: &mut watch::Receiver<State>,
) -> Result<Vec<u8>, &'static str> {
    let annex_b = match event {
        Some(DesktopEvent::Frame { annex_b }) => annex_b,
        _ => return Err("unavailable"),
    };
    // The endpoint writes the first picture before reporting that it was sent.
    // Do not forward it before the matching durable receipt.
    if *proof.borrow() == State::AwaitingEndpoint
        && !matches!(timeout(IO, proof.changed()).await, Ok(Ok(())))
    {
        return Err("unavailable");
    }
    if *proof.borrow() != State::Started || annex_b.len() > MAX_DESKTOP_FRAME.div_ceil(3) * 4 {
        return Err("unavailable");
    }
    let frame = STANDARD.decode(annex_b).map_err(|_| "unavailable")?;
    if frame.len() > MAX_DESKTOP_FRAME
        || frame.len() < 5
        || !(frame.starts_with(&[0, 0, 1]) || frame.starts_with(&[0, 0, 0, 1]))
    {
        return Err("unavailable");
    }
    Ok(frame)
}
