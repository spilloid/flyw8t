//! Native WebRTC media after both support grants and local security code confirmation.

use super::{Consent, Outcome, ServerMsg};
use anyhow::{bail, ensure, Context, Result};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
#[cfg(all(windows, feature = "native-window-media"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::{Error, Message};
use uuid::Uuid;
use webrtc::api::media_engine::{MediaEngine, MIME_TYPE_H264};
use webrtc::api::setting_engine::SettingEngine;
use webrtc::api::APIBuilder;
use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
use webrtc::media::Sample;
use webrtc::peer_connection::certificate::RTCCertificate;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::sdp::sdp_type::RTCSdpType;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::rtp_transceiver::rtp_codec::{
    RTCRtpCodecCapability, RTCRtpCodecParameters, RTPCodecType,
};
use webrtc::rtp_transceiver::rtp_transceiver_direction::RTCRtpTransceiverDirection;
use webrtc::rtp_transceiver::RTCRtpTransceiverInit;
use webrtc::track::track_local::track_local_static_sample::TrackLocalStaticSample;

const MAX_CANDIDATES: usize = 64;
const FRAME_INTERVAL: Duration = Duration::from_millis(125);

/// A known H.264 keyframe from a local fixture and the fixture participant's code check.
pub struct SyntheticVideo {
    pub keyframe: Vec<u8>,
    pub shown_code: oneshot::Sender<String>,
    pub confirmed: oneshot::Receiver<bool>,
    /// Actual DTLS viewer fingerprint after a successful first sample write.
    pub first_frame: oneshot::Sender<[u8; 32]>,
}

/// The window binding and UI belong to the native helper process.
#[cfg(all(windows, feature = "native-window-media"))]
pub trait WindowVideo: Consent {
    /// Ask the participant to compare this code, then verify the original window is in front.
    fn confirm_code(&self, code: &str) -> bool;
    /// Start capture only after the code is confirmed. Dropping the receiver stops the source.
    /// Set `stopped` immediately when the participant uses the local Stop control.
    fn start(&self, stopped: Arc<AtomicBool>) -> Result<mpsc::Receiver<Result<Vec<u8>>>>;
}

pub(super) enum Video {
    Synthetic {
        keyframe: Vec<u8>,
        shown_code: Option<oneshot::Sender<String>>,
        confirmed: Option<oneshot::Receiver<bool>>,
        first_frame: Option<oneshot::Sender<[u8; 32]>>,
    },
    #[cfg(all(windows, feature = "native-window-media"))]
    Window(Arc<dyn WindowVideo>),
}

impl Video {
    pub(super) fn synthetic(video: SyntheticVideo) -> Self {
        Self::Synthetic {
            keyframe: video.keyframe,
            shown_code: Some(video.shown_code),
            confirmed: Some(video.confirmed),
            first_frame: Some(video.first_frame),
        }
    }

    // Opening a local security-code dialog temporarily takes focus. Media remains disabled
    // during the whole prompt and the native dialog verifies the pinned window on return.
    fn owns_confirmation_dialog(&self) -> bool {
        match self {
            Self::Synthetic { .. } => false,
            #[cfg(all(windows, feature = "native-window-media"))]
            Self::Window(_) => true,
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum Signal {
    Commit { commit: String },
    Answer { sdp: Box<RTCSessionDescription> },
    Candidate { candidate: RTCIceCandidateInit },
}

pub(super) async fn follow<S, T>(
    incoming: &mut S,
    tx: &mut T,
    consent: &dyn Consent,
    session: Uuid,
    video: Video,
) -> Result<Outcome>
where
    S: Stream<Item = ServerMsg> + Unpin,
    T: Sink<Message, Error = Error> + Unpin,
{
    let loopback = match &video {
        Video::Synthetic { keyframe, .. } => {
            ensure!(
                !keyframe.is_empty() && keyframe.len() <= 64 * 1024,
                "invalid fixture frame"
            );
            true
        }
        #[cfg(all(windows, feature = "native-window-media"))]
        Video::Window(_) => false,
    };
    let setup = tokio::time::sleep(Duration::from_secs(25));
    tokio::pin!(setup);
    let mut ticks = tokio::time::interval(FRAME_INTERVAL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let commitment = loop {
        tokio::select! {
            biased;
            _ = ticks.tick() => {
                if !consent.control_context_current() { return Ok(Outcome::ControlContextEnded); }
            }
            _ = &mut setup => bail!("technician certificate commitment timed out"),
            message = incoming.next() => match message {
                Some(ServerMsg::Signal { data: Signal::Commit { commit } }) => {
                    ensure!(is_fingerprint(&commit), "invalid technician certificate commitment");
                    break commit;
                }
                Some(ServerMsg::Ended { state, label }) => return Ok(Outcome::Ended { state, label }),
                None => return Ok(Outcome::Lost),
                _ => {}
            }
        }
    };

    // Exactly one send-only video track, with no audio and no data channel.
    let capability = RTCRtpCodecCapability {
        mime_type: MIME_TYPE_H264.into(),
        clock_rate: 90_000,
        sdp_fmtp_line: "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f"
            .into(),
        ..Default::default()
    };
    let mut media = MediaEngine::default();
    media.register_codec(
        RTCRtpCodecParameters {
            capability: capability.clone(),
            payload_type: 102,
            ..Default::default()
        },
        RTPCodecType::Video,
    )?;
    let mut settings = SettingEngine::default();
    if loopback {
        settings.set_include_loopback_candidate(true);
        settings.set_ip_filter(Box::new(|ip| ip.is_loopback()));
    }
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let certificate = RTCCertificate::from_key_pair(key)?;
    let local = certificate
        .get_fingerprints()
        .into_iter()
        .find(|fingerprint| fingerprint.algorithm == "sha-256")
        .context("no SHA-256 DTLS fingerprint")?
        .value
        .replace(':', "")
        .to_ascii_lowercase();
    let peer = APIBuilder::new()
        .with_media_engine(media)
        .with_setting_engine(settings)
        .build()
        .new_peer_connection(RTCConfiguration {
            certificates: vec![certificate],
            ..Default::default()
        })
        .await?;
    let result = async {
        let track = Arc::new(TrackLocalStaticSample::new(capability, "screen".into(), "flyw8t".into()));
        let transceiver = peer.add_transceiver_from_track(track.clone(), Some(RTCRtpTransceiverInit {
            direction: RTCRtpTransceiverDirection::Sendonly,
            send_encodings: Vec::new(),
        })).await?;
        let sender = transceiver.sender().await;
        let transport = sender.transport();
        let (candidates, mut gathered) = mpsc::channel(MAX_CANDIDATES);
        peer.on_ice_candidate(Box::new(move |candidate| {
            if let Some(mut candidate) = candidate.and_then(|candidate| candidate.to_json().ok()) {
                // webrtc-rs reports an empty MID. Browser ICE uses the only m-line's index.
                candidate.sdp_mid = None;
                let _ = candidates.try_send(candidate);
            }
            Box::pin(async {})
        }));
        let offer = peer.create_offer(None).await?;
        peer.set_local_description(offer).await?;
        send(tx, json!({"type": "signal", "data": {"sdp": peer.local_description().await.context("missing native offer")?}})).await?;

        let mut code_shown = false;
        let mut confirmation: Option<oneshot::Receiver<bool>> = None;
        let mut video = video;
        #[cfg(all(windows, feature = "native-window-media"))]
        let mut frames = None;
        #[cfg(all(windows, feature = "native-window-media"))]
        let stopped = Arc::new(AtomicBool::new(false));
        let mut pending = Vec::new();
        let mut accepted_answer = false;
        let mut approved = false;
        let mut running = false;
        let mut first_sample = None;
        loop {
            #[cfg(all(windows, feature = "native-window-media"))]
            if stopped.load(Ordering::Acquire) {
                send(tx, json!({"type": "end"})).await?;
                return Ok(Outcome::StoppedLocally);
            }
            tokio::select! {
                biased;
                message = incoming.next() => match message {
                    Some(ServerMsg::Ended { state, label }) => return Ok(Outcome::Ended { state, label }),
                    None => return Ok(Outcome::Lost),
                    Some(ServerMsg::Signal { data: Signal::Answer { sdp } }) => {
                        ensure!(!accepted_answer && expected_answer(&sdp), "invalid native video answer");
                        peer.set_remote_description(*sdp).await?;
                        accepted_answer = true;
                        for candidate in pending.drain(..) {
                            peer.add_ice_candidate(candidate).await?;
                        }
                    }
                    Some(ServerMsg::Signal { data: Signal::Candidate { candidate } }) if !running => {
                        if accepted_answer {
                            peer.add_ice_candidate(candidate).await?;
                        } else {
                            ensure!(pending.len() < MAX_CANDIDATES, "too many pending ICE candidates");
                            pending.push(candidate);
                        }
                    }
                    _ => {}
                },
                _ = &mut setup, if !running => bail!("native video setup timed out"),
                confirmed = async { confirmation.as_mut().expect("code shown").await }, if code_shown && !approved => {
                    if !confirmed.unwrap_or(false) { return Ok(Outcome::Declined); }
                    if !consent.control_context_current() { return Ok(Outcome::ControlContextEnded); }
                    #[cfg(all(windows, feature = "native-window-media"))]
                    if let Video::Window(source) = &video {
                        frames = Some(source.start(stopped.clone())?);
                    }
                    approved = true;
                }
                _ = ticks.tick() => {
                    if (!code_shown || approved || !video.owns_confirmation_dialog()) && !consent.control_context_current() {
                        return Ok(Outcome::ControlContextEnded);
                    }
                    match peer.connection_state() {
                        RTCPeerConnectionState::Connected => {
                            if !code_shown {
                                let der = transport.get_remote_certificate().await;
                                ensure!(!der.is_empty(), "missing actual technician certificate");
                                let remote = hash(&der);
                                let code = verified_code(session, &commitment, &remote, &local)?;
                                match &mut video {
                                    Video::Synthetic { shown_code, confirmed, first_frame, .. } => {
                                        first_sample = Some((remote, first_frame.take().context("fixture observer missing")?));
                                        let show_code = shown_code.take().context("fixture code already shown")?;
                                        if show_code.send(code).is_err() { return Ok(Outcome::Declined); }
                                        confirmation = Some(confirmed.take().context("fixture confirmation already attached")?);
                                    }
                                    #[cfg(all(windows, feature = "native-window-media"))]
                                    Video::Window(source) => {
                                        let source = source.clone();
                                        let (answer, response) = oneshot::channel();
                                        tokio::task::spawn_blocking(move || {
                                            let _ = answer.send(source.confirm_code(&code));
                                        });
                                        confirmation = Some(response);
                                    }
                                }
                                code_shown = true;
                            }
                            if !approved { continue; }
                            let access_unit = match &video {
                                Video::Synthetic { keyframe, .. } => keyframe.clone(),
                                #[cfg(all(windows, feature = "native-window-media"))]
                                Video::Window(_) => {
                                    let receiver = frames.as_mut().context("no approved capture source")?;
                                    match receiver.try_recv() {
                                        Ok(Ok(bytes)) => bytes,
                                        Ok(Err(error)) => return Err(error),
                                        Err(mpsc::error::TryRecvError::Empty) => continue,
                                        Err(mpsc::error::TryRecvError::Disconnected) if stopped.load(Ordering::Acquire) => continue,
                                        Err(mpsc::error::TryRecvError::Disconnected) => bail!("the approved window source stopped"),
                                    }
                                }
                            };
                            #[cfg(all(windows, feature = "native-window-media"))]
                            if stopped.load(Ordering::Acquire) { continue; }
                            if !consent.control_context_current() { return Ok(Outcome::ControlContextEnded); }
                            let sample = Sample { data: access_unit.into(), duration: FRAME_INTERVAL, ..Default::default() };
                            tokio::time::timeout(FRAME_INTERVAL, track.write_sample(&sample)).await??;
                            if !running {
                                if let Some((verified_peer, notify)) = first_sample.take() {
                                    let der = transport.get_remote_certificate().await;
                                    let observed = hash(&der);
                                    ensure!(!der.is_empty() && observed == verified_peer, "viewer changed during first frame");
                                    let mut fingerprint = [0; 32];
                                    hex::decode_to_slice(observed, &mut fingerprint)?;
                                    ensure!(notify.send(fingerprint).is_ok(), "fixture observer disconnected");
                                }
                                send(tx, json!({"type": "media", "state": "connected"})).await?;
                                running = true;
                            }
                        }
                        RTCPeerConnectionState::Disconnected | RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed => {
                            bail!("the native DTLS media connection stopped");
                        }
                        _ => {}
                    }
                }
                Some(candidate) = gathered.recv() => {
                    send(tx, json!({"type": "signal", "data": {"candidate": candidate}})).await?;
                }
            }
        }
    }.await;
    let closed = tokio::time::timeout(Duration::from_secs(1), peer.close()).await;
    if loopback && result.is_ok() {
        closed.context("fixture peer did not finish closing")??;
    }
    if result.is_err() {
        let _ = send(tx, json!({"type": "media", "state": "failed"})).await;
    }
    result
}

async fn send<T: Sink<Message, Error = Error> + Unpin>(tx: &mut T, value: Value) -> Result<()> {
    tokio::time::timeout(
        Duration::from_secs(2),
        tx.send(Message::text(value.to_string())),
    )
    .await??;
    Ok(())
}

fn is_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hash(data: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, data))
}

fn verified_code(session: Uuid, commitment: &str, remote: &str, local: &str) -> Result<String> {
    let observed = hash(format!("flyw8t-sas-commit-v1|{session}|{remote}").as_bytes());
    ensure!(
        observed == commitment,
        "technician DTLS certificate did not match the commitment"
    );
    let sas = format!("flyw8t-sas-v1|{session}|{remote}|{local}");
    let digest = ring::digest::digest(&ring::digest::SHA256, sas.as_bytes());
    let number = u32::from_be_bytes(digest.as_ref()[..4].try_into()?) % 1_000_000;
    Ok(format!("{:03} {:03}", number / 1000, number % 1000))
}

fn expected_answer(sdp: &RTCSessionDescription) -> bool {
    let Some((_, video)) = sdp.sdp.split_once("\nm=video ") else {
        return false;
    };
    let mut directions = video.lines().filter(|line| {
        matches!(
            *line,
            "a=recvonly" | "a=sendonly" | "a=sendrecv" | "a=inactive"
        )
    });
    sdp.sdp_type == RTCSdpType::Answer
        && sdp
            .sdp
            .lines()
            .filter(|line| line.starts_with("m="))
            .count()
            == 1
        && video
            .split_whitespace()
            .next()
            .is_some_and(|port| port != "0")
        && directions.next() == Some("a=recvonly")
        && directions.next().is_none()
        && video.lines().any(|line| line == "a=rtcp-mux")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_commitment_and_code_match_only_the_observed_certificate() {
        let session = Uuid::from_u128(1);
        let viewer = "00".repeat(32);
        let helper = "11".repeat(32);
        let commitment = "cf48da584804a94163b29d61e9631818a48907ba228f2eeed34b62628d0e755f";
        assert_eq!(
            verified_code(session, commitment, &viewer, &helper).unwrap(),
            "838 096"
        );
        assert!(verified_code(session, commitment, &helper, &viewer).is_err());
        assert!(verified_code(Uuid::from_u128(2), commitment, &viewer, &helper).is_err());
    }
}
