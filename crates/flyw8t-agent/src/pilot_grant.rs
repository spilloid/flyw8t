//! Test-only. The signing key comes from local arming, never a gateway message.
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use flyw8t_protocol::desktop::{Capability, PhysicalDesktop, PilotGrant};
use ring::{digest, signature};
use uuid::Uuid;

pub(crate) struct Authority {
    pub allow_escape: bool,
    pub signer: [u8; 32],
    pub incarnation: Uuid,
    pub device: Uuid,
}

impl Authority {
    pub fn verify(self, grant: &PilotGrant, signature: &str, now: i64) -> Result<[u8; 32]> {
        signature::UnparsedPublicKey::new(&signature::ED25519, self.signer)
            .verify(&serde_json::to_vec(grant)?, &STANDARD.decode(signature)?)
            .map_err(|_| anyhow::anyhow!("viewer signature invalid"))?;
        let b = grant.binding;
        let expected = if self.allow_escape {
            Capability::ControlInput
        } else {
            Capability::ViewScreen
        };
        ensure!(
            self.device == grant.device_id
                && self.incarnation == b.desktop_incarnation
                && !b.attempt_id.is_nil()
                && !b.technician.user_id.is_nil()
                && !b.technician.browser_session_id.is_nil()
                && b.desktop == PhysicalDesktop::SignIn
                && b.capability == expected
                && (1..=30).contains(&grant.expires_at.saturating_sub(now)),
            "viewer grant refused"
        );
        let raw = STANDARD.decode(&grant.peer)?;
        ensure!(raw.len() == 65 && raw[0] == 4, "invalid viewer key");
        let observed = digest::digest(&digest::SHA256, &raw);
        ensure!(
            observed.as_ref() == b.peer_sha256,
            "viewer fingerprint mismatch"
        );
        Ok(b.peer_sha256)
    }
}

#[test]
fn require_signed_local_view_and_short_lifetime() {
    use flyw8t_protocol::desktop::{Binding, Technician};
    use signature::{Ed25519KeyPair, KeyPair};
    let pair = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
    let authority = || Authority {
        allow_escape: false,
        signer: pair.public_key().as_ref().try_into().unwrap(),
        device: Uuid::from_u128(1),
        incarnation: Uuid::from_u128(2),
    };
    let public = [4; 65];
    let mut grant = PilotGrant {
        device_id: authority().device,
        peer: STANDARD.encode(public),
        expires_at: 126,
        binding: Binding {
            attempt_id: Uuid::new_v4(),
            technician: Technician {
                user_id: Uuid::new_v4(),
                browser_session_id: Uuid::new_v4(),
            },
            desktop: PhysicalDesktop::SignIn,
            desktop_incarnation: authority().incarnation,
            capability: Capability::ViewScreen,
            peer_sha256: digest::digest(&digest::SHA256, &public)
                .as_ref()
                .try_into()
                .unwrap(),
        },
    };
    let sign = |g: &PilotGrant| STANDARD.encode(pair.sign(&serde_json::to_vec(g).unwrap()));
    let original = sign(&grant);
    assert!(authority().verify(&grant, &original, 100).is_ok());
    for now in [95, 126, 127] {
        assert!(authority().verify(&grant, &original, now).is_err());
    }
    grant.binding.technician.user_id = Uuid::new_v4();
    assert!(authority().verify(&grant, &original, 100).is_err());
    let reject = |g: &PilotGrant| assert!(authority().verify(g, &sign(g), 100).is_err());
    grant.binding.capability = Capability::ControlInput;
    reject(&grant);
    assert!(Authority {
        allow_escape: true,
        ..authority()
    }
    .verify(&grant, &sign(&grant), 100)
    .is_ok());
    grant.binding.capability = Capability::ViewScreen;
    grant.binding.desktop = PhysicalDesktop::SignedIn;
    reject(&grant);
    grant.binding.desktop = PhysicalDesktop::SignIn;
    grant.device_id = Uuid::new_v4();
    reject(&grant);
    grant.device_id = authority().device;
    grant.binding.desktop_incarnation = Uuid::new_v4();
    reject(&grant);
    grant.binding.desktop_incarnation = authority().incarnation;
    grant.binding.peer_sha256[0] ^= 1;
    reject(&grant);
}
