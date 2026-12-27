//! Browser approvals use the same signed statements and verifier as offline approvals.

use super::{locked_head, revision_for_in, store_approval};
use crate::auth::{self, Principal, WebUser};
use crate::web::{check_csrf, page, to, Form};
use crate::Shared;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::Response;
use flyw8t_domain::Permission;
use flyw8t_protocol::script::Revision;
use flyw8t_protocol::trust::{
    self, RevisionApproval, RiskClass, Signature, SignedApproval, Signer, SignerKind, TrustList,
};
use flyw8t_protocol::webauthn::{self, b64url, from_b64url};
use flyw8t_web::model::{BrowserApproval, BrowserApprovalStep};
use serde_json::{json, Map};
use time::OffsetDateTime;
use uuid::Uuid;

const CEREMONY_SECONDS: u64 = 5 * 60;

#[derive(sqlx::FromRow)]
struct Credential {
    id: Uuid,
    name: String,
    credential_id: Vec<u8>,
    public_key: Vec<u8>,
}

fn eligible(list: &TrustList, revision: &Revision) -> bool {
    matches!(revision.risk, RiskClass::C0 | RiskClass::C1)
        && !list.revoked_revisions.contains(&revision.content_hash())
}

fn current_origin(state: &Shared, list: &TrustList) -> bool {
    webauthn::origin_and_rp_id(&state.config.public_url).is_some_and(|(origin, rp_id)| {
        rp_id == list.rp_id && webauthn::rp_id_usable(&rp_id) && list.origins.contains(&origin)
    })
}

fn signer_for<'a>(
    list: &'a TrustList,
    revision: &Revision,
    user: Uuid,
    credential: &Credential,
) -> Option<&'a Signer> {
    list.signers.iter().find(|signer| {
        signer.kind == SignerKind::Passkey
            && signer.person_id == user
            && signer.public_key.0 == credential.public_key
            && signer
                .credential_id
                .as_ref()
                .is_some_and(|id| id.0 == credential.credential_id)
            && signer.may_approve.allows(revision.risk)
            && revision.scope.is_none_or(|org| signer.scope.includes(&org))
            && !list.removed_keys.contains(&signer.key_id())
    })
}

pub(crate) async fn options(
    state: &Shared,
    actor: &Principal,
    revision: &Revision,
    list: &TrustList,
) -> anyhow::Result<Option<BrowserApprovalStep>> {
    if actor.require(Permission::EditScripts).is_err()
        || !eligible(list, revision)
        || !current_origin(state, list)
    {
        return Ok(None);
    }

    let registered: Vec<Credential> = sqlx::query_as(
        "SELECT id, name, credential_id, public_key FROM webauthn_credentials
         WHERE user_id = $1 ORDER BY created_at, id",
    )
    .bind(actor.user_id)
    .fetch_all(&state.db)
    .await?;
    if registered.is_empty() {
        return Ok(Some(BrowserApprovalStep::RegisterPasskey));
    }
    let approved_at = OffsetDateTime::now_utc().unix_timestamp();
    let mut credentials = Vec::new();
    let mut options = Map::new();
    for credential in registered {
        let Some(signer) = signer_for(list, revision, actor.user_id, &credential) else {
            continue;
        };
        let approval = RevisionApproval::of(
            list.deployment_id,
            revision,
            approved_at as u64,
            signer.key_id(),
        );
        let challenge = approval.hash();
        options.insert(credential.id.to_string(), json!({
            "rpId": list.rp_id,
            "challenge": b64url(&challenge.0),
            "allowCredentials": [{"type": "public-key", "id": b64url(&credential.credential_id)}],
            "userVerification": "required",
            "timeout": CEREMONY_SECONDS * 1000,
        }));
        credentials.push((credential.id, credential.name));
    }
    let step = if credentials.is_empty() {
        BrowserApprovalStep::AskTrustAdmin
    } else if !actor.sudo {
        BrowserApprovalStep::ConfirmSudo
    } else {
        BrowserApprovalStep::Ready(BrowserApproval {
            approved_at,
            options: json!({"mode": "get", "optionsByCredential": options}).to_string(),
            credentials,
        })
    };
    Ok(Some(step))
}

pub(crate) async fn approve(
    State(state): State<Shared>,
    WebUser(actor): WebUser,
    Path((id, number)): Path<(Uuid, i32)>,
    body: Bytes,
) -> Response {
    let back_to = format!("/scripts/{id}/revisions/{number}");
    let back = |message| to(format!("{back_to}?m={message}"));
    page(&actor, async {
        actor.require(Permission::EditScripts)?;
        actor.require_sudo(&back_to)?;
        let form = Form::parse(&body);
        check_csrf(&actor, &form)?;
        let org = crate::scripts::visible(&state, &actor, id).await?;
        let refusal = || back("approval-passkey-refused");
        let Some(assertion) = Assertion::parse(&form).filter(|a| fresh(a.approved_at)) else {
            return refusal();
        };

        let mut tx = state.db.begin().await?;
        auth::recheck_actor(&mut tx, &actor, org, true).await?;
        let rev = revision_for_in(&mut *tx, id, number).await?;
        let Some((_, head)) = locked_head(&mut tx).await? else {
            return back("approval-no-trust");
        };
        if !eligible(&head.list, &rev) || !current_origin(&state, &head.list) {
            return refusal();
        }
        let credential: Option<Credential> = sqlx::query_as(
            "SELECT id, name, credential_id, public_key FROM webauthn_credentials
             WHERE id = $1 AND user_id = $2 FOR SHARE",
        )
        .bind(assertion.passkey_id)
        .bind(actor.user_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(credential) =
            credential.filter(|cred| cred.credential_id == assertion.credential_id)
        else {
            return refusal();
        };
        let Some(signer) = signer_for(&head.list, &rev, actor.user_id, &credential) else {
            return refusal();
        };
        let signer_id = signer.key_id();
        let approval = SignedApproval {
            approval: RevisionApproval::of(
                head.list.deployment_id,
                &rev,
                assertion.approved_at,
                signer_id,
            ),
            signature: Signature::Passkey {
                key_id: signer_id,
                authenticator_data: trust::Bytes(assertion.authenticator_data),
                client_data_json: trust::Bytes(assertion.client_data_json),
                signature: trust::Bytes(assertion.signature),
            },
        };
        let Ok(verified) = trust::verify_approval(&approval, &head.list) else {
            return refusal();
        };
        // The database and trust head locks may have taken time to acquire.
        auth::recheck_session(&mut tx, &actor, true).await?;
        if !fresh(approval.approval.approved_at) {
            return refusal();
        }
        store_approval(&mut tx, &actor, &rev, &approval, verified, &head.list).await?;
        tx.commit().await?;
        back("approval-stored")
    })
    .await
}

struct Assertion {
    approved_at: u64,
    passkey_id: Uuid,
    credential_id: Vec<u8>,
    authenticator_data: Vec<u8>,
    client_data_json: Vec<u8>,
    signature: Vec<u8>,
}

impl Assertion {
    fn parse(form: &Form) -> Option<Self> {
        let read = |name, limit| {
            let value = form.get(name)?;
            (value.len() <= limit).then(|| from_b64url(value)).flatten()
        };
        Some(Self {
            approved_at: form.get("approved_at")?.parse().ok()?,
            passkey_id: form.get("passkey_id")?.parse().ok()?,
            credential_id: read("credential_id", 2048)?,
            authenticator_data: read("authenticator_data", 2048)?,
            client_data_json: read("client_data_json", 8192)?,
            signature: read("signature", 256)?,
        })
    }
}

fn fresh(approved_at: u64) -> bool {
    u64::try_from(OffsetDateTime::now_utc().unix_timestamp())
        .is_ok_and(|now| (now.saturating_sub(CEREMONY_SECONDS)..=now).contains(&approved_at))
}
