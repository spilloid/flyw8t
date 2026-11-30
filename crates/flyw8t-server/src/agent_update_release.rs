//! Immutable, operator-approved Windows release bundle served to enrolled agents.

use anyhow::{ensure, Context, Result};
use axum::body::Bytes;
use flyw8t_protocol::agent_update::{
    self, SignedRelease, MANIFEST_NAME, MAX_MANIFEST_BYTES, MAX_WINDOWS_AGENT_BYTES,
};
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

#[derive(Clone)]
pub struct ApprovedRelease {
    pub(crate) manifest: SignedRelease,
    pub(crate) artifact: Bytes,
}

impl fmt::Debug for ApprovedRelease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovedRelease")
            .field("release", &self.manifest.release)
            .finish_non_exhaustive()
    }
}

impl ApprovedRelease {
    /// Load one specific release from an operator-managed directory. Snapshot the bytes once so
    /// file changes after startup cannot substitute a different payload for the approved release.
    pub fn load(directory: &Path, version: &str, sha256: &str, public_key: &str) -> Result<Self> {
        ensure!(
            directory.is_absolute(),
            "the approved release directory must be absolute"
        );
        agent_update::release_version(version)?;
        let mut digest = [0; 32];
        hex::decode_to_slice(sha256, &mut digest).context("invalid approved release SHA-256")?;
        let mut key = [0; 32];
        hex::decode_to_slice(public_key, &mut key).context("invalid agent release public key")?;
        let manifest = SignedRelease::parse(&read_release_file(
            &directory.join(MANIFEST_NAME),
            MAX_MANIFEST_BYTES,
        )?)?;
        ensure!(
            manifest.release.version == version && manifest.release.sha256.0 == digest,
            "the release manifest does not match the approved version and digest"
        );
        let artifact = read_release_file(
            &directory.join(manifest.release.artifact_name()?),
            MAX_WINDOWS_AGENT_BYTES,
        )?;
        manifest.verify_release(&key, version, &artifact)?;
        Ok(Self {
            manifest,
            artifact: artifact.into(),
        })
    }
}

fn read_release_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let metadata = fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
    ensure!(metadata.is_file(), "release asset must be a regular file");
    ensure!(
        metadata.len() <= limit as u64,
        "release asset exceeds its size limit"
    );
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "release asset exceeds its size limit");
    Ok(bytes)
}
