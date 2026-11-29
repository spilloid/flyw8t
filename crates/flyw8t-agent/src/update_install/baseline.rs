//! Persistent signed manifests keyed by the exact installed release image.

use anyhow::{ensure, Result};
use flyw8t_protocol::agent_update::{Release, SignedRelease};
use std::path::{Path, PathBuf};

pub(super) fn path(root: &Path, release: &Release) -> PathBuf {
    release_path(root, "installed", release)
}

#[cfg(any(windows, test))]
pub(super) fn rejected_path(root: &Path, release: &Release) -> PathBuf {
    release_path(root, "rejected", release)
}

fn release_path(root: &Path, kind: &str, release: &Release) -> PathBuf {
    let digest = release.sha256.to_string();
    root.join(format!(
        "{kind}-{}-{}.json",
        release.version,
        digest.trim_start_matches("sha256:")
    ))
}

pub(super) fn verify(bytes: &[u8], release: &Release, key: &[u8; 32], image: &[u8]) -> Result<()> {
    let signed = SignedRelease::parse(bytes)?;
    ensure!(
        signed.release == *release,
        "the installed-release manifest differs from the verified update plan"
    );
    signed.verify_release(key, &release.version, image)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::update_verify::release_fixture::versioned_image;
    use ed25519_dalek::{Signer, SigningKey};
    use flyw8t_protocol::trust::Bytes;
    use std::fs;

    fn signed_manifest(signer: &SigningKey, version: &str, image: &[u8]) -> (Release, Vec<u8>) {
        let release = Release::from_artifact(version.into(), image).unwrap();
        let signed = SignedRelease {
            signature: Bytes(signer.sign(&release.signing_bytes()).to_bytes().to_vec()),
            release: release.clone(),
        };
        (release, serde_json::to_vec_pretty(&signed).unwrap())
    }

    #[test]
    fn an_interrupted_finalize_preserves_the_fallback_manifest_for_the_installed_image() {
        let root = tempfile::tempdir().unwrap();
        let signer = SigningKey::from_bytes(&[7; 32]);
        let key = signer.verifying_key().to_bytes();
        let fallback_image = versioned_image("0.3.0");
        let candidate_image = versioned_image("0.3.1");
        let (fallback, fallback_manifest) = signed_manifest(&signer, "0.3.0", &fallback_image);
        let (candidate, candidate_manifest) = signed_manifest(&signer, "0.3.1", &candidate_image);

        let fallback_path = path(root.path(), &fallback);
        fs::write(&fallback_path, &fallback_manifest).unwrap();
        verify(&candidate_manifest, &candidate, &key, &candidate_image).unwrap();
        let candidate_path = path(root.path(), &candidate);
        // Stop after preserving the candidate manifest and before consuming the recovery record.
        fs::write(&candidate_path, &candidate_manifest).unwrap();

        let installed = Release::from_artifact("0.3.0".into(), &fallback_image).unwrap();
        let retained = fs::read(path(root.path(), &installed)).unwrap();
        verify(&retained, &installed, &key, &fallback_image).unwrap();
        assert_eq!(retained, fallback_manifest);
        assert_eq!(fs::read(candidate_path).unwrap(), candidate_manifest);
        assert!(verify(&candidate_manifest, &candidate, &key, &fallback_image).is_err());
    }

    #[test]
    fn the_same_version_with_different_bytes_cannot_select_the_recorded_manifest() {
        let signer = SigningKey::from_bytes(&[7; 32]);
        let key = signer.verifying_key().to_bytes();
        let image = versioned_image("0.3.1");
        let (release, manifest) = signed_manifest(&signer, "0.3.1", &image);
        let mut different_image = image.clone();
        different_image.push(1);
        let different = Release::from_artifact("0.3.1".into(), &different_image).unwrap();
        assert_ne!(
            path(Path::new("updates"), &release),
            path(Path::new("updates"), &different)
        );
        assert_ne!(
            rejected_path(Path::new("updates"), &release),
            rejected_path(Path::new("updates"), &different)
        );
        assert_ne!(
            path(Path::new("updates"), &release),
            rejected_path(Path::new("updates"), &release)
        );
        assert!(verify(&manifest, &release, &key, &different_image).is_err());
        assert!(verify(&manifest, &different, &key, &different_image).is_err());
        assert!(verify(&manifest, &release, &[6; 32], &image).is_err());
    }
}
