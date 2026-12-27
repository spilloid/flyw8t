# Releasing

1. In the release PR, set the workspace version in `Cargo.toml`, refresh `Cargo.lock`, update the version in `README.md`, and date the `## X.Y.Z — YYYY-MM-DD (...)` section in `CHANGELOG.md`. Merge the PR to `main`.
2. Check that CI passed on the merge commit. Run `gh workflow run signing-check.yml --ref main`, confirm the run used that same SHA, and wait for it to pass. Use its `signed-binaries` artifact for the Windows browser launch check below. The artifact expires after one day.
3. After the checks pass, tag that commit with `git tag -a vX.Y.Z -m "flyw8t X.Y.Z" <sha>` and push with `git push origin vX.Y.Z`.
4. Starting with 0.3.0, the release workflow waits for Windows signing, checks the nine expected binaries, and extracts the dated changelog section for the tag before it pushes the server image. It verifies the binaries against those same checksums before publishing the full GitHub release and verifying that [Latest](https://github.com/spilloid/flyw8t/releases/latest) points to that tag. Download all release assets into an empty directory. Run `python3 scripts/release-assets.py vX.Y.Z <download-directory>` from the release checkout to verify the exact asset inventory and checksum manifest.

   | Platform | Binaries |
   | --- | --- |
   | Windows x64 (MSVC) | `flyw8t-server`, `flyw8t-agent`, `flyw8t-mcp`, `flyw8t-sign`, `flyw8t-technician` |
   | Linux x64 (GNU) | `flyw8t-server`, `flyw8t-agent`, `flyw8t-mcp`, `flyw8t-sign` |

   From 0.5.0 onward, the manifest also covers the signed ARM64 Android package. Desktop and server filenames include the tag and Rust target triple. Windows filenames end in `.exe`.
5. Check the digest of `ghcr.io/spilloid/flyw8t-server:X.Y.Z` in the release notes and pin deployments to that digest. The image is unsigned. A new package on GitHub starts **private**. Give deployments a pull credential or make the package public once in its package settings.

Use version tags for full releases. Keep development builds on Flywat. Check [open security items](threat-model.md#open-items-before-production) and record any remaining deployment and device limitations in the release notes. Publishing a release does not advance the production deployment pin.

For the attended Windows viewing rehearsal, run the signing check on the reviewed main commit with `-f attended_helper_rehearsal=true`. Download the `signed-helper-preview-<commit SHA>` artifact from that run. In the extracted directory run `sha256sum -c SHA256SUMS` and verify `flyw8t-helper.exe` with `scripts/verify-signature.ps1` and the expected publisher. Configure the disposable server's `FLYW8T_HELPER_PATH` with that executable and start an invitation through Support. Compare the participant's downloaded executable digest to the same manifest before exercising the named-window viewing workflow. This build enables `native-window-media` for viewing. Keyboard and mouse acceptance needs a separate input-capable build.

The MSVC helper links its VC runtime statically and uses the Windows system UCRT, matching the agent. Windows CI and the signing rehearsal run `python scripts/check-helper-runtime.py <helper.exe>` with LLVM's `llvm-readobj` to reject VC redistributable DLL imports and require dependent-load flags of exactly `0x800` (System32 only). The checker prints the imports and flags it found. Put LLVM on `PATH`, install it under `Program Files/LLVM` on Windows, or supply `--llvm-readobj <path>`. Also launch the signed helper on a clean Windows machine without the Visual C++ redistributable and verify the named-window consent dialog and Decline outcome; an import check alone does not establish that the UI starts.

## Shared source and channel promotion

Develop on short branches from main and submit a pull request. A passing push to main advances alpha/flywat by fast-forward and dispatches the attested image workflow. A divergent branch fails closed. Merge any independent changes back through review before retrying. The deployment controller checks the builder revision, image digest, attestation and service build ID. A change to the builder requires review of the private delivery pin before rollout.

Main can move without moving production. Each release uses a reviewed main revision that has passed the [phone acceptance procedure](phone-sharing.md#acceptance-with-physical-devices), CI, the signing rehearsal and the [upgrade and recovery checks](migration-lineages.md). Record the revision, observed images, anonymized test results and rollback point in the release ticket. Schedule a quiet period for schema changes. Preserve the old image and a verified database backup together.

For 0.5 and later, prepare the [signed ARM64 package](../mobile/android/README.md) in an unpublished draft before tagging. The workflow verifies the signer, package identity and digest, adds the APK to the nine desktop and server binaries, and checks the full draft against the manifest before publishing. Stop if a tag or draft already exists unexpectedly. Investigate interrupted uploads before retrying.

The weekly CI run uses synthetic data and disposable PostgreSQL, Chromium and coturn. It cannot prove physical iPhone or Android capture. For each rollout, compare the running image digest and build ID with the deployment pin and verify the signed-out participant page, protected console, health and advertised downloads independently. Release promotion stays manual.

## Compose upgrade rehearsal

The container CI job tests fresh deployment, MFA sign-in and database recovery. It also upgrades the published 0.2.0 container to the candidate on the same disposable PostgreSQL database. The upgrade checks the migration history, signs in through MFA and opens an organization created before the upgrade. It then restores the original snapshot and boots the published 0.2.0 image. Recovery checks the original account and organization and confirms that a record created after the snapshot is absent.

Run the rehearsal on a Linux x64 Docker host from the candidate checkout.

```sh
docker build -f deploy/compose/Dockerfile -t flyw8t-server:ci .
node scripts/compose-smoke.mjs --upgrade-from-0.2.0
```

The script uses the digest in the 0.2.0 release notes. It creates a unique Compose project with disposable credentials and a loopback-only server port. PostgreSQL is reachable only within the project network. [Flyw8t 0.2.0 release](https://github.com/spilloid/flyw8t/releases/tag/v0.2.0)

## Code signing

Both the signing check and the release workflow use `.github/actions/sign-release` and the company's Azure Artifact Signing account (corporate-strategy D-0047). The action verifies the Authenticode signature, RFC 3161 timestamp, and exact publisher on each Windows executable. Set `SIGNING_EXPECTED_SUBJECT` to the certificate's publisher name, the same name with a `CN=` prefix, or the complete subject. Timestamping keeps signatures verifiable after the three-day signing certificate expires. Linux binaries are covered by `SHA256SUMS` only.

The job signs in with GitHub OIDC; no signing secret is stored. The `release` environment holds the settings and may deploy only from `main` and `v*` tags.

For initial Azure setup, run `scripts/setup-signing.ps1` as the subscription owner. To verify a downloaded set of Windows binaries in PowerShell, run the following from the release checkout with the five executables in `dist`.

```powershell
./scripts/verify-signature.ps1 -Files (Get-ChildItem ./dist -Filter '*.exe').FullName -ExpectedSubject "CN=Joseph Spillers"
```

## Staged Windows update manifest

When preparing an update manifest for publication, use the final timestamped Authenticode executable. From the staging directory, verify the manifest and the exact same executable with the release key obtained through the independent trust channel. Supply the intended tag's numeric version.

```sh
flyw8t-sign update verify --public-key "$FLYW8T_RELEASE_PUBLIC_KEY" --release-version 0.3.0 \
  --artifact flyw8t-agent-v0.3.0-x86_64-pc-windows-msvc.exe
```

The command prints the verified artifact name, byte count and SHA-256. Compare the digest with the upload bytes and retain Authenticode verification for that artifact. The tag workflow builds and signs its own executables. Generate a fresh manifest after any rebuild or change to the Authenticode signature.

### Windows installed-service replacement

Run the original release's verified agent executable from a separate directory in an elevated PowerShell. Keep the registered service running at the beginning of the procedure. Pin the release public key, and stage two plain Windows x64 release executables with matching signed manifests and distinct embedded versions. The fallback must match the currently installed executable byte for byte. An installed 0.2.0 agent needs a managed bootstrap to a marker-bearing release before this operation can use it as fallback.

```powershell
.\flyw8t-agent.exe update-apply --manifest candidate.json --artifact candidate.exe `
  --rollback-manifest installed.json --rollback-artifact installed.exe
```

The command verifies the signed manifests, bytes, and timestamped publishers, and checks the enrolled device's current fleet policy before stopping the service. It preserves service registration and the enrollment and job state directory. After replacement it confirms that the restarted service authenticates to the enrolled server under the same device identity. The command reports the installed digest and the service process that authenticated.

If replacement or reconnect fails, the command rechecks the pinned signature and previously verified fallback digest, restores that fallback, and attempts to confirm its authenticated reconnect. An interrupted or unconfirmed operation retains its signed fallback under the protected Windows Program Files folder. Use the original release's separate verified executable with `update-recover` to complete recovery. The console's Device Activity records the authenticated connection versions and fleet eligibility decision.

For managed delivery, use `update-stage` with the same four files from the elevated original-release copy. This verifies and records a local bundle, then exits with the service left running. The service checks the queue during an authenticated connection. If the enrolled server is unreachable, the organization pauses updates, or the device opts out, the bundle remains queued. The authorized controller checks the signatures and effective policy before stopping the service. A genuine attempt consumes the queue before the stop, so a rollback does not immediately schedule the same failed replacement. The Windows Application log records a controller failure. The package owner supplies the signed files to the endpoint through the managed channel.

In the Windows rehearsal, stage a bundle while the enrolled console is unreachable and publisher verification is available. Verify that the running executable and enrolled device ID stay the same. Restore the enrolled connection and confirm the eligible endpoint reconnects at the signed candidate version and digest. Repeat with the organization paused and the device opted out. Confirm the installed digest stays at the original version until the policy allows the queued replacement.

## Windows browser launch check

The signing rehearsal runs this acceptance check on a second fresh Windows runner.
It downloads the signing job's executables, verifies them, starts the candidate
console on loopback and exercises the links in a new Chrome profile. Use the same
sequence for a hands-on check or to investigate a failed automatic run.

The same signing rehearsal checks the downloaded setup file and the clipboard
against the reviewed template. It enrolls its disposable Windows runner in a
loopback console using the signed agent and the downloaded file. If runner policy
refuses the file before the enrollment prompt, it exercises the verified clipboard
commands under the existing policy.
It checks the Windows service status and the device's live row. It also runs
the generated Intune detection scripts against that signed installation for the
matching site and for another site before removing the trial service. The
rehearsal uses disposable Windows runners.

1. Sign in with a clean Windows user account. Place the signed technician executable in the directory where it will stay. Launch it and select **Browser links → Enable for this Windows user**. Close the app.
2. Sign in to the candidate web console and open a Windows device. Open **More device actions** (…). Try **Open physical desktop in Technician**, **Sign in with RDP**, **Help a Windows session through Technician** and **Open direct SSH**. Accept the browser's external-app prompt if shown. For each link, confirm that the app shows the intended computer and mode and waits for the technician to continue. Close the app between checks.
3. Remove the registration from **Browser links**, close the app, and repeat the browser launch. Confirm that Windows no longer opens that copy of the technician app. Record the candidate SHA, Windows and browser versions, and result.

The executable also accepts `--register-protocol` and `--unregister-protocol` for per-user setup from a deployment script.

## Signed Intune bundle rehearsal

The signing check downloads the signed agent onto a clean Windows runner and verifies its publisher. A loopback console generates a site-specific Intune bundle using that exact executable. The test checks quiet setup after restoring enrollment connectivity, detection, uninstall, and retries of the spent one-use package as LocalSystem. It verifies detector exit and output, installed bytes, site, device ID, key, and token use count.

For a pre-publication pilot, mount the Windows agent from the protected signing run read-only in the isolated candidate console. Set `FLYW8T_PILOT_WINDOWS_AGENT_FILE` to that file and `FLYW8T_PILOT_WINDOWS_AGENT_SHA256` to the independently verified digest. The console checks the file size, digest, embedded version, and enrollment template before it offers a bundle. Keep the enrollment bundle private.

For 0.3.0, record the source commit, signed agent digest, bundle generation, and the local Windows results above. Intune tenant import and assignment are downstream deployment steps. Keep the bundle out of evidence archives because it contains a credential.

## Signed agent replacement rehearsal

Run **Signing check** on reviewed `main` with `upgrade_rehearsal` enabled. The protected workflow signs the baseline at the checked-in version and a second agent built from the same commit with the next patch version embedded. The 0.3.0 baseline produces a 0.3.1 rehearsal image. GitHub makes both Actions artifacts available to signed-in repository readers for one day. Keep enrollment bundles and release signing keys outside Actions artifacts. [GitHub Actions artifact access](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts)

Use the second artifact only on the isolated Windows acceptance endpoint. Record both artifact digests and versions, and prepare separate update manifests with the offline rehearsal key pinned on that endpoint. Keep `v*` tags for the release workflow.
