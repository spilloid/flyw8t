# Flyw8t and Flywat Support for Android

A participant joins a single view-only phone invitation in the technician's existing attended support session. Opening the link merely offers **Review request**. The app binds the invitation only when that button is pressed. A fresh OS picker and a new session are mandatory after every stop.

## Build and verify

Use an isolated Linux Android builder with JDK 17, Gradle 9.6.1, SDK platform 36 and Build Tools 36.0.0. Set `SUPPORT_HOST` to the exact public hostname without a scheme, path or port. Choose `CHANNEL=production` or `CHANNEL=alpha` to match the server. Never include invitation material in the build. The release variant contains only ARM64. Debug has a separate package and uses x86_64 for the AVD.

| Channel | Public host | Application ID | Current source |
| --- | --- | --- | --- |
| Production | `flyw8t.spillerstech.us` | `us.spillerstech.flyw8t.support` | 0.5.0 (5) |
| Alpha | `flywat.spillerstech.us` | `us.spillerstech.flywat.support` | 0.1.2 (3) |

These packages can coexist on a device. Each accepts only HTTPS links for its compiled host under `/mobile/join`. For self-hosting, build with your own host and select the same channel as the server. The Kotlin namespace is shared between builds. The application ID controls installation and domain association.

Run from `mobile/android` with Build Tools on `PATH`. The [qualification workflow](../../.github/workflows/android-qualification.yml) checks both channels without signing credentials or public artifacts.

```sh
gradle --no-daemon -PsupportHost="$SUPPORT_HOST" -PsupportChannel="$CHANNEL" \
  :app:testDebugUnitTest :app:lintVitalRelease :app:assembleRelease \
  :app:assembleDebug :app:assembleDebugAndroidTest
CANDIDATE=app/build/outputs/apk/release/app-release-unsigned.apk
python3 verify-apk.py --channel "$CHANNEL" --host "$SUPPORT_HOST" --candidate "$CANDIDATE"
```

## Signing and delivery

Production requires a dedicated, owner-approved signing identity with a tested recovery procedure. Keep the keystore and its password outside source control, CI workspaces, images and build logs. Preserve that identity for upgrades. Reserve the alpha signer for alpha builds. Without the appropriate signer, leave the download and domain association unavailable. Never distribute the unsigned candidate or advertise it as an installation package.

On an isolated signing host, use an independently trusted certificate SHA-256 fingerprint for `EXPECTED_SIGNER`. Pass the password via standard input when prompted. Verify the signed bytes and record the resulting file digest.

```sh
apksigner sign --ks "$KEYSTORE" --ks-pass stdin --out "$SIGNED_APK" "$CANDIDATE"
python3 verify-apk.py --channel "$CHANNEL" --host "$SUPPORT_HOST" \
  --signer "$EXPECTED_SIGNER" "$SIGNED_APK"
```

Mount the verified file read-only at `/opt/flywat/mobile/android.apk`. Set `FLYW8T_ANDROID_SHA256` to its lowercase SHA-256 digest and `FLYW8T_ANDROID_SIGNER` to the colon-delimited signer SHA-256 fingerprint. Keep the certificate fingerprint independent of the downloaded file. Restart the server when rotating the mounted artifact and its pins. Verify the public download independently and check that the single Digital Asset Links statement contains the correct application ID, signer and path.

```sh
curl -fsS "https://$SUPPORT_HOST/mobile/android.apk" -o downloaded.apk
python3 verify-apk.py --channel "$CHANNEL" --host "$SUPPORT_HOST" \
  --signer "$EXPECTED_SIGNER" --sha256 "$FLYW8T_ANDROID_SHA256" downloaded.apk
curl -fsS "https://$SUPPORT_HOST/.well-known/assetlinks.json"
```

## Emulator transport check

On a private API 34 x86_64 emulator install the debug and test APKs and run the transport test. It connects two libwebrtc peers without any frames or projection grant. There is no automated Android consent.

```sh
adb install app/build/outputs/apk/debug/app-debug.apk
adb install -t app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
# Set APP_ID to the application ID for the selected channel in the table.
adb shell am instrument -w "${APP_ID}.debug.test/androidx.test.runner.AndroidJUnitRunner"
```

## Attended check

Use a consenting phone user and a signed-in technician. Check the signed release's verified domain via Android's **Open by default** settings or `adb shell pm get-app-links "$APP_ID"` on an already authorized test handset. Test a fresh QR, link and manual code separately. Verify that previews and the app's first page do not spend the invitation. Test decline and cancellation before sharing.

Choose **Entire screen** for cross-app support. The request screen is protected and may appear black until the participant switches apps. Compare the six digits aloud and stop on any mismatch. Verify the first changing frame, rotation, app switching, single-app isolation, phone Stop, technician End, OS Stop, interrupted connectivity and the absolute 2-hour cap. Test across independent networks. A successful AVD transport test alone gives no physical install, screen capture or cellular evidence.

## Official release staging

The official pipeline keeps the signing key on the signing host. It verifies the signed package again after transfer. The [release record](production-apk.json) contains public metadata only. Review its signer against the established fingerprint before each upload. A new signer would break existing installs.

1. Set the production version, increment its Android version code and update the version check in `verify-apk.py`. Build, test, sign and verify as above. Record the tag, filename, byte size and SHA-256 in `production-apk.json` and set `draft_id` to `null`.
2. On the authenticated release coordinator, stream the verified signed APK into the following command. Keep GitHub credentials off the signing host. This command targets only `spilloid/flyw8t`. It requires that neither the release nor tag already exists.

   ```sh
   ssh "$SIGNING_HOST" "cat -- '$SIGNED_APK'" | python3 release-apk.py stage "$TAG"
   ```

3. Review the new unpublished draft and its single asset in GitHub. Record the returned numeric draft ID in `production-apk.json`. Commit that record before tagging. If transfer is interrupted, inspect the existing draft and reconcile its contents before proceeding. The helper never overwrites assets or publishes.
4. The release job runs `release-apk.py fetch "$TAG" dist` with draft access. It runs `release-apk.py verify "$TAG" dist` with Android Build Tools on `PATH`. After the remaining binaries and checksums have been uploaded, `release-apk.py check "$TAG" dist` compares the draft inventory and every digest to the verified distribution before publication.

For recovery, decrypt the protected backup only on a trusted host into an empty, owner-only directory. Keep the keystore and password files at mode 0600. Export the public certificate with `keytool -exportcert`, calculate the SHA-256 of its DER bytes and compare it to the reviewed signer pin before signing again. Keep the recovery identity separate from the encrypted backup.
