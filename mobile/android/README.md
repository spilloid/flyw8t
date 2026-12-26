# Flywat Support for Android

A participant joins a single view-only phone invitation in the technician's existing attended support session. Opening the link merely offers **Review request**. The app binds the invitation only when that button is pressed. A fresh OS picker and a new session are mandatory after every stop.

## Build and verify

Use an isolated Linux Android builder with JDK 17, Gradle 9.6.1, SDK platform 36 and Build Tools 36.0.0. Set `SUPPORT_HOST` to the exact public alpha hostname without a scheme, path or port. Never include invitation material in the build. The release variant contains only ARM64. Debug has a separate package and uses x86_64 for the AVD.

```sh
gradle --no-daemon -PsupportHost="$SUPPORT_HOST" :app:testDebugUnitTest \
  :app:assembleRelease :app:assembleDebug :app:assembleDebugAndroidTest
```

Use an isolated signer with the alpha key outside the build workspace. Verify the downloaded file independently after deployment. Its certificate must match the release application ID in the server's Digital Asset Links statement.

```sh
apksigner sign --ks "$KEYSTORE" --ks-pass stdin --out "$SIGNED_APK" \
  app/build/outputs/apk/release/app-release-unsigned.apk
apksigner verify --verbose --print-certs "$SIGNED_APK"
zipalign -c -P 16 4 "$SIGNED_APK"
sha256sum "$SIGNED_APK"
```

On a private API 34 x86_64 emulator install the debug and test APKs and run the transport test. It connects two libwebrtc peers without any frames or projection grant. There is no automated Android consent.

```sh
adb install app/build/outputs/apk/debug/app-debug.apk
adb install -t app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb shell am instrument -w us.spillerstech.flywat.support.debug.test/androidx.test.runner.AndroidJUnitRunner
```

## Attended check

Use a consenting phone user and a signed-in technician. Check the signed release's verified domain via Android's **Open by default** settings or `adb shell pm get-app-links us.spillerstech.flywat.support` on an already authorized test handset. Test a fresh QR, link and manual code separately. Verify that previews and the app's first page do not spend the invitation. Test decline and cancellation before sharing.

Choose **Entire screen** for cross-app support. The request screen is protected and may appear black until the participant switches apps. Compare the six digits aloud and stop on any mismatch. Verify the first changing frame, rotation, app switching, single-app isolation, phone Stop, technician End, OS Stop, interrupted connectivity and the absolute 2-hour cap. Test across independent networks. A successful AVD transport test alone gives no physical install, screen capture or cellular evidence.
