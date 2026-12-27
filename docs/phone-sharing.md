# Attended phone sharing

## Before the call

Use a trusted HTTPS address and a separate voice call with someone you know. Close private apps and hide notification previews. The person on the phone decides what to share. The technician can see the screen during sharing and cannot control the phone.

1. The technician signs in, opens **Support** and creates a phone invitation. Send the link privately or read the nine-digit join code over the call.
2. On a compatible iPhone, open the link directly in Safari. For a code, open the support site's `/join` page. No app is needed when Safari offers screen capture. If Safari lacks a required capability, tell the technician which feature is missing and keep the code private.
3. On Android, open the invitation with the matching support app. For advance setup, visit `/mobile` on the same site. Verify the source and follow device policy. If installation is blocked, leave protections on. The production ARM64 package and the test package use different app identities.
4. Review the technician and the request. Decline unexpected requests. To proceed, approve only the screen you intend to show. Once the connection opens, compare all six security digits aloud before opening any sensitive content. **Stop immediately if the digits differ.**
5. Tap **Stop sharing**. Check that the sharing indicator disappears and the technician sees no picture. A disconnected or ended session needs a fresh invitation. Phone sessions expire automatically two hours after approval.

## Self-hosting

Deploy the [server and database](deployment.md), configure [HTTPS, participant routes and TURN](turn.md), and set `FLYW8T_MOBILE_SUPPORT=true` in the server environment. Use the default production environment for release packages. Keep force-relay mode off for normal operation.

For the optional Android download, verify the release SHA256SUMS and APK signature. Mount the signed file read-only at `/opt/flywat/mobile/android.apk`. Set `FLYW8T_ANDROID_SHA256` to its lowercase SHA-256 and `FLYW8T_ANDROID_SIGNER` to the colon-separated signing certificate SHA-256. Restart and independently compare the served file and `/.well-known/assetlinks.json` with the verified package. Bind your own host in a [custom Android build](../mobile/android/README.md) for other deployments. The hosted app is bound to its own support origin.

## Acceptance with physical devices

Use test accounts and synthetic screens. Run a separate call for each device, build and route. Record channel, revision, platform versions, selected ICE pair type, time to first frame, duration and outcome. Never record the digits, invitations, media, peer addresses or credentials.

- On local Wi-Fi, require direct video. Next, leave the viewer on its original network and turn phone Wi-Fi off. Confirm cellular service and observe the selected route on the viewer. A successful direct call cannot establish relay fallback.
- In the test channel, check forced relay separately. Restore automatic policy and demonstrate a selected relay on a network without a viable direct route. Include at least one minute of live video. Confirm the remote picture changes while using Calculator for 30 seconds, rotating both ways, visiting Settings and returning to the browser.
- Exercise participant Stop and technician Stop on separate calls. Check both screens, the OS indicator, the recorded reason and actor, closed sockets and cleared allocations. Decline another invitation and confirm it cannot be reused. Check automatic expiration on an isolated clock-controlled fixture and periodically with a full-duration call.
- For Android, verify both a clean install and an update signed by the same channel key. Include the system capture prompt, denial, a fresh invitation, rotation and Stop from the notification.
- Treat missing observations as pending. On failure, stop capture, retain only redacted timings and status, and reproduce with a new invitation. Record the last working build and the exact failed check.
