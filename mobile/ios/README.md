# Flywat on iPhone

This participant sends one screen to the authenticated Support viewer. No Apple
account is required for the session. Installing on an iPhone requires a signed
build. The unsigned CI app cannot be installed.

## Build and provision

Use an authorized Mac build worker with XcodeGen and Xcode 27 for both capture
paths. Xcode 26 builds just the ReplayKit path. The deployment target is iOS 26.
Run these commands in this directory. The default host is intentionally inert.

```sh
swiftc Shared/Policy.swift Tests/PolicyTests.swift -o "$TMPDIR/flywat-check"
"$TMPDIR/flywat-check"
xcodegen generate
xcodebuild -scheme Flywat -configuration Release -destination 'generic/platform=iOS' \
  CODE_SIGNING_ALLOWED=NO build
```

For device testing, set these build settings on the private build worker. Keep
signing assets and provisioning profiles outside the repository.

| Setting | Value |
| --- | --- |
| `FLYWAT_HOST` | Verified alpha DNS hostname only, without a scheme, path or port |
| `FLYWAT_BUNDLE` | Registered host application identifier without its team prefix |
| `DEVELOPMENT_TEAM` | Authorized Apple Developer team |

Provision both the host and its `.broadcast` extension for
`group.$(FLYWAT_BUNDLE)`. Enable Associated Domains for the host. Verify
both signed entitlements before installing on the registered device. For
Universal Links, serve an HTTPS association document at
`/.well-known/apple-app-site-association` using the host's actual signed
application identifier. Limit the matching path to `/mobile/join`. Test a
link opened from Messages on the signed device. Until that association has
been verified, open the installed app and use the nine-digit code.

## Check the device

1. Obtain a fresh phone invitation. Opening a link may fill the request.
   **Review invitation** spends it. Check the server, technician and organization.
2. Choose **Share screen**. On iOS 26 tap the system broadcast control,
   select Flywat if prompted and choose **Start Broadcast**. For a cancelled
   picker, tap **Stop** or wait for the 45-second handoff to expire. On
   iOS 27 with the newer SDK, approve the full-display picker. No audio
   output is attached to either capture path.
3. Compare all six security digits aloud and stop on mismatch. Switch between
   two harmless apps, rotate the phone, and verify the remote viewer can read
   a new random number. Check the selected route, first decoded frame and
   changing frame count on the receiving browser. Include mobile data with
   the browser on another network. Keep screen data and links out of reports.
4. Repeat with new invitations for decline, cancellation, network loss,
   technician End, local Stop, system stop and uninterrupted two-hour expiry.
   Check for a blank viewer and rejected reuse each time.

The [ReplayKit extension](https://developer.apple.com/documentation/replaykit/rpbroadcastsamplehandler)
owns the socket, capture, WebRTC peer and continuous clock while the app
sleeps. It consumes the protected handoff before approving the session.
For [ScreenCaptureKit](https://developer.apple.com/documentation/screencapturekit/capturing-screen-content-on-ios)
the host owns these resources and uses the screen-capture background mode.
Both paths discard video until they have verified the negotiated DTLS
certificates. A missing certificate report is a failed connection.
