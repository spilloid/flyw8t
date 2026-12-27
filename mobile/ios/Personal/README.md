# Flywat Personal

Use a nine-digit join code with this ReplayKit-only development build. Both
targets require the same App Group. The host has no Universal Links entitlement.
The app and extension must be signed for the device before installation.

The archive has the generated Xcode 16.4 project, source, device framework,
and the unsigned Release build at `Unsigned/Flywat.app`. Only the extension
owns capture and the approved media session. The two-hour cap and certificate
verification are identical to the standard participant.

## Local configuration

Create `Local.xcconfig` next to `Defaults.xcconfig` in your private extracted
copy. Use the verified alpha DNS hostname, your registered app identifier
and your Personal Team. Keep this file and any signing material off Git and CI.

```
FLYWAT_HOST = support.example.invalid
FLYWAT_BUNDLE = org.example.flywatpersonal
DEVELOPMENT_TEAM = REPLACE_LOCALLY
```

The extension uses the host bundle ID with a `.broadcast` suffix. The shared
App Group is `group.$(FLYWAT_BUNDLE)`. Confirm the app and extension both have
this exact group in their provisioning profiles. Stop if the group is missing.
The project uses the included device framework without downloading a package.

The xcconfig applies only to a new Xcode build. To prepare a separate copy of
the unsigned app for local signing, use `python3 configure.py /path/to/copy/Flywat.app`
with `FLYWAT_HOST` and `FLYWAT_BUNDLE` in the environment. This changes the
two Info.plist files only. Provision both targets separately and verify their
signed identifiers, shared entitlement and embedded framework before install.
The archive uses inert placeholders, so an unconfigured build cannot join.
