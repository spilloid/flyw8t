#!/bin/bash
# Produce a disposable unsigned project and release only on the hosted build worker.
set -euo pipefail
test "$GITHUB_ACTIONS" = true
test "$(xcrun --sdk iphoneos --show-sdk-version)" = 18.5
tmp="$RUNNER_TEMP"
root="$tmp/FlywatPersonal"
mkdir -p "$root"/{Host,Shared,Broadcast,Frameworks,Unsigned}
cp Personal/{Info.plist,project.yml,configure.py,README.md} "$root/"
cp Personal/Defaults.xcconfig.template "$root/Defaults.xcconfig"
cp Host/Flywat.swift "$root/Host/"
cp Shared/{Policy,Invitation,Publisher}.swift Personal/Handoff.swift "$root/Shared/"
cp Personal/Keychain.entitlements "$root/"
cp Personal/Broadcast.plist "$root/Broadcast/Info.plist"
cp Broadcast/SampleHandler.swift "$root/Broadcast/"
cd "$tmp"
curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 -o rtc.zip \
  https://github.com/stasel/WebRTC/releases/download/159.0.0/WebRTC-M159.xcframework.zip
echo '34c3be7fbb40818e1f56215d58998811771692c8324d4583a1237ecc6fbaffa7  rtc.zip' | shasum -a 256 -c -
unzip -q rtc.zip -d rtc
framework=$(find rtc -path '*/ios-arm64/WebRTC.framework' -type d -print -quit)
test -n "$framework"
ditto "$framework" "$root/Frameworks/WebRTC.framework"
cd "$root"
xcodegen generate
xcodebuild -quiet -project FlywatPersonal.xcodeproj -scheme FlywatPersonal -configuration Release \
  -destination 'generic/platform=iOS' -derivedDataPath "$tmp/Derived" CODE_SIGNING_ALLOWED=NO build
app=Unsigned/Flywat.app
extension="$app/PlugIns/Broadcast.appex"
ditto "$tmp/Derived/Build/Products/Release-iphoneos/Flywat.app" "$app"
for file in "$app/Flywat" "$extension/Broadcast" "$app/Frameworks/WebRTC.framework/WebRTC"; do
  lipo "$file" -verify_arch arm64
done
otool -L "$extension/Broadcast" | grep -F '@rpath/WebRTC.framework/WebRTC'
if find Unsigned -name '*.mobileprovision' | grep -q .; then exit 1; fi
ditto "$app" "$tmp/Test.app"
FLYWAT_PREFIX=EXAMPLE123 FLYWAT_HOST=support.example.org FLYWAT_BUNDLE=org.example.smoketest python3 configure.py "$tmp/Test.app"
python3 - <<'PY'
import os, plistlib
from pathlib import Path
def read(path):
    return plistlib.loads(Path(path).read_bytes())
ent = read('Keychain.entitlements')
assert ent == {'keychain-access-groups': ['$(AppIdentifierPrefix)$(FLYWAT_BUNDLE).handoff']}
for path, app, host in [
    (Path("Unsigned/Flywat.app"), "org.example.flywatpersonal", "support.example.invalid"),
    (Path(os.environ['RUNNER_TEMP']) / 'Test.app', 'org.example.smoketest', 'support.example.org')
]:
    for folder, suffix in [(path,''), (path / 'PlugIns/Broadcast.appex','.broadcast')]:
        info = read(folder/'Info.plist')
        assert info['CFBundleIdentifier'] == app + suffix
        assert info['FlywatHost'] == host and info['FlywatBundle'] == app
        if app == "org.example.smoketest":
            assert info["FlywatHandoff"] == "EXAMPLE123." + app + ".handoff"
        assert 'UIBackgroundModes' not in info
        assert info['MinimumOSVersion'] == '18.5'
        if suffix:
            ext = info['NSExtension']
            assert ext['NSExtensionPointIdentifier'] == 'com.apple.broadcast-services-upload'
            assert ext['RPBroadcastProcessMode'] == 'RPBroadcastProcessModeSampleBuffer'
project = Path('FlywatPersonal.xcodeproj/project.pbxproj').read_text()
assert 'FLYWAT_CODE_ONLY' in project and 'FLYWAT_CAPTUREKIT' not in project
assert 'Keychain.entitlements' in project
assert 'XCRemoteSwiftPackageReference' not in project
assert os.environ['RUNNER_TEMP'] not in project
print('Verified code-only project, Keychain entitlement, ReplayKit and local configuration.')
PY
cd "$tmp"
tar -czf FlywatPersonal.tar.gz --exclude=xcuserdata --exclude=.DS_Store FlywatPersonal
shasum -a 256 FlywatPersonal.tar.gz
