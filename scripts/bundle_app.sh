#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Copyright 2026 Joel Blackthorne
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# bundle_app.sh — Compiles an optimized native Apple Silicon release binary of
# OpenMacAnalysis and packages it into a Retina-enabled macOS `.app` bundle,
# `.zip` archive, drag-to-Applications `.dmg` disk image, and `SHA256SUMS.txt`.
#
# Optional environment variables for official Apple Developer ID release builds:
#   SIGN_IDENTITY="Developer ID Application: Name (TEAMID)"
#   NOTARY_PROFILE="openmac-notary"   (created via `xcrun notarytool store-credentials`)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_NAME="OpenMacAnalysis"
APP_DIR="$ROOT_DIR/dist/${APP_NAME}.app"
ZIP_PATH="$ROOT_DIR/dist/${APP_NAME}-macOS-arm64.zip"
DMG_PATH="$ROOT_DIR/dist/${APP_NAME}-macOS-arm64.dmg"
SUMS_PATH="$ROOT_DIR/dist/SHA256SUMS.txt"
DMG_STAGE="$ROOT_DIR/dist/.dmg-stage"
BIN_NAME="open-mac-analysis"
APP_VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT_DIR/Cargo.toml" | head -n 1)"
APP_VERSION="${APP_VERSION:-1.0.0}"

echo "Building release binary for native Apple Silicon (aarch64-apple-darwin)..."
cd "$ROOT_DIR"
cargo build --release

rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

cp "$ROOT_DIR/target/release/$BIN_NAME" "$APP_DIR/Contents/MacOS/$APP_NAME"
chmod +x "$APP_DIR/Contents/MacOS/$APP_NAME"

if [ -f "$ROOT_DIR/assets/AppIcon.icns" ]; then
    cp "$ROOT_DIR/assets/AppIcon.icns" "$APP_DIR/Contents/Resources/AppIcon.icns"
fi

cat > "$APP_DIR/Contents/Info.plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>OpenMacAnalysis</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.openmacanalysis.app</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>OpenMacAnalysis</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${APP_VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${APP_VERSION}</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSSupportsAutomaticGraphicsSwitching</key>
    <true/>
</dict>
</plist>
EOF

rm -f "$ZIP_PATH"
xattr -cr "$APP_DIR"
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
NOTARY_PROFILE="${NOTARY_PROFILE:-}"

if [ "$SIGN_IDENTITY" != "-" ]; then
    echo "Signing $APP_NAME.app with Developer ID identity: $SIGN_IDENTITY"
    codesign --force --deep --options runtime --timestamp \
        --sign "$SIGN_IDENTITY" \
        --identifier "com.openmacanalysis.app" \
        "$APP_DIR"
else
    echo "Ad-hoc signing $APP_NAME.app (set SIGN_IDENTITY and NOTARY_PROFILE for Apple notarization)..."
    codesign --force --deep --sign - --identifier "com.openmacanalysis.app" "$APP_DIR"
fi
codesign --verify --deep --strict --verbose=2 "$APP_DIR"

ditto -c -k --sequesterRsrc --keepParent "$APP_DIR" "$ZIP_PATH"

if [ -n "$NOTARY_PROFILE" ]; then
    if [ "$SIGN_IDENTITY" = "-" ]; then
        echo "Error: NOTARY_PROFILE requires a Developer ID SIGN_IDENTITY (cannot notarize ad-hoc builds)." >&2
        exit 1
    fi
    echo "Submitting $APP_NAME.app (.zip) to Apple Notary Service..."
    xcrun notarytool submit "$ZIP_PATH" --keychain-profile "$NOTARY_PROFILE" --wait
    echo "Stapling notarization ticket to $APP_NAME.app..."
    xcrun stapler staple "$APP_DIR"
    rm -f "$ZIP_PATH"
    ditto -c -k --sequesterRsrc --keepParent "$APP_DIR" "$ZIP_PATH"
fi

rm -rf "$DMG_STAGE" "$DMG_PATH"
mkdir -p "$DMG_STAGE"
cp -R "$APP_DIR" "$DMG_STAGE/"
ln -s /Applications "$DMG_STAGE/Applications"
hdiutil create \
    -volname "$APP_NAME" \
    -srcfolder "$DMG_STAGE" \
    -ov \
    -format UDZO \
    "$DMG_PATH"
rm -rf "$DMG_STAGE"

if [ "$SIGN_IDENTITY" != "-" ]; then
    echo "Signing DMG with Developer ID identity..."
    codesign --force --timestamp --sign "$SIGN_IDENTITY" "$DMG_PATH"
fi

if [ -n "$NOTARY_PROFILE" ]; then
    echo "Submitting DMG to Apple Notary Service..."
    xcrun notarytool submit "$DMG_PATH" --keychain-profile "$NOTARY_PROFILE" --wait
    echo "Stapling notarization ticket to DMG..."
    xcrun stapler staple "$DMG_PATH"
    echo "Verifying Gatekeeper assessment..."
    spctl --assess --type execute -v "$APP_DIR"
    spctl --assess --type open --context context:primary-signature -v "$DMG_PATH"
fi

(
    cd "$ROOT_DIR/dist"
    shasum -a 256 "$(basename "$DMG_PATH")" "$(basename "$ZIP_PATH")" > "$SUMS_PATH"
)

echo "Bundled native Apple Silicon app at: $APP_DIR"
echo "Packaged macOS zip archive at: $ZIP_PATH"
echo "Packaged macOS DMG installer at: $DMG_PATH"
echo "Generated SHA-256 checksums at: $SUMS_PATH"
