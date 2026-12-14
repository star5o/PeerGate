#!/usr/bin/env bash
set -euo pipefail

# Build a standard macOS PeerGate.app bundle and compressed .dmg installer image.
# Usage: packaging/macos/build-dmg.sh <desktop-bin> <cli-bin> <version> <arch> <output-dmg>

DESKTOP_BIN="${1:?desktop binary path required}"
CLI_BIN="${2:?cli binary path required}"
VERSION="${3:-0.2.1}"
ARCH="${4:-arm64}"
OUT_DMG="${5:-dist-desktop/PeerGate-darwin-${ARCH}.dmg}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ICON_ICNS="${SCRIPT_DIR}/../assets/AppIcon.icns"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

APP_DIR="${WORK_DIR}/stage/PeerGate.app"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"

cp "$DESKTOP_BIN" "${APP_DIR}/Contents/MacOS/peergate-desktop"
cp "$CLI_BIN" "${APP_DIR}/Contents/MacOS/peergate"
chmod +x "${APP_DIR}/Contents/MacOS/peergate-desktop" "${APP_DIR}/Contents/MacOS/peergate"

if [ -f "$ICON_ICNS" ]; then
  cp "$ICON_ICNS" "${APP_DIR}/Contents/Resources/AppIcon.icns"
fi

cat > "${APP_DIR}/Contents/Info.plist" << PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>PeerGate</string>
  <key>CFBundleExecutable</key>
  <string>peergate-desktop</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>io.peergate.desktop</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>PeerGate</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
PLIST

# Ad-hoc sign so Apple Silicon Gatekeeper/linker signature checks pass cleanly.
codesign --force --deep --sign - "$APP_DIR"

# Add /Applications drag-and-drop shortcut to DMG staging folder
ln -s /Applications "${WORK_DIR}/stage/Applications"

mkdir -p "$(dirname "$OUT_DMG")"
rm -f "$OUT_DMG"
hdiutil create \
  -volname "PeerGate ${VERSION}" \
  -srcfolder "${WORK_DIR}/stage" \
  -ov \
  -format UDZO \
  "$OUT_DMG"

echo "Built macOS DMG: ${OUT_DMG}"
