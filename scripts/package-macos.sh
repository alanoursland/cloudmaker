#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
VERSION=$(grep -m1 '^version' Cargo.toml | sed -E 's/.*"([^"]+)".*/\1/')

echo "==> Building Cloudmaker v${VERSION} for macOS..."
cargo build --release --bin cloudmaker

APP_DIR="target/macos/Cloudmaker.app"
rm -rf "target/macos"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"

cp target/release/cloudmaker "${APP_DIR}/Contents/MacOS/cloudmaker"
chmod +x "${APP_DIR}/Contents/MacOS/cloudmaker"

# Build .icns from assets/cloudmaker.png
ICONSET="target/macos/Cloudmaker.iconset"
mkdir -p "${ICONSET}"
for sz in 16 32 128 256 512; do
  sips -z ${sz} ${sz} assets/cloudmaker.png --out "${ICONSET}/icon_${sz}x${sz}.png" >/dev/null
  sz2=$((sz * 2))
  sips -z ${sz2} ${sz2} assets/cloudmaker.png --out "${ICONSET}/icon_${sz}x${sz}@2x.png" >/dev/null
done
iconutil -c icns "${ICONSET}" -o "${APP_DIR}/Contents/Resources/Cloudmaker.icns" || true
rm -rf "${ICONSET}"

cat > "${APP_DIR}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>Cloudmaker</string>
  <key>CFBundleDisplayName</key>
  <string>Cloudmaker</string>
  <key>CFBundleIdentifier</key>
  <string>io.cloudmaker.app</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleExecutable</key>
  <string>cloudmaker</string>
  <key>CFBundleIconFile</key>
  <string>Cloudmaker</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

mkdir -p dist
DMG_OUT="dist/Cloudmaker-${VERSION}-macos.dmg"
rm -f "${DMG_OUT}"
ln -sf /Applications target/macos/Applications
hdiutil create -volname "Cloudmaker" -srcfolder target/macos -ov -format UDZO "${DMG_OUT}"
echo "==> Built macOS installer: ${DMG_OUT}"
