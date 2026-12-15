#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
VERSION=$(grep -m1 '^version' Cargo.toml | sed -E 's/.*"([^"]+)".*/\1/')
ARCH=$(dpkg --print-architecture 2>/dev/null || uname -m)

echo "==> Building Cloudmaker v${VERSION} for Linux (${ARCH})..."
cargo build --release --bin cloudmaker

mkdir -p dist

# 1. Portable tar.gz
TAR_STAGE="target/linux-tar/cloudmaker-${VERSION}"
rm -rf target/linux-tar
mkdir -p "${TAR_STAGE}"
cp target/release/cloudmaker "${TAR_STAGE}/cloudmaker"
cp README.md "${TAR_STAGE}/README.md"
cp client/cloumalib.py "${TAR_STAGE}/cloumalib.py"
tar -C target/linux-tar -czf "dist/cloudmaker-${VERSION}-linux-${ARCH}.tar.gz" "cloudmaker-${VERSION}"
echo "==> Built portable archive: dist/cloudmaker-${VERSION}-linux-${ARCH}.tar.gz"

# 2. Debian/Ubuntu .deb package (when dpkg-deb is present)
if command -v dpkg-deb >/dev/null 2>&1; then
  DEB_ROOT="target/deb/cloudmaker_${VERSION}_${ARCH}"
  rm -rf target/deb
  mkdir -p "${DEB_ROOT}/DEBIAN" \
           "${DEB_ROOT}/usr/bin" \
           "${DEB_ROOT}/usr/share/applications" \
           "${DEB_ROOT}/usr/share/icons/hicolor/64x64/apps"

  cp target/release/cloudmaker "${DEB_ROOT}/usr/bin/cloudmaker"
  chmod 0755 "${DEB_ROOT}/usr/bin/cloudmaker"
  cp assets/cloudmaker.png "${DEB_ROOT}/usr/share/icons/hicolor/64x64/apps/cloudmaker.png"

  cat > "${DEB_ROOT}/usr/share/applications/cloudmaker.desktop" <<EOF
[Desktop Entry]
Name=Cloudmaker
Comment=Secure Mutual-TLS 1.3 file & log vault for cloud GPU compute
Exec=/usr/bin/cloudmaker
Icon=cloudmaker
Terminal=false
Type=Application
Categories=Development;Network;Utility;
EOF

  cat > "${DEB_ROOT}/DEBIAN/control" <<EOF
Package: cloudmaker
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: Cloudmaker Developers
Description: Secure Mutual-TLS 1.3 file and log server for ephemeral cloud compute
 Dropbox-style desktop app and Mutual-TLS 1.3 vault for Google Colab and GCP workloads.
EOF

  dpkg-deb --build "${DEB_ROOT}" "dist/cloudmaker_${VERSION}_${ARCH}.deb"
  echo "==> Built Debian installer: dist/cloudmaker_${VERSION}_${ARCH}.deb"
fi
