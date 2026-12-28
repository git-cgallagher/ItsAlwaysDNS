#!/usr/bin/env bash
# Builds ItsAlwaysDNS for macOS into dist/.
#   bash scripts/build-macos.sh              native architecture
#   UNIVERSAL=1 bash scripts/build-macos.sh  arm64 + x86_64 universal binaries
#   PKG=1 bash scripts/build-macos.sh        also build dist/ItsAlwaysDNS.pkg (for MDM / double-click install)
set -euo pipefail
cd "$(dirname "$0")/.."

# Prerequisites: Apple's command-line tools (compiler/linker) and Rust.
if ! xcode-select -p >/dev/null 2>&1; then
  echo "Installing the Xcode command-line tools (a dialog will open)..."
  xcode-select --install || true
  echo "Re-run this script once that installation has finished."
  exit 1
fi
if ! command -v cargo >/dev/null 2>&1; then
  if [ -x "$HOME/.cargo/bin/cargo" ]; then
    export PATH="$HOME/.cargo/bin:$PATH"
  else
    echo "Installing Rust (rustup, current user only)..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    export PATH="$HOME/.cargo/bin:$PATH"
  fi
fi
echo "Building with $(cargo --version) on $(uname -m)..."

OUT=dist/ItsAlwaysDNS
rm -rf dist && mkdir -p "$OUT"
BINS=(itsalwaysdns itsalwaysdns-tray)

if [ "${UNIVERSAL:-0}" = 1 ]; then
  rustup target add aarch64-apple-darwin x86_64-apple-darwin
  cargo build --release --target aarch64-apple-darwin
  cargo build --release --target x86_64-apple-darwin
  for b in "${BINS[@]}"; do
    lipo -create -output "$OUT/$b" "target/aarch64-apple-darwin/release/$b" "target/x86_64-apple-darwin/release/$b"
  done
else
  cargo build --release
  for b in "${BINS[@]}"; do cp "target/release/$b" "$OUT/"; done
fi

# Apple silicon refuses to run unsigned code; an ad-hoc signature is enough on the Mac that built it.
codesign --force --sign - "${BINS[@]/#/$OUT/}"
cp config.example.toml README.md LICENSE "$OUT/"
cp -R docs "$OUT/docs"
(cd dist && zip -qry ItsAlwaysDNS-macos.zip ItsAlwaysDNS)
echo "Built dist/ItsAlwaysDNS-macos.zip"
echo "Install with: sudo $OUT/itsalwaysdns install"

if [ "${PKG:-0}" = 1 ]; then
  ROOT=dist/pkgroot
  BIN="$ROOT/Library/Application Support/ItsAlwaysDNS/bin"
  mkdir -p "$BIN" dist/pkgscripts
  for b in "${BINS[@]}"; do cp "$OUT/$b" "$BIN/"; done
  cat > dist/pkgscripts/postinstall <<'EOF'
#!/bin/sh
# Registers the LaunchDaemon and the menu bar LaunchAgent (keeps an existing config).
"/Library/Application Support/ItsAlwaysDNS/bin/itsalwaysdns" install
exit 0
EOF
  chmod +x dist/pkgscripts/postinstall
  VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
  pkgbuild --root "$ROOT" --scripts dist/pkgscripts --identifier com.itsalwaysdns.pkg \
    --version "$VERSION" --install-location / dist/ItsAlwaysDNS.pkg
  echo "Built dist/ItsAlwaysDNS.pkg (unsigned; sign with productsign for MDM if required)"
fi
