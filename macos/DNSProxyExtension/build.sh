#!/usr/bin/env bash
# Builds "ItsAlwaysDNS Proxy.app" with the DNS-proxy system extension inside, signed for
# Developer ID. Needs Xcode (or its command line tools). README.md covers the Apple Developer
# setup (App IDs, provisioning profiles, notarization credentials).
#
#   UNSIGNED=1 ./build.sh                    compile and assemble only (no certificate needed;
#                                            macOS won't activate an unsigned extension)
#   TEAM_ID=ABCDE12345 ./build.sh            build and sign with "Developer ID Application"
#   ... NOTARIZE=1 NOTARY_PROFILE=name       also notarize and staple
#   ... PKG=1 INSTALLER_IDENTITY="Developer ID Installer: Name (ABCDE12345)"
#                                            also a signed installer package for MDM
#
# Other settings (environment): SIGN_IDENTITY, APP_ID, EXT_ID, APP_GROUP, APP_PROFILE,
# EXT_PROFILE, ARCHS, BUILD_NUMBER.
set -euo pipefail
cd "$(dirname "$0")"

UNSIGNED=${UNSIGNED:-0}
if [ "$UNSIGNED" = 1 ]; then
  TEAM_ID=${TEAM_ID:-XXXXXXXXXX}
else
  : "${TEAM_ID:?set TEAM_ID to your 10-character Apple team ID (or UNSIGNED=1 to only compile)}"
fi
SIGN_IDENTITY=${SIGN_IDENTITY:-Developer ID Application}
APP_ID=${APP_ID:-com.itsalwaysdns.proxy}
EXT_ID=${EXT_ID:-$APP_ID.extension}
APP_GROUP=${APP_GROUP:-com.itsalwaysdns.dnsproxy}
APP_PROFILE=${APP_PROFILE:-profiles/app.provisionprofile}
EXT_PROFILE=${EXT_PROFILE:-profiles/extension.provisionprofile}
ARCHS=${ARCHS:-arm64 x86_64}
MIN_MACOS=13.0
VERSION=0.1.0
# macOS replaces an installed extension only when the version changes, so every build gets one.
BUILD=${BUILD_NUMBER:-$(date +%Y%m%d%H%M)}

OUT=build
APP="$OUT/ItsAlwaysDNS Proxy.app"
SYSEXT="$APP/Contents/Library/SystemExtensions/$EXT_ID.systemextension"
rm -rf "$OUT"
mkdir -p "$OUT/obj" "$APP/Contents/MacOS" "$SYSEXT/Contents/MacOS"

fill() { # template output [extra sed args...]
  local in=$1 out=$2
  shift 2
  sed -e "s|@TEAM_ID@|$TEAM_ID|g" -e "s|@APP_ID@|$APP_ID|g" -e "s|@EXT_ID@|$EXT_ID|g" \
    -e "s|@APP_GROUP@|$APP_GROUP|g" -e "s|@VERSION@|$VERSION|g" -e "s|@BUILD@|$BUILD|g" \
    -e "s|@MIN_MACOS@|$MIN_MACOS|g" "$@" "$in" >"$out"
  plutil -lint -s "$out"
}

compile() { # output module sources...
  local out=$1 module=$2
  shift 2
  local slices=()
  for arch in $ARCHS; do
    xcrun --sdk macosx swiftc -O -whole-module-optimization -swift-version 5 \
      -module-name "$module" -target "$arch-apple-macos$MIN_MACOS" "$@" -o "$OUT/obj/$module-$arch"
    slices+=("$OUT/obj/$module-$arch")
  done
  lipo -create -output "$out" "${slices[@]}"
}

compile "$SYSEXT/Contents/MacOS/$EXT_ID" DNSProxyExtension Extension/*.swift
compile "$APP/Contents/MacOS/ItsAlwaysDNSProxy" ItsAlwaysDNSProxy App/*.swift
fill Extension/Info.plist "$SYSEXT/Contents/Info.plist"
fill App/Info.plist "$APP/Contents/Info.plist"
printf 'APPL????' >"$APP/Contents/PkgInfo"
fill Extension/Extension.entitlements "$OUT/Extension.entitlements"
fill App/App.entitlements "$OUT/App.entitlements"

if [ "$UNSIGNED" = 1 ]; then
  codesign --force --sign - "$SYSEXT"
  codesign --force --sign - "$APP"
  echo "Built $APP (ad-hoc signed: it launches, but macOS won't activate the extension)."
  exit 0
fi

# A profile that doesn't match is the most common reason activation fails, so check up front.
check_profile() { # profile bundle-id needed-entitlement...
  local profile=$1 id=$2
  shift 2
  [ -f "$profile" ] || { echo "missing provisioning profile $profile (see README.md)" >&2; exit 1; }
  local plist
  plist="$OUT/obj/$(basename "$profile").plist"
  security cms -D -i "$profile" >"$plist"
  local appid
  appid=$(/usr/libexec/PlistBuddy -c 'Print :Entitlements:com.apple.application-identifier' "$plist")
  [ "$appid" = "$TEAM_ID.$id" ] || { echo "$profile is for $appid, expected $TEAM_ID.$id" >&2; exit 1; }
  for e in "$@"; do
    /usr/libexec/PlistBuddy -c "Print :Entitlements:$e" "$plist" >/dev/null 2>&1 \
      || { echo "$profile does not grant $e: enable the capability on the App ID and regenerate the profile" >&2; exit 1; }
  done
  /usr/libexec/PlistBuddy -c 'Print :Entitlements:com.apple.developer.networking.networkextension' "$plist" \
    | grep -q dns-proxy-systemextension \
    || { echo "$profile does not grant dns-proxy-systemextension (is it a Developer ID profile?)" >&2; exit 1; }
}
check_profile "$EXT_PROFILE" "$EXT_ID"
check_profile "$APP_PROFILE" "$APP_ID" com.apple.developer.system-extension.install
cp "$EXT_PROFILE" "$SYSEXT/Contents/embedded.provisionprofile"
cp "$APP_PROFILE" "$APP/Contents/embedded.provisionprofile"

# Inside out: the extension first, then the app that contains it. Notarization needs the
# hardened runtime and a secure timestamp.
codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" \
  --entitlements "$OUT/Extension.entitlements" "$SYSEXT"
codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" \
  --entitlements "$OUT/App.entitlements" "$APP"
codesign --verify --strict --deep --verbose=2 "$APP"

# MDM profile for silent deployment (System Extensions + DNS Proxy payloads).
DR=$(codesign -d -r- "$SYSEXT" 2>&1 | sed -n 's/^designated => //p')
fill mdm/ItsAlwaysDNS-DNSProxy.mobileconfig "$OUT/ItsAlwaysDNS-DNSProxy.mobileconfig" \
  -e "s|@UUID_PROFILE@|$(uuidgen)|" -e "s|@UUID_SYSEXT@|$(uuidgen)|" -e "s|@UUID_DNSPROXY@|$(uuidgen)|"
echo "Extension designated requirement (if your MDM asks for it): $DR"

if [ "${NOTARIZE:-0}" = 1 ]; then
  : "${NOTARY_PROFILE:?set NOTARY_PROFILE (create it with: xcrun notarytool store-credentials NAME ...)}"
  ditto -c -k --keepParent "$APP" "$OUT/notarize.zip"
  xcrun notarytool submit "$OUT/notarize.zip" --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "$APP"
  spctl --assess --type execute --verbose "$APP"
fi

if [ "${PKG:-0}" = 1 ]; then
  : "${INSTALLER_IDENTITY:?set INSTALLER_IDENTITY to your \"Developer ID Installer: Name (TEAMID)\" identity}"
  productbuild --component "$APP" /Applications --sign "$INSTALLER_IDENTITY" --timestamp \
    "$OUT/ItsAlwaysDNS-Proxy.pkg"
  if [ "${NOTARIZE:-0}" = 1 ]; then
    xcrun notarytool submit "$OUT/ItsAlwaysDNS-Proxy.pkg" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$OUT/ItsAlwaysDNS-Proxy.pkg"
  fi
fi

echo
echo "Built $APP (extension $EXT_ID, build $BUILD)."
echo "Install:  sudo ditto \"$APP\" \"/Applications/ItsAlwaysDNS Proxy.app\""
echo "Activate: \"/Applications/ItsAlwaysDNS Proxy.app/Contents/MacOS/ItsAlwaysDNSProxy\" install"
