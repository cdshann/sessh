#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DERIVED_DATA="${TMPDIR:-/tmp}/sessh-release-build"
APP_NAME="SEssh.app"
BUILT_APP="$DERIVED_DATA/Build/Products/Release/$APP_NAME"
INSTALL_PATH="/Applications/$APP_NAME"

echo "==> Stopping any running SEssh instance..."
pkill -x SEssh 2>/dev/null || true
pkill -x Sessh 2>/dev/null || true

echo "==> Building Release $APP_NAME..."
rm -rf "$DERIVED_DATA/Build/Products/Release/Sessh.app"
xcodebuild \
  -project "$ROOT_DIR/Sessh.xcodeproj" \
  -scheme SEssh \
  -configuration Release \
  -derivedDataPath "$DERIVED_DATA" \
  -allowProvisioningUpdates \
  build

if [[ ! -d "$BUILT_APP" ]]; then
  echo "error: expected built app at $BUILT_APP" >&2
  exit 1
fi

echo "==> Installing to $INSTALL_PATH..."
rm -rf /Applications/Sessh.app "$INSTALL_PATH"
cp -R "$BUILT_APP" "$INSTALL_PATH"
touch "$INSTALL_PATH"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$INSTALL_PATH"

echo "==> Launching $INSTALL_PATH..."
open "$INSTALL_PATH"

echo "Done! SEssh is installed at $INSTALL_PATH."
echo "Tip: Click the key icon in the menu bar and enable 'Launch at login' to persist across reboots."
