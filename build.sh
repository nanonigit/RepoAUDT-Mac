#!/bin/bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
APP_NAME="RepoAUDT Mac"
BUNDLE_DIR="$DIR/$APP_NAME.app"
MODE="${1:---install}"

if [[ "$MODE" != "--install" && "$MODE" != "--no-install" ]]; then
    echo "usage: $0 [--install|--no-install]" >&2
    exit 2
fi

mkdir -p "$DIR/build"
touch "$DIR/build/.metadata_never_index"

# Clean up app bundles from repository root, stale stage dirs, and legacy apps from /Applications
rm -rf "$DIR/$APP_NAME.app" "$DIR/build/stage."*
for legacy in "RepoPulse" "RepoChecker" "RepoChex"; do
    rm -rf "$DIR/$legacy.app"
    rm -rf "/Applications/$legacy.app" 2>/dev/null || true
done

STAGE="$(mktemp -d "$DIR/build/stage.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

APP="$STAGE/$APP_NAME.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

echo "[1/4] Compiling Swift native macOS binary..."
swiftc -O -parse-as-library -target arm64-apple-macos14.0 \
    -framework SwiftUI -framework AppKit -framework PDFKit -framework WebKit -framework Combine -framework UserNotifications -framework Charts \
    "$DIR"/Sources/*.swift -o "$APP/Contents/MacOS/$APP_NAME"

echo "[2/4] Bundling Info.plist, AppIcon.icns, backend analyzer engine, and WebUI resources..."
cp "$DIR/Info.plist" "$APP/Contents/Info.plist"
if command -v git >/dev/null 2>&1 && git -C "$DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    BUILD_NUMBER="$(git -C "$DIR" rev-list --count HEAD 2>/dev/null || echo 1)"
    SHORT_VERSION=""
    if TAG_DESC="$(git -C "$DIR" describe --tags --long --match 'v[0-9]*' 2>/dev/null)"; then
        # e.g. v1.3.0-5-gabcdef1 -> 1.3.5
        TAG_NAME="${TAG_DESC%%-*}"
        COMMITS_SINCE_TAG="$(echo "$TAG_DESC" | awk -F- '{print $(NF-1)}')"
        BASE_CLEAN="${TAG_NAME#v}"
        IFS='.' read -r V_MAJ V_MIN V_PAT <<< "$BASE_CLEAN"
        V_PAT="${V_PAT:-0}"
        SHORT_VERSION="${V_MAJ}.${V_MIN}.$((V_PAT + COMMITS_SINCE_TAG))"
    else
        PLIST_VER="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$DIR/Info.plist" 2>/dev/null || echo '1.2.0')"
        IFS='.' read -r V_MAJ V_MIN V_PAT <<< "$PLIST_VER"
        V_PAT="${V_PAT:-0}"
        BASE_COMMIT="$(git -C "$DIR" log -n 1 --format=%H -- Info.plist 2>/dev/null || true)"
        if [[ -n "$BASE_COMMIT" ]]; then
            COMMITS_SINCE_PLIST="$(git -C "$DIR" rev-list --count "${BASE_COMMIT}..HEAD" 2>/dev/null || echo 0)"
        else
            COMMITS_SINCE_PLIST=0
        fi
        SHORT_VERSION="${V_MAJ}.${V_MIN}.$((V_PAT + COMMITS_SINCE_PLIST))"
    fi
    if [[ -n "$SHORT_VERSION" ]]; then
        /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString ${SHORT_VERSION}" "$APP/Contents/Info.plist"
        /usr/libexec/PlistBuddy -c "Set :CFBundleVersion ${BUILD_NUMBER}" "$APP/Contents/Info.plist"
        echo "   Version: v${SHORT_VERSION} (build ${BUILD_NUMBER})"
    fi
fi
if [[ -f "$DIR/AppIcon.icns" ]]; then
    cp "$DIR/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"
fi
ditto "$DIR/Resources/backend" "$APP/Contents/Resources/backend"
ditto "$DIR/Resources/webui" "$APP/Contents/Resources/webui"
chmod +x "$APP/Contents/Resources/backend/server.py" "$APP/Contents/Resources/backend/analyzer.py" "$APP/Contents/Resources/backend/mcp_server.py"

echo "[3/4] Code-signing and verifying app bundle..."
codesign --force --deep --sign - "$APP"
codesign --verify --strict "$APP"

if [[ "$MODE" == "--install" ]]; then
    echo "[4/4] Installing to /Applications/$APP_NAME.app..."
    # Terminate running instances of current and legacy apps
    pkill -x "$APP_NAME" 2>/dev/null || true
    for legacy in "RepoPulse" "RepoChecker" "RepoChex"; do
        pkill -x "$legacy" 2>/dev/null || true
        rm -rf "/Applications/$legacy.app"
    done
    pkill -f "Resources/backend/server.py" 2>/dev/null || true
    for attempt in {1..30}; do
        if ! pgrep -x "$APP_NAME" >/dev/null; then break; fi
        sleep 0.1
    done
    rm -rf "/Applications/$APP_NAME.app"
    ditto "$APP" "/Applications/$APP_NAME.app"
    touch "/Applications/$APP_NAME.app"
    # Ensure repository root is cleaned so Spotlight and Raycast ONLY show /Applications/RepoAUDT Mac.app
    rm -rf "$DIR/$APP_NAME.app"
    echo "✅ Cleaned up old apps and installed: /Applications/$APP_NAME.app"
    echo "✨ (Repository root cleaned so only /Applications/$APP_NAME.app appears in Spotlight/Raycast)"
else
    rm -rf "$BUNDLE_DIR"
    ditto "$APP" "$BUNDLE_DIR"
    echo "✅ Built: $BUNDLE_DIR"
fi

