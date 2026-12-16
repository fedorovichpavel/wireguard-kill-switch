#!/bin/bash
set -euo pipefail

source_dir="$(cd "$(dirname "$0")" && pwd)"
app_name="WireGuard Control"
app="$HOME/Applications/$app_name.app"
target="$(uname -m)-apple-macosx13.0"
mode="${1:-}"
if [[ "$#" -gt 1 || ( -n "$mode" && "$mode" != "--build-only" ) ]]; then
    printf 'Usage: %s [--build-only]\n' "$0" >&2
    exit 64
fi
prefix="local.wireguard-kill-switch"
agent_dir="$HOME/Library/LaunchAgents"
work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT

stage="$work_dir/$app_name.app"
mkdir -p "$stage/Contents/MacOS" "$stage/Contents/Resources"
/bin/cp "$source_dir/assets/AppIcon.icns" "$stage/Contents/Resources/AppIcon.icns"
/bin/cp "$source_dir/resources/socks-proxy.py" "$stage/Contents/Resources/socks-proxy.py"

/usr/bin/swiftc -O -target "$target" -module-name WireGuardSettings \
    "$source_dir/Shared.swift" "$source_dir/Settings.swift" "$source_dir/Bypass.swift" "$source_dir/PortableRoutes.swift" \
    -o "$stage/Contents/MacOS/Settings"
/usr/bin/swiftc -O -target "$target" -module-name WireGuardGuard \
    "$source_dir/Shared.swift" "$source_dir/Guard.swift" \
    -o "$stage/Contents/MacOS/Guard"

cat > "$stage/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>Settings</string>
    <key>CFBundleIdentifier</key>
    <string>local.wireguard-kill-switch.settings</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon.icns</string>
    <key>CFBundleName</key>
    <string>WireGuard Control</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleVersion</key>
    <string>2</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSAppleEventsUsageDescription</key>
    <string>Применить или снять маршруты IPv4 для обхода VPN.</string>
</dict>
</plist>
PLIST
make_plist() {
    local role="$1" label plist
    label="$prefix.$role"
    plist="$work_dir/$label.plist"
    /usr/bin/plutil -create xml1 "$plist"
    /usr/bin/plutil -insert Label -string "$label" "$plist"
    /usr/bin/plutil -insert ProgramArguments -json '[]' "$plist"
    /usr/bin/plutil -insert ProgramArguments.0 -string "$app/Contents/MacOS/Guard" "$plist"
    /usr/bin/plutil -insert AssociatedBundleIdentifiers -string "$prefix.settings" "$plist"
    if [[ "$role" == supervisor ]]; then
        /usr/bin/plutil -insert ProgramArguments.1 -string "--supervise" "$plist"
    fi
    /usr/bin/plutil -insert KeepAlive -bool YES "$plist"
    /usr/bin/plutil -insert ProcessType -string Background "$plist"
    /usr/bin/plutil -insert ThrottleInterval -integer 2 "$plist"
    /usr/bin/plutil -lint "$plist"
}

make_plist guard
make_plist supervisor
/usr/bin/codesign --force --sign - "$stage/Contents/MacOS/Guard"
/usr/bin/codesign --force --sign - "$stage"
/usr/bin/codesign --verify --deep --strict "$stage"

if [[ "$mode" == "--build-only" ]]; then
    build="$source_dir/$app_name.app"
    /usr/bin/ditto "$stage" "$build"
    /usr/bin/codesign --verify --deep --strict "$build"
    printf '%s\n' "$build"
    exit 0
fi

mkdir -p "$HOME/Applications" "$agent_dir"
/usr/bin/ditto "$stage" "$app"
/usr/bin/codesign --verify --deep --strict "$app"
for role in guard supervisor; do
    label="$prefix.$role"
    /usr/bin/install -m 644 "$work_dir/$label.plist" "$agent_dir/$label.plist"
done
printf '%s\n' "$app"
