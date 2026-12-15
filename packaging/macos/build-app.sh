#!/bin/bash
# Build a universal Finder application around an already-signed AgentDog CLI.
# Usage: build-app.sh CLI OUTPUT.app BUNDLE_ID VERSION SIGN_IDENTITY
set -euo pipefail
cli=$1
app=$2
bundle_id=$3
version=$4
identity=$5
src=$(cd "$(dirname "$0")" && pwd)
test ! -e "$app"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$app/Contents/"{MacOS,Resources,Helpers}
cp "$cli" "$app/Contents/Helpers/agentdog"
for arch in arm64 x86_64; do
    xcrun swiftc -O -target "$arch-apple-macos11.0" "$src/main.swift" "$src/SourceLights.swift" -o "$tmp/$arch"
done
lipo -create "$tmp/arm64" "$tmp/x86_64" -output "$app/Contents/MacOS/AgentDog"
mkdir "$tmp/AgentDog.iconset"
for size in 16 32 128 256 512; do
    for scale in 1 2; do
        suffix=""
        if [ "$scale" = 2 ]; then suffix="@2x"; fi
        px=$((size * scale))
        sips -z "$px" "$px" "$src/../../website/assets/agentdog-icon.png" --out "$tmp/AgentDog.iconset/icon_${size}x${size}${suffix}.png" >/dev/null
    done
done
iconutil -c icns "$tmp/AgentDog.iconset" -o "$app/Contents/Resources/AgentDog.icns"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleExecutable</key><string>AgentDog</string>
<key>CFBundleIdentifier</key><string>$bundle_id</string>
<key>CFBundleName</key><string>AgentDog</string>
<key>CFBundleShortVersionString</key><string>$version</string>
<key>CFBundleVersion</key><string>$version</string>
<key>CFBundleIconFile</key><string>AgentDog.icns</string>
<key>LSMinimumSystemVersion</key><string>11.0</string>
</dict></plist>
PLIST
codesign --force --options runtime --timestamp --sign "$identity" "$app"
codesign --verify --deep --strict --all-architectures "$app"
