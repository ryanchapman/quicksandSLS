#!/bin/sh
# Builds build/QuicksandSLS.app (universal, ad-hoc signed). Requires Xcode CLT.
set -eu
cd "$(dirname "$0")"

APP=build/QuicksandSLS.app
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" build/obj

MIN=14.0
for ARCH in arm64 x86_64; do
  clang -O2 -Wall -Wextra -arch "$ARCH" -mmacosx-version-min=$MIN \
    -o "build/obj/launcher-$ARCH" Launcher/launcher.c
  swiftc -O -swift-version 5 -parse-as-library \
    -target "$ARCH-apple-macosx$MIN" \
    -o "build/obj/QuicksandSLS-$ARCH" Sources/*.swift
done

lipo -create build/obj/launcher-arm64 build/obj/launcher-x86_64 \
  -output "$APP/Contents/Resources/sandboxer-launcher"
lipo -create build/obj/QuicksandSLS-arm64 build/obj/QuicksandSLS-x86_64 \
  -output "$APP/Contents/MacOS/QuicksandSLS"
cp Support/Info.plist "$APP/Contents/Info.plist"
# Stamp the commit and build date; the About panel shows them as
# "Version 1.0 (<commit>)" with "Built <date>" underneath.
COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
if [ "$COMMIT" != unknown ] && [ -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]; then
  COMMIT="$COMMIT-dirty"
fi
plutil -replace CFBundleVersion -string "$COMMIT" "$APP/Contents/Info.plist"
plutil -replace NSHumanReadableCopyright -string "Built $(date '+%Y-%m-%d %H:%M %Z')" \
  "$APP/Contents/Info.plist"
# App icon (regenerate with: swift Support/make-icon.swift Support/AppIcon.icns)
cp Support/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
# Built-in profiles: Profiles/<id>/{profile.json,policy.sb}
cp -R Profiles "$APP/Contents/Resources/Profiles"

codesign --force --sign - "$APP/Contents/Resources/sandboxer-launcher"
codesign --force --sign - "$APP"
echo "Built $APP"
