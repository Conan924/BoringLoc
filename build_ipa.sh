#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

# SwiftProtobuf 1.38.1 uses Swift 6.2 `nonisolated` type modifiers. The SDK here
# is Xcode 16.2 / Swift 6.0, which rejects them; strip them (they are no-ops
# under the Swift 5 language mode used by this project).
if grep -Rqs 'nonisolated ' Pods/SwiftProtobuf/Sources/SwiftProtobuf; then
  find Pods/SwiftProtobuf/Sources/SwiftProtobuf -name '*.swift' -print0 | \
    xargs -0 sed -i '' 's/nonisolated //g'
fi

SDK=iphoneos
CONF=Release
SYM="$PWD/build/targetbuild"
OBJ="$PWD/build/obj"

# Build CocoaPods dependencies and the app in project-target mode. This avoids
# a simulator-runtime requirement from `-workspace -scheme` destination lookup
# (there is no simulator runtime installed here; iphoneos SDK is present).
xcodebuild -project Pods/Pods.xcodeproj -target Pods-WLocApp-iOS -configuration "$CONF" -sdk "$SDK" \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO SYMROOT="$SYM" OBJROOT="$OBJ" build >/tmp/wloc-pods-app.log 2>&1
xcodebuild -project Pods/Pods.xcodeproj -target Pods-WLocTunnel-iOS -configuration "$CONF" -sdk "$SDK" \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO SYMROOT="$SYM" OBJROOT="$OBJ" build >/tmp/wloc-pods-tunnel.log 2>&1
xcodebuild -project WLocApp.xcodeproj -target WLocApp-iOS -configuration "$CONF" -sdk "$SDK" \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO SYMROOT="$SYM" OBJROOT="$OBJ" build >/tmp/wloc-app-build.log 2>&1

APP="$SYM/$CONF-iphoneos/WLocApp-iOS.app"
[ -x "$APP/WLocApp-iOS" ] || { echo "missing app binary"; exit 1; }
[ -x "$APP/PlugIns/WLocTunnel-iOS.appex/WLocTunnel-iOS" ] || { echo "missing tunnel appex"; exit 1; }

rm -rf build/ipa
mkdir -p build/ipa/Payload
ditto "$APP" "build/ipa/Payload/BoringLoc.app"
rm -f build/BoringLoc-unsigned.ipa
(cd build/ipa && COPYFILE_DISABLE=1 zip -qry ../BoringLoc-unsigned.ipa Payload)
echo "Built: build/BoringLoc-unsigned.ipa"
