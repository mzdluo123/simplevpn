#!/usr/bin/env bash
# Builds the core for Apple platforms and then the app. Runs on macOS with Xcode, CocoaPods,
# Flutter and rustup.
#
#   scripts/build-apple.sh core                          # only Tunnel.xcframework
#   scripts/build-apple.sh ios --export-method ad-hoc    # more arguments go to `flutter build ipa`
#   scripts/build-apple.sh macos                         # … to `flutter build macos`
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
    sed -n '2,8s/^# \{0,1\}//p' "$0" >&2
    exit 2
}

platform=${1:-}
case $platform in
    core | ios | macos) shift ;;
    *) usage ;;
esac

# Must match the deployment targets in app/apple/configure_xcode.rb.
export IPHONEOS_DEPLOYMENT_TARGET=15.0
export MACOSX_DEPLOYMENT_TARGET=12.0

device=aarch64-apple-ios
simulator=(aarch64-apple-ios-sim x86_64-apple-ios)
mac=(aarch64-apple-darwin x86_64-apple-darwin)

rustup target add "$device" "${simulator[@]}" "${mac[@]}"
for target in "$device" "${simulator[@]}" "${mac[@]}"; do
    cargo rustc --release --locked -p tunnel-ffi --lib --crate-type staticlib --target "$target"
done

target_dir=${CARGO_TARGET_DIR:-target}
work=$target_dir/apple
rm -rf "$work"
mkdir -p "$work"/{include,simulator,macos}
cp crates/ffi/include/tunnel.h app/apple/Tunnel/module.modulemap "$work/include/"

# One library per platform, for all of its processors.
merge() {
    local output=$1 target libraries=()
    shift
    for target in "$@"; do
        libraries+=("$target_dir/$target/release/libtunnel.a")
    done
    lipo -create "${libraries[@]}" -output "$output"
}
merge "$work/simulator/libtunnel.a" "${simulator[@]}"
merge "$work/macos/libtunnel.a" "${mac[@]}"

framework=app/apple/Frameworks/Tunnel.xcframework
rm -rf "$framework"
mkdir -p "$(dirname "$framework")"
xcodebuild -create-xcframework \
    -library "$target_dir/$device/release/libtunnel.a" -headers "$work/include" \
    -library "$work/simulator/libtunnel.a" -headers "$work/include" \
    -library "$work/macos/libtunnel.a" -headers "$work/include" \
    -output "$framework"

cd app
case $platform in
    ios) flutter build ipa --release "$@" ;;
    macos) flutter build macos --release "$@" ;;
esac
