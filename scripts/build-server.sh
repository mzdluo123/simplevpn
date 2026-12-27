#!/bin/sh
# Builds the static server binary: dist/tunnel-server
set -eu
cd "$(dirname "$0")/.."
target=x86_64-unknown-linux-musl
if command -v musl-gcc >/dev/null; then
    cargo build --release --locked -p tunnel-server --target $target
else
    docker run --rm -v "$PWD:/src" -w /src -e CARGO_TARGET_DIR=/src/target/musl \
        ${https_proxy:+--network host -e https_proxy="$https_proxy"} rust:1.88-alpine sh -c "
            apk add -q musl-dev &&
            cargo build --release --locked -p tunnel-server --target $target &&
            chown -R $(id -u):$(id -g) target/musl"
    export CARGO_TARGET_DIR=target/musl
fi
mkdir -p dist
cp ${CARGO_TARGET_DIR:-target}/$target/release/tunnel-server dist/
