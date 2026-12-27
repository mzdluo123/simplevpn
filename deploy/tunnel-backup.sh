#!/bin/sh
# Encrypted backup of everything that cannot be recreated. Losing the private key forces every
# device to import a new bootstrap configuration.
#
#   tunnel-backup.sh <age recipient> <directory>
set -eu
umask 077
recipient=$1
target=$2
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tunnel-server backup > "$work/tunnel.db"
cp -p /etc/tunnel/server.toml /etc/tunnel/client.json /etc/tunnel/*.key "$work/"
file="$target/tunnel-$(date +%Y%m%d).tar.age"
tar -C "$work" -c . | age -r "$recipient" > "$file.new"
mv "$file.new" "$file"
find "$target" -name 'tunnel-*.tar.age' -mtime +30 -delete
