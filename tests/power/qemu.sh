#!/bin/bash
# Boot a disposable Debian amd64 initramfs. Only the serial port leaves the VM.
set -euo pipefail
cd "$(dirname "$0")/../.."
kernel=${KERNEL_DIR:-target/power/kernel}
bin=${BIN_DIR:-target/release}
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root"/{bin,dev,proc,sys,run,tmp,usr/lib,tests/{e2e,power}}
cp /usr/bin/busybox /usr/bin/ip /usr/sbin/tc "$root/bin/"
cp --parents /usr/lib/x86_64-linux-gnu/tc/normal.dist "$root"
cp "$bin"/tunnel-{cli,server} "$root/bin/"
cp tests/e2e/run.py "$root/tests/e2e/"
cp tests/power/guest.py "$root/tests/power/"
cp tests/power/init "$root/init"
chmod +x "$root/init"
printf '%s\n' "$@" > "$root/args"
python=$(readlink -f /usr/bin/python3)
stdlib=/usr/lib/${python##*/}
cp "$python" "$root/bin/python3"
cp -r "$stdlib" "$root/usr/lib/"
# Include the dynamic loader and libraries needed by Python extension modules too.
ldd /usr/bin/ip /usr/sbin/tc "$python" "$stdlib"/lib-dynload/*.so "$bin"/tunnel-{cli,server} |
    awk '/^\t/ {for(i=1;i<=NF;i++) if ($i ~ /^\//) print $i}' | sort -u |
    xargs cp -L --parents -t "$root"
for module in tun veth sch_netem; do
    xz -dc "$(find "$kernel/usr/lib/modules" -name "$module.ko.xz")" > "$root/$module.ko"
done
(cd "$root" && find . ! -path ./image -print0 | cpio --quiet -o -0 -H newc) > "$root/image"
limit=240
if [[ ${1:-} == standby ]]; then limit=4200; fi
timeout "${TIMEOUT:-$limit}" qemu-system-x86_64 -accel tcg -cpu max -m 768 -nodefaults -no-reboot \
    -display none -serial stdio -nic none -kernel "$kernel"/boot/vmlinuz-* -initrd "$root/image" \
    -append 'console=ttyS0 quiet panic=1' | tr -d '\r' | tee "$root/console" >&2
grep '^POWER ' "$root/console" | cut -d' ' -f2-
