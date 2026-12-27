#!/bin/sh
# Installs or upgrades the server on Debian or Ubuntu. Run as root:
#   deploy/install.sh path/to/tunnel-server
set -eu
binary=$1
here=$(dirname "$0")

apt-get install -y procps unbound
id tunnel >/dev/null 2>&1 || useradd --system --home-dir /var/lib/tunnel --shell /usr/sbin/nologin tunnel
install -d -o tunnel -g tunnel -m 0700 /var/lib/tunnel
install -d -o root -g tunnel -m 0750 /etc/tunnel
install -m 0755 "$binary" /usr/local/bin/tunnel-server
install -m 0755 "$here/tunnel-backup.sh" /usr/local/bin/tunnel-backup.sh
install -m 0644 "$here/tunnel-server.service" "$here/tunnel-backup.service" "$here/tunnel-backup.timer" /etc/systemd/system/
install -m 0644 "$here/90-tunnel.conf" /etc/sysctl.d/90-tunnel.conf
install -m 0644 "$here/unbound.conf" /etc/unbound/unbound.conf.d/tunnel.conf
for file in server.toml client.json; do
    [ -e "/etc/tunnel/$file" ] || install -m 0640 -g tunnel "$here/$file" "/etc/tunnel/$file"
done

sysctl --system >/dev/null
systemctl restart unbound
systemctl daemon-reload
if [ -e /etc/tunnel/server.key ]; then
    systemctl enable tunnel-server
    systemctl restart tunnel-server
else
    tunnel-server keygen
    systemctl enable --now tunnel-server
    echo "Next: put the public key and your endpoint into /etc/tunnel/client.json, then run"
    echo "  tunnel-server config publish && tunnel-server user add <name> && tunnel-server bootstrap"
fi
