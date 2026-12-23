#!/bin/bash
# Build a deb that carries a signed ShieldOps agent release.
# The package is not an update by itself: postinst verifies the signed bundle
# and removes the binary if verification fails.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BINARY="${1:?usage: build-deb.sh <binary> <trust-dir> <version> <out-dir>}"
TRUST="${2:?trust dir}"
VERSION="${3:?version}"
OUT="${4:?out dir}"
STAGE="$(mktemp -d)"
PKG="$STAGE/shieldops-agent_${VERSION}_amd64"

mkdir -p "$PKG/DEBIAN" "$PKG/usr/lib/shieldops-agent" "$PKG/etc/systemd/system" "$OUT"
install -m 0755 "$BINARY" "$PKG/usr/lib/shieldops-agent/shieldops-agent"
"$BINARY" release pack --binary "$BINARY" --version "$VERSION" --out "$PKG/usr/lib/shieldops-agent/release" --trust-dir "$TRUST"
cp "$TRUST/release.pub" "$PKG/usr/lib/shieldops-agent/release.pub"
install -m 0644 "$ROOT/deploy/systemd/shieldops-agent.service" "$PKG/etc/systemd/system/shieldops-agent.service"

cat > "$PKG/DEBIAN/control" <<EOF
Package: shieldops-agent
Version: ${VERSION}
Architecture: amd64
Maintainer: ShieldOps
Description: ShieldOps AI Agent Security observation service
EOF

cat > "$PKG/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
BIN=/usr/lib/shieldops-agent/shieldops-agent
install -d -m 0700 /var/lib/shieldops-agent/trust
if [ ! -f /var/lib/shieldops-agent/trust/release.pub ]; then
  install -m 0644 /usr/lib/shieldops-agent/release.pub /var/lib/shieldops-agent/trust/release.pub
fi
if ! "$BIN" release verify --package /usr/lib/shieldops-agent/release --trust-dir /var/lib/shieldops-agent/trust; then
  rm -f "$BIN"
  echo "signed release verification failed" >&2
  exit 1
fi
chmod 0755 /usr/lib/shieldops-agent
chown root:root /usr/lib/shieldops-agent /usr/lib/shieldops-agent/shieldops-agent
EOF
chmod 0755 "$PKG/DEBIAN/postinst"

dpkg-deb --build "$PKG" "$OUT/shieldops-agent_${VERSION}_amd64.deb"
rm -rf "$STAGE"
