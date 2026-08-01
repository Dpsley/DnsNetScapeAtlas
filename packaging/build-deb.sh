#!/usr/bin/env bash
set -euo pipefail

script_dir="$(dirname -- "${BASH_SOURCE[0]}")"
repo_dir="$(cd -- "$script_dir/.." && pwd)"
version="${VERSION:-}"
maintainer="${MAINTAINER:-Atlas Contributors <maintainers@example.net>}"

if [[ -z "$version" ]]; then
  version="$(sed -n 's/^\(const\|var\) version = "\([^"]*\)"/\2/p' "$repo_dir/atlas.go")"
fi

if [[ -z "$version" ]]; then
  echo "Unable to determine package version" >&2
  exit 1
fi

build_package() {
  local arch="$1"
  local binary="$repo_dir/dist/atlas-linux-$arch"
  local output="$repo_dir/dist/dnsnetscapeatlas_${version}_${arch}.deb"
  local root

  if [[ ! -f "$binary" ]]; then
    echo "Missing binary: $binary" >&2
    return 1
  fi

  root="$(mktemp -d)"
  trap 'rm -rf "$root"' RETURN

  install -Dm755 "$binary" "$root/opt/dnsnetscapeatlas/atlas"
  install -Dm644 "$repo_dir/packaging/atlas-agent.json" "$root/opt/dnsnetscapeatlas/atlas-agent.json"
  install -Dm644 "$repo_dir/packaging/dnsnetscapeatlas.service" "$root/lib/systemd/system/dnsnetscapeatlas.service"
  install -Dm644 "$repo_dir/packaging/dnsnetscapeatlas.default" "$root/etc/default/dnsnetscapeatlas"
  install -Dm644 "$repo_dir/README.md" "$root/usr/share/doc/dnsnetscapeatlas/README.md"
  install -d -m755 "$root/usr/bin" "$root/DEBIAN"
  ln -s /opt/dnsnetscapeatlas/atlas "$root/usr/bin/atlas"

  cat > "$root/DEBIAN/control" <<EOF
Package: dnsnetscapeatlas
Version: $version
Section: net
Priority: optional
Architecture: $arch
Maintainer: $maintainer
Depends: ca-certificates, iproute2
Installed-Size: $(du -sk "$root" | cut -f1)
Description: read-only infrastructure discovery and Prometheus agent
 Inventories hosts, listeners, routes, DNS views, websites, TLS, virtual
 hosts, explicit TCP endpoints, and company network flows, then exports
 bounded Prometheus metrics for Grafana.
EOF

  cat > "$root/DEBIAN/conffiles" <<'EOF'
/opt/dnsnetscapeatlas/atlas-agent.json
/etc/default/dnsnetscapeatlas
EOF

  cat > "$root/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
EOF

  cat > "$root/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = remove ] && command -v systemctl >/dev/null 2>&1; then
  systemctl stop dnsnetscapeatlas.service >/dev/null 2>&1 || true
fi
exit 0
EOF

  cat > "$root/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
EOF

  chmod 755 "$root/DEBIAN/postinst" "$root/DEBIAN/prerm" "$root/DEBIAN/postrm"
  dpkg-deb --root-owner-group --build "$root" "$output"
  trap - RETURN
  rm -rf "$root"
}

if [[ $# -eq 0 ]]; then
  set -- amd64 arm64
fi

for arch in "$@"; do
  case "$arch" in
    amd64|arm64) build_package "$arch" ;;
    *) echo "Unsupported architecture: $arch" >&2; exit 1 ;;
  esac
done
