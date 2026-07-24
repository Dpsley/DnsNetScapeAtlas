#!/usr/bin/env bash
set -euo pipefail

script_dir="$(dirname -- "${BASH_SOURCE[0]}")"
repo_dir="$(cd -- "$script_dir/.." && pwd)"
version="${VERSION:-}"
arch="${1:-amd64}"

if [[ -z "$version" ]]; then
  version="$(sed -n 's/^\(const\|var\) version = "\([^"]*\)"/\2/p' "$repo_dir/atlas.go")"
fi

if [[ -z "$version" ]]; then
  echo "Unable to determine package version" >&2
  exit 1
fi

case "$arch" in
  amd64) ;;
  *) echo "Unsupported Windows architecture: $arch" >&2; exit 1 ;;
esac

binary="$repo_dir/dist/atlas-windows-$arch.exe"
output="$repo_dir/dist/dnsnetscapeatlas_${version}_windows_${arch}.zip"
if [[ ! -f "$binary" ]]; then
  echo "Missing binary: $binary" >&2
  exit 1
fi

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
install -Dm755 "$binary" "$root/atlas.exe"
install -Dm644 "$repo_dir/packaging/atlas-agent.json" "$root/atlas-agent.json"
install -Dm644 "$repo_dir/packaging/windows/install-agent.ps1" "$root/install-agent.ps1"
install -Dm644 "$repo_dir/packaging/windows/uninstall-agent.ps1" "$root/uninstall-agent.ps1"
install -Dm644 "$repo_dir/README.md" "$root/README.md"

python3 - "$root" "$output" <<'PY'
from pathlib import Path
import sys
import zipfile

root = Path(sys.argv[1])
output = Path(sys.argv[2])
with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
    for path in sorted(root.rglob("*")):
        if path.is_file():
            archive.write(path, path.relative_to(root).as_posix())
PY
