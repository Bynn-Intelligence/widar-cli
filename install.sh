#!/bin/sh
# Installs the latest widar CLI release for this machine, after checking its
# checksum: into $WIDAR_INSTALL_DIR when set, else /usr/local/bin when it can
# be written, else ~/.local/bin.
set -eu
repo=Bynn-Intelligence/widar-cli
if [ -n "${WIDAR_INSTALL_DIR:-}" ]; then
  dir=$WIDAR_INSTALL_DIR
elif [ -w /usr/local/bin ]; then
  dir=/usr/local/bin
else
  dir=$HOME/.local/bin
fi
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case $(uname -m) in
  x86_64 | amd64) arch=amd64 ;;
  arm64 | aarch64) arch=arm64 ;;
  *) echo "widar: no build for $(uname -m)" >&2; exit 1 ;;
esac
if command -v sha256sum >/dev/null 2>&1; then
  check="sha256sum -c -"
elif command -v shasum >/dev/null 2>&1; then
  check="shasum -a 256 -c -"
else
  echo "widar: sha256sum or shasum is needed to check the download" >&2; exit 1
fi
tag=$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1)
[ -n "$tag" ] || { echo "widar: no release found" >&2; exit 1; }
name="widar_${tag#v}_${os}_${arch}.tar.gz"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/$name" "https://github.com/$repo/releases/download/$tag/$name"
curl -fsSL -o "$tmp/checksums.txt" "https://github.com/$repo/releases/download/$tag/checksums.txt"
(cd "$tmp" && grep " $name\$" checksums.txt | $check) >/dev/null || { echo "widar: checksum does not match" >&2; exit 1; }
tar -xzf "$tmp/$name" -C "$tmp" widar
mkdir -p "$dir"
cp "$tmp/widar" "$dir/widar"
chmod 0755 "$dir/widar"
echo "widar $tag installed in $dir"
case ":$PATH:" in
  *":$dir:"*) ;;
  *) echo "Add $dir to your PATH to run widar." ;;
esac
