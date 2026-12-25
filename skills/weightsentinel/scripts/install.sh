#!/usr/bin/env sh
# Install the latest weightsentinel release binary on Linux or macOS.
# Usage: curl -fsSL https://raw.githubusercontent.com/Lem4d/weightsentinel/main/skills/weightsentinel/scripts/install.sh | sh
# Override the destination with INSTALL_DIR=/some/bin.
set -eu

REPO="Lem4d/weightsentinel"
BIN="weightsentinel"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"

os="$(uname -s)"
arch="$(uname -m)"
case "$os" in
  Linux)
    target="x86_64-unknown-linux-gnu"
    archive="tar.gz"
    ;;
  Darwin)
    case "$arch" in
      arm64|aarch64) target="aarch64-apple-darwin" ;;
      x86_64) target="x86_64-apple-darwin" ;;
      *) echo "unsupported macOS architecture: $arch" >&2; exit 1 ;;
    esac
    archive="tar.gz"
    ;;
  *)
    echo "unsupported OS: $os (on Windows use scripts/install.ps1)" >&2
    exit 1
    ;;
esac

api="https://api.github.com/repos/$REPO/releases/latest"
tag="$(curl -fsSL "$api" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
if [ -z "$tag" ]; then
  echo "could not resolve the latest release tag from $api" >&2
  exit 1
fi

name="$BIN-$tag-$target.$archive"
url="https://github.com/$REPO/releases/download/$tag/$name"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "Downloading $name"
curl -fsSL -o "$tmp/$name" "$url"
curl -fsSL -o "$tmp/$name.sha256" "$url.sha256"

(
  cd "$tmp"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$name.sha256"
  else
    shasum -a 256 -c "$name.sha256"
  fi
)

tar -xzf "$tmp/$name" -C "$tmp"
mkdir -p "$INSTALL_DIR"
if command -v install >/dev/null 2>&1; then
  install -m 0755 "$tmp/$BIN" "$INSTALL_DIR/$BIN"
else
  cp "$tmp/$BIN" "$INSTALL_DIR/$BIN"
  chmod 0755 "$INSTALL_DIR/$BIN"
fi

echo "Installed $INSTALL_DIR/$BIN ($("$INSTALL_DIR/$BIN" --version))"
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) echo "Add it to your PATH: export PATH=\"$INSTALL_DIR:\$PATH\"" ;;
esac
