#!/usr/bin/env sh
set -eu

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
esac

BIN_DIR="${HOME}/.bastion/bin"
mkdir -p "$BIN_DIR"
URL="https://github.com/sebian-lab/bastion/releases/latest/download/bastion-${OS}-${ARCH}"
echo "Downloading Bastion from $URL..."
curl -fsSL "$URL" -o "${BIN_DIR}/bastion"
chmod +x "${BIN_DIR}/bastion"

echo "Bastion installed to ${BIN_DIR}/bastion"
echo "Add to PATH: export PATH=\"\$HOME/.bastion/bin:\$PATH\""
