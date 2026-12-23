#!/bin/sh
# Installs Cryptarch for the current user. Remove it again with: ./install.sh --remove
set -eu
cd "$(dirname "$0")"
bin="$HOME/.local/bin"
data="${XDG_DATA_HOME:-$HOME/.local/share}"
if [ "${1:-}" = "--remove" ]; then
    rm -f "$bin/cryptarch" "$bin/cryptarch-bridge" "$data/applications/cryptarch.desktop" \
        "$data/icons/hicolor/256x256/apps/cryptarch.png"
    rm -rf "$data/cryptarch-extension"
    echo "Removed. Your settings and local vault copy are still in $data/Cryptarch."
    exit 0
fi
mkdir -p "$bin" "$data/applications" "$data/icons/hicolor/256x256/apps" "$data/cryptarch-extension"
install -m755 cryptarch "$bin/"
# Part of cryptarch itself since 0.10.1.
rm -f "$bin/cryptarch-bridge"
sed "s|^Exec=cryptarch|Exec=\"$bin/cryptarch\"|" cryptarch.desktop > "$data/applications/cryptarch.desktop"
install -m644 cryptarch.png "$data/icons/hicolor/256x256/apps/"
cp -r extension/. "$data/cryptarch-extension/"
echo "Installed. Start Cryptarch from your app menu, or run $bin/cryptarch"
echo "Browser extension folder: $data/cryptarch-extension"
