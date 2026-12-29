#!/usr/bin/env bash
# Tools for the real toolbar popup tests on GitHub's Ubuntu: virtual screen, window manager, mouse, keyboard.
#   screen-tools.sh download DIR   fetch the packages and what they need into DIR
#   screen-tools.sh install DIR    install them from DIR without network, or from the network if that fails
set -euo pipefail
case "${1-}:$#" in
  download:2 | install:2) ;;
  *)
    echo "Usage: $0 download|install DIR" >&2
    exit 2
    ;;
esac
TOOLS=(xvfb openbox xdotool imagemagick x11-xserver-utils)
DIR=$(realpath -m "$2")
# apt gives up on a silent server after 15 s and asks again
NET=(-o Acquire::Retries=3 -o Acquire::http::Timeout=15)
# Without package sources apt can't quietly fetch something that is missing
OFFLINE=(-o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=/dev/null)

case "$1" in
  download)
    sudo apt-get clean
    sudo apt-get "${NET[@]}" update
    sudo apt-get "${NET[@]}" install -y --no-install-recommends --download-only "${TOOLS[@]}"
    mkdir -p "$DIR"
    cp /var/cache/apt/archives/*.deb "$DIR/"
    ls -l "$DIR"
    ;;
  install)
    if compgen -G "$DIR/*.deb" >/dev/null &&
      sudo apt-get "${OFFLINE[@]}" install -y --no-install-recommends "$DIR"/*.deb; then
      echo "Screen tools: installed from the downloaded packages"
      exit
    fi
    echo "::warning::Screen tools: the downloaded packages are missing or don't fit this runner, installing from the network"
    if sudo apt-get "${NET[@]}" update &&
      sudo apt-get "${NET[@]}" install -y --no-install-recommends "${TOOLS[@]}"; then
      echo "Screen tools: installed from the network"
      exit
    fi
    echo "::error::Could not install the screen tools (${TOOLS[*]}), neither from the downloaded packages nor from the network"
    exit 1
    ;;
esac
