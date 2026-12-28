#!/bin/sh
# Virtual screen, window manager (so focus is real), then the proof
set -e
Xvfb :99 -screen 0 1280x900x24 >/dev/null 2>&1 &
export DISPLAY=:99
unset WAYLAND_DISPLAY
sleep 1
openbox >/dev/null 2>&1 &
sleep 1
exec timeout 240 node $NODE_FLAGS "$(dirname "$0")/run.mjs" "$@"
