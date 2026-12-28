#!/bin/sh
# Virtual screen and window manager (so focus is real), then the test
set -e
[ -e /tmp/.X99-lock ] || Xvfb :99 -screen 0 1280x900x24 >/dev/null 2>&1 &
export DISPLAY=:99
unset WAYLAND_DISPLAY
sleep 1
xsetroot -solid '#00c000' # like the test page, so the end of the popup shows outside a small window too
openbox >/dev/null 2>&1 &
sleep 1
exec node "$(dirname "$0")/test-toolbar-popup.mjs" "$@"
