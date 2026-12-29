#!/bin/sh
# Install the aptX Adaptive (R3) codec plugin into the user spa dir —
# the no-patch slot design: the user dir wins the SPA_PLUGIN_DIR load
# order, so PipeWire loads ours in place of the system aptX plugin.
#
#   ./install-plugin.sh            # install (release build first)
#   ./install-plugin.sh --remove   # uninstall (plugin + drop-in)
#
# Requirements (build host): pipewire-devel (spa headers), cc,
# bluez-libs-devel (the vendored LTV writer's htobs/htobl). Runtime:
# PipeWire/WirePlumber 1.6.x (SPA_VERSION_BLUEZ5_CODEC_MEDIA 16).
#
# THE SPA_PLUGIN_DIR GOTCHA (found the hard way, 2026-12-29): the env
# var REPLACES the whole plugin search path — it is NOT prepended. A
# user-dir-only value starves the system plugins and wireplumber
# SEGVs at startup ("can't make support.system handle" → NULL deref
# in wp_core_constructed). The drop-in below therefore lists the user
# dir FIRST (it wins the aptx slot), then the system dir.
set -eu

cd "$(dirname "$0")/../../.."

DEST="${HOME}/.local/lib/spa-0.2/bluez5"
SO="libspa-codec-bluez5-aptx.so"
DROPIN="${HOME}/.config/systemd/user/wireplumber.service.d/10-aptx-r3.conf"

if [ "${1:-}" = "--remove" ]; then
    rm -f "${DEST}/${SO}" "$DROPIN"
    # prune the empty drop-in dir if we created it
    rmdir -p "$(dirname "$DROPIN")" 2>/dev/null || true
    systemctl --user daemon-reload 2>/dev/null || true
    echo "removed ${DEST}/${SO} and the drop-in"
    echo "restart:  systemctl --user restart wireplumber"
    exit 0
fi

cargo build --release -p aptx-pw-plugin
BUILT="target/release/libaptx_pw_plugin.so"
[ -f "$BUILT" ] || { echo "missing $BUILT (Linux + spa headers required)" >&2; exit 1; }

mkdir -p "$DEST"
cp "$BUILT" "${DEST}/${SO}"

# The system spa dir (distro layout varies; the first existing one).
SYS_SPA=""
for d in /usr/lib64/spa-0.2 /usr/lib/spa-0.2 /usr/lib/x86_64-linux-gnu/spa-0.2; do
    if [ -d "$d" ]; then
        SYS_SPA="$d"
        break
    fi
done
[ -n "$SYS_SPA" ] || { echo "no system spa dir found — refusing to write a drop-in that would starve the system plugins" >&2; exit 1; }

mkdir -p "$(dirname "$DROPIN")"
cat > "$DROPIN" <<EOF
# Written by aptx-pw-plugin's install-plugin.sh — see the script header
# for why BOTH dirs are listed (the env var replaces, not prepends).
[Service]
Environment=SPA_PLUGIN_DIR=%h/.local/lib/spa-0.2:$SYS_SPA
EOF

systemctl --user daemon-reload 2>/dev/null || true

echo "installed ${DEST}/${SO}"
echo "wrote ${DROPIN} (user dir first, then ${SYS_SPA})"
echo
echo "NOTE (v1): the system aptX plugin is shadowed, not passed"
echo "through yet — non-Adaptive headsets lose the aptX/aptX-HD"
echo "profiles (AAC/SBC/LDAC unaffected). The passthrough dlopen is"
echo "the next shim step."
echo
echo "restart:  systemctl --user restart wireplumber"
echo "check:    the wireplumber process maps should list"
echo "          libspa-codec-bluez5-aptx.so (ours) AND the system"
echo "          codecs; with an Adaptive headset paired, wpctl shows"
echo "          the aptx_adaptive profiles."