# Vendored PipeWire bluez5 codec-plugin sources

Pinned to PipeWire **1.6.12** (tag `1.6.12`, raw.githubusercontent,
fetched 2026-12-29 — byte sizes verified against the GitHub contents
API). These are the plugin skeleton + caps definitions the aptX
codec plugin builds against; the aptX-R3 plugin (`../src/codec_aptx_r3.c`)
is our code, everything here is upstream's, kept verbatim:

| file | origin | license |
|---|---|---|
| `media-codecs.h` | spa/plugins/bluez5 (Wim Taymans) | MIT |
| `media-codecs.c` | spa/plugins/bluez5 (BlueALSA-derived, Arkadiusz Bokowy) | MIT |
| `a2dp-codec-caps.h` | spa/plugins/bluez5 (BlueZ-derived) | LGPL-2.1+ |
| `bap-codec-caps.h` | spa/plugins/bluez5 (Collabora) | MIT |
| `rtp.h` | spa/plugins/bluez5 (BlueZ-derived) | LGPL-2.1+ |

The LGPL headers are constant/struct definitions carried with their
original notices intact. Bump deliberately: `SPA_VERSION_BLUEZ5_CODEC_MEDIA`
is **16** here (17 on master — the private interface grows per
release; the build must match the host's PipeWire).