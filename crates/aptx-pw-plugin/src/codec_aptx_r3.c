/*
 * aptX Adaptive/Lossless (R3) — the PipeWire bluez5 media codec plugin.
 *
 * The v1 slot design follows theacrat/aptx-linux's no-patch shape
 * (ADRs 0003/0004 of that design, surveyed 2026-12-29):
 *
 *  - the plugin installs as libspa-codec-bluez5-aptx.so in the USER
 *    spa dir (~/.local/lib/spa-0.2/bluez5/), which wins the
 *    SPA_PLUGIN_DIR load order over the system plugin;
 *  - the factory name stays "aptx" (the codec-loader asks for
 *    api.codec.bluez5.media.<name> matching the FILE name);
 *  - the OWNER entry borrows the APTX_HD codec id and the ALIAS
 *    borrows APTX — one "aptx_adaptive" endpoint, the sbc/sbc_xq
 *    pattern. The owner is the entry with fill_caps; a fresh
 *    connection binds the owner (bluez5-dbus.c: media_endpoint_to_codec
 *    skips every entry without fill_caps when no codec was switched);
 *  - the caps are the standard a2dp_aptx_hd_t (vendor 0xd7/0x24,
 *    48 kHz, stereo) — the v1 scope is the capture-verified 48 kHz
 *    route, so the frequency table carries 48000 only.
 *
 * The encode backend is the Rust crate (src/lib.rs): S24 stereo PCM
 * in, real multi-band R3 packets out through CodecSession480 (the
 * operating-point chain: two-call front → WBA/field-write drives →
 * Wr2Pkt). v2 emits one vendor-shaped packet per 20 ms frame; the
 * byte-exact alignment lands with the nu_dq table extraction.
 *
 * TODO (v2): the passthrough dlopen of the system aptX plugin (the
 * real aptx_ll/aptx_ll_duplex codecs exported after ours) — without
 * it, non-Adaptive headsets simply lack the aptX profiles (AAC/SBC/
 * LDAC unaffected).
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <spa/param/audio/format.h>
#include <spa/param/audio/format-utils.h>

#include "rtp.h"
#include "media-codecs.h"

/* --- the Rust backend (src/lib.rs, #[no_mangle] exports) --- */

struct r3_backend;

extern struct r3_backend *aptx_r3_backend_new(void);
extern void aptx_r3_backend_free(struct r3_backend *b);
extern size_t aptx_r3_block_size(void);
extern long aptx_r3_encode(struct r3_backend *b, const void *src, size_t src_len,
	void *dst, size_t dst_len, size_t *dst_out, int *need_flush);

struct impl {
	struct r3_backend *b;
	size_t mtu;
};

/* --- negotiation (the standard aptX HD caps, 48 kHz stereo) --- */

static int codec_fill_caps(const struct media_codec *codec, uint32_t flags,
		const struct spa_dict *settings, uint8_t caps[A2DP_MAX_CAPS_SIZE])
{
	const a2dp_aptx_hd_t conf = {
		.info = codec->vendor,
		.frequency = APTX_HD_SAMPLING_FREQ_48000,
		.channel_mode = APTX_HD_CHANNEL_MODE_STEREO,
		.rfa = 0,
	};

	if (sizeof(conf) > A2DP_MAX_CAPS_SIZE)
		return -EINVAL;
	memcpy(caps, &conf, sizeof(conf));
	return sizeof(conf);
}

static const struct media_codec_config aptx_frequencies[] = {
	{ APTX_HD_SAMPLING_FREQ_48000, 48000, 3 },
};

static int codec_select_config(const struct media_codec *codec, uint32_t flags,
		const void *caps, size_t caps_size,
		const struct media_codec_audio_info *info,
		const struct spa_dict *global_settings, uint8_t config[A2DP_MAX_CAPS_SIZE],
		void **config_data)
{
	a2dp_aptx_hd_t conf;
	int i;

	if (caps_size < sizeof(conf))
		return -EINVAL;

	memcpy(&conf, caps, sizeof(conf));

	if (codec->vendor.vendor_id != conf.info.vendor_id ||
	    codec->vendor.codec_id != conf.info.codec_id)
		return -ENOTSUP;

	if ((i = media_codec_select_config(aptx_frequencies,
					  sizeof(aptx_frequencies) / sizeof(aptx_frequencies[0]),
					  conf.frequency,
					  info ? info->rate : A2DP_CODEC_DEFAULT_RATE)) < 0)
		return -ENOTSUP;
	conf.frequency = aptx_frequencies[i].config;

	if (conf.channel_mode & APTX_HD_CHANNEL_MODE_STEREO)
		conf.channel_mode = APTX_HD_CHANNEL_MODE_STEREO;
	else
		return -ENOTSUP;

	memcpy(config, &conf, sizeof(conf));
	return sizeof(conf);
}

static int codec_enum_config(const struct media_codec *codec, uint32_t flags,
		const void *caps, size_t caps_size, uint32_t id, uint32_t idx,
		struct spa_pod_builder *b, struct spa_pod **param)
{
	a2dp_aptx_hd_t conf;
	struct spa_pod_frame f[1];
	uint32_t position[2];

	if (caps_size < sizeof(conf))
		return -EINVAL;

	memcpy(&conf, caps, sizeof(conf));

	if (idx > 0)
		return 0;
	if (!(conf.frequency & APTX_HD_SAMPLING_FREQ_48000))
		return -EINVAL;

	spa_pod_builder_push_object(b, f, SPA_TYPE_OBJECT_Format, id);
	spa_pod_builder_add(b,
			SPA_FORMAT_mediaType,      SPA_POD_Id(SPA_MEDIA_TYPE_audio),
			SPA_FORMAT_mediaSubtype,   SPA_POD_Id(SPA_MEDIA_SUBTYPE_raw),
			SPA_FORMAT_AUDIO_format,   SPA_POD_Id(SPA_AUDIO_FORMAT_S24),
			SPA_FORMAT_AUDIO_rate,     SPA_POD_Int(48000),
			0);
	if (conf.channel_mode & APTX_HD_CHANNEL_MODE_STEREO) {
		position[0] = SPA_AUDIO_CHANNEL_FL;
		position[1] = SPA_AUDIO_CHANNEL_FR;
		spa_pod_builder_add(b,
				SPA_FORMAT_AUDIO_channels, SPA_POD_Int(2),
				SPA_FORMAT_AUDIO_position, SPA_POD_Array(sizeof(uint32_t),
					SPA_TYPE_Id, 2, position),
				0);
	} else {
		spa_pod_builder_add(b,
				SPA_FORMAT_AUDIO_channels, SPA_POD_CHOICE_RANGE_Int(2, 1, 2),
				0);
	}

	*param = spa_pod_builder_pop(b, f);
	return *param == NULL ? -EIO : 1;
}

/* --- the encode lifecycle (the Rust backend) --- */

static void *codec_init(const struct media_codec *codec, uint32_t flags,
		void *config, size_t config_len, const struct spa_audio_info *info,
		void *props, size_t mtu)
{
	struct impl *this;
	a2dp_aptx_hd_t conf;

	if (config_len < sizeof(conf)) {
		errno = EINVAL;
		return NULL;
	}
	memcpy(&conf, config, sizeof(conf));
	if (!(conf.frequency & APTX_HD_SAMPLING_FREQ_48000)) {
		errno = EINVAL;
		return NULL;
	}

	if (info->media_type != SPA_MEDIA_TYPE_audio ||
	    info->media_subtype != SPA_MEDIA_SUBTYPE_raw ||
	    info->info.raw.format != SPA_AUDIO_FORMAT_S24 ||
	    info->info.raw.channels != 2) {
		errno = EINVAL;
		return NULL;
	}

	if ((this = calloc(1, sizeof(struct impl))) == NULL)
		return NULL;
	if ((this->b = aptx_r3_backend_new()) == NULL) {
		free(this);
		errno = ENOMEM;
		return NULL;
	}
	this->mtu = mtu;
	return this;
}

static void codec_deinit(void *data)
{
	struct impl *this = data;

	aptx_r3_backend_free(this->b);
	free(this);
}

static int codec_get_block_size(void *data)
{
	return (int)aptx_r3_block_size();
}

static uint64_t codec_get_interval(void *data)
{
	/* One operating-point frame per packet: 2 × 10 ms halves
	 * (960 stereo frames = 20 ms at 48 kHz — the COMP=480 route's
	 * two-call frame). */
	return 20000000ull;
}

static int codec_start_encode(void *data,
		void *dst, size_t dst_size, uint16_t seqnum, uint32_t timestamp)
{
	/* v1: no RTP header — the R3 packet is the wire unit (the
	 * packetization round decides the RTP framing; the upstream
	 * classic path also starts header-less). */
	(void)dst; (void)dst_size; (void)seqnum; (void)timestamp;
	return 0;
}

static int codec_encode(void *data,
		const void *src, size_t src_size,
		void *dst, size_t dst_size,
		size_t *dst_out, int *need_flush)
{
	struct impl *this = data;
	long consumed;

	consumed = aptx_r3_encode(this->b, src, src_size, dst, dst_size, dst_out, need_flush);
	return (int)consumed;
}

static int codec_reduce_bitpool(void *data)
{
	return -ENOTSUP;
}

static int codec_increase_bitpool(void *data)
{
	return -ENOTSUP;
}

static void codec_get_delay(void *data, uint32_t *encoder, uint32_t *decoder)
{
	/* TODO (packetization round): the R3 route's real encoder delay
	 * — 0 until measured (the upstream classic aptX uses 90). */
	if (encoder)
		*encoder = 0;
	if (decoder)
		*decoder = 0;
}

/* --- the codec entries (owner + alias, one endpoint) --- */

#define R3_CODEC_COMMON						\
	.kind = MEDIA_CODEC_A2DP,					\
	.codec_id = A2DP_CODEC_VENDOR,				\
	.endpoint_name = "aptx_adaptive",				\
	.select_config = codec_select_config,			\
	.enum_config = codec_enum_config,				\
	.init = codec_init,						\
	.deinit = codec_deinit,					\
	.get_block_size = codec_get_block_size,			\
	.get_interval = codec_get_interval,			\
	.start_encode = codec_start_encode,			\
	.encode = codec_encode,					\
	.reduce_bitpool = codec_reduce_bitpool,			\
	.increase_bitpool = codec_increase_bitpool,		\
	.get_delay = codec_get_delay

/* The owner: borrows the APTX_HD id; the ONLY entry with fill_caps,
 * so a fresh connection binds it (ADR 0003). */
static const struct media_codec codec_aptx_adaptive = {
	R3_CODEC_COMMON,
	.id = SPA_BLUETOOTH_AUDIO_CODEC_APTX_HD,
	.vendor = { .vendor_id = APTX_HD_VENDOR_ID, .codec_id = APTX_HD_CODEC_ID },
	.name = "aptx_adaptive",
	.description = "aptX Adaptive (R3)",
	.fill_caps = codec_fill_caps,
};

/* The alias: borrows the APTX id; no fill_caps → no endpoint
 * registration of its own, and it never binds on a fresh connection.
 * v1 runs the same 48 kHz route (the LL/HQ mode split lands with the
 * packetization round). */
static const struct media_codec codec_aptx_adaptive_ll = {
	R3_CODEC_COMMON,
	.id = SPA_BLUETOOTH_AUDIO_CODEC_APTX,
	.vendor = { .vendor_id = APTX_VENDOR_ID, .codec_id = APTX_CODEC_ID },
	.name = "aptx_adaptive_ll",
	.description = "aptX Adaptive (Low Latency)",
};

/* The factory name stays "aptx": the codec-loader asks for
 * api.codec.bluez5.media.<name> matching the FILE the plugin was
 * loaded as (libspa-codec-bluez5-aptx.so). */
MEDIA_CODEC_EXPORT_DEF(
	"aptx",
	&codec_aptx_adaptive,
	&codec_aptx_adaptive_ll
);