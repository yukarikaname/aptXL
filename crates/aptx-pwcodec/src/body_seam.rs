//! The aptXL-side body seam — the structural mirror of
//! `open-audio-firmware/crates/aptxadaptive/src/body.rs`.
//!
//! # Why a mirror, not a dependency
//!
//! The two repos are sibling local-only checkouts (`yukarikaname/aptXL`
//! commits locally, never pushes; the same caution applies to
//! `open-audio-firmware`), so neither can take a git/path dependency on
//! the other's unpushed state. The seam is therefore mirrored: this
//! module carries the SAME trait shape as the control-plane repo's
//! `aptxadaptive::body`, and the aptXL side implements it for the
//! operating-point session. When the owner picks the dependency
//! direction (e.g. pushing one repo), the glue collapses to a real
//! `impl` against the shared trait — the shapes here are the contract.
//!
//! **Sync contract**: any change to `aptxadaptive::body::{EncoderBody,
//! AptxlBackend}` must land here in the same working session (the two
//! files' doc comments cross-reference each other).
//!
//! # The honest mapping
//!
//! Identical to the control-plane side: the mirrored body (the R3
//! operating-point route) is a FIXED configuration — 48 kHz stereo,
//! the ULL/Lossless profile, one operating point. [`AptxlBackend`]
//! accepts exactly what the body reports and fails everything else
//! with the vendor's own error codes — no speculative acceptance.

/// The vendor error codes the adapter returns (the `axErr_t` values —
/// mirrored shape; the control-plane crate owns the canonical enum).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AxErr {
    /// `AX_OK` (0).
    Ok,
    /// `AX_BAD_CONFIG` (32769) — the parameters miss the operating point.
    BadConfig,
    /// `AX_CODEC_NOT_SUPPORTED` — the knob is outside the mirrored route.
    CodecNotSupported,
}

/// The vendor profile IDs (the `aptXProfile_tag` values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// `APTX_PROFILE_NONE` (0x00).
    None,
    /// `APTX_PROFILE_ULL` (0x06) — aptX Lossless; the mirrored route.
    Ull,
}

/// The parameter snapshot (the `aptXParameters_tag` shape the seam
/// needs — the control-plane crate's full `EncodeParams` carries more
/// fields; the seam compares only the operating-point-relevant ones).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeParams {
    /// The primary profile.
    pub primary_profile: Profile,
    /// The channel config (0x04 = stereo on the mirrored route).
    pub channel_config: i32,
    /// `uSampleRate` (Hz).
    pub sample_rate: u32,
    /// `uBitRate` (bps) — the operating point's rate.
    pub bit_rate: u32,
}

/// The minimal contract an aptX Adaptive/Lossless codec body provides
/// to [`AptxlBackend`] — the structural mirror of
/// `aptxadaptive::body::EncoderBody`.
pub trait EncoderBody {
    /// The sample rate (Hz) the body runs at.
    fn sample_rate(&self) -> u32;

    /// Whether the body accepts a source sampling rate of `hz`.
    fn accepts_sample_rate(&self, hz: u32) -> bool;

    /// The body's current coding bitrate (bps) at its operating point.
    fn bit_rate(&self) -> u32;

    /// The input samples (per channel) the body consumes per output
    /// packet — `aptXEncode_GetMinSamplesRequired`'s value.
    fn samples_per_packet(&self) -> u32;

    /// The body's parameter snapshot.
    fn params(&self) -> EncodeParams;

    /// Whether `params` matches the body's operating point.
    fn accepts_params(&self, params: &EncodeParams) -> bool;
}

/// The [`AdaptiveEncoder`]-shaped adapter over an [`EncoderBody`] —
/// the structural mirror of `aptxadaptive::body::AptxlBackend`.
pub struct AptxlBackend<B> {
    body: B,
}

impl<B> AptxlBackend<B> {
    /// Wrap a body.
    pub fn new(body: B) -> Self {
        Self { body }
    }

    /// The wrapped body.
    pub fn body(&self) -> &B {
        &self.body
    }
}

impl<B: EncoderBody> AptxlBackend<B> {
    /// `aptXEncode_SetProfileMode` — ULL enable/disable; other
    /// profiles are outside the mirrored route.
    pub fn set_profile_mode(&mut self, profile: Profile, _enable: bool) -> Result<(), AxErr> {
        match profile {
            Profile::Ull => Ok(()),
            Profile::None => Err(AxErr::CodecNotSupported),
        }
    }

    /// `aptXEncode_SetBitRate` — the operating point is fixed; only
    /// the body's own rate is accepted (the adaptive ladder was never
    /// extracted — the control-plane repo's [gap]).
    pub fn set_bit_rate(&mut self, bit_rate: u32) -> Result<(), AxErr> {
        if bit_rate == self.body.bit_rate() {
            Ok(())
        } else {
            Err(AxErr::BadConfig)
        }
    }

    /// `aptXEncode_SetSourceSamplingRate` — the body's decision.
    pub fn set_source_sampling_rate(&mut self, hz: u32) -> Result<(), AxErr> {
        if self.body.accepts_sample_rate(hz) {
            Ok(())
        } else {
            Err(AxErr::CodecNotSupported)
        }
    }

    /// `aptXEncode_EnableJointStereo` — the mirrored route is fixed
    /// stereo-interleaved; the M/S joint mode is not modelled [gap].
    pub fn enable_joint_stereo(&mut self, _enable: bool) -> Result<(), AxErr> {
        Err(AxErr::CodecNotSupported)
    }

    /// `aptXEncode_GetCurrentBitRate`.
    pub fn get_current_bit_rate(&self) -> u32 {
        self.body.bit_rate()
    }

    /// `aptXEncode_GetMinSamplesRequired`.
    pub fn get_min_samples_required(&self) -> u32 {
        self.body.samples_per_packet()
    }

    /// `aptXEncode_GetCurrentParameters`.
    pub fn get_current_parameters(&self) -> EncodeParams {
        self.body.params()
    }

    /// `aptXEncode_Reset` — gated on the operating-point match.
    pub fn reset(&mut self, params: &EncodeParams) -> Result<(), AxErr> {
        if self.body.accepts_params(params) {
            Ok(())
        } else {
            Err(AxErr::BadConfig)
        }
    }
}

/// The operating-point body over [`crate::CodecSession480`]'s reported
/// geometry — the aptXL-side glue.
///
/// The session itself is the data path (push/drain); the seam carries
/// only the CONTROL-plane answers the vendor API asks for. The bit
/// rate is caller-stated (the operating point's rate is a capture
/// item — no invented constant; the ledger's budget arithmetic pins
/// it when the op-route capture lands).
pub struct Op480Body {
    bit_rate: u32,
}

impl Op480Body {
    /// The body for the operating point at `bit_rate` bps.
    pub fn new(bit_rate: u32) -> Self {
        Self { bit_rate }
    }
}

impl EncoderBody for Op480Body {
    fn sample_rate(&self) -> u32 {
        48_000
    }
    fn accepts_sample_rate(&self, hz: u32) -> bool {
        hz == 48_000
    }
    fn bit_rate(&self) -> u32 {
        self.bit_rate
    }
    fn samples_per_packet(&self) -> u32 {
        // One operating-point frame = 960 stereo frames (2 × 480).
        960
    }
    fn params(&self) -> EncodeParams {
        EncodeParams {
            primary_profile: Profile::Ull,
            channel_config: 0x04, // APTX_CHANNEL_STEREO
            sample_rate: 48_000,
            bit_rate: self.bit_rate,
        }
    }
    fn accepts_params(&self, p: &EncodeParams) -> bool {
        p.primary_profile == Profile::Ull
            && p.channel_config == 0x04
            && p.sample_rate == 48_000
            && p.bit_rate == self.bit_rate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backend() -> AptxlBackend<Op480Body> {
        AptxlBackend::new(Op480Body::new(420_000))
    }

    #[test]
    fn profile_and_rate_gates() {
        let mut enc = backend();
        assert_eq!(enc.set_profile_mode(Profile::Ull, true), Ok(()));
        assert_eq!(
            enc.set_profile_mode(Profile::None, true),
            Err(AxErr::CodecNotSupported)
        );
        assert_eq!(enc.set_bit_rate(420_000), Ok(()));
        assert_eq!(enc.set_bit_rate(1), Err(AxErr::BadConfig));
        assert_eq!(enc.get_current_bit_rate(), 420_000);
    }

    #[test]
    fn sampling_and_joint_gates() {
        let mut enc = backend();
        assert_eq!(enc.set_source_sampling_rate(48_000), Ok(()));
        assert_eq!(
            enc.set_source_sampling_rate(44_100),
            Err(AxErr::CodecNotSupported)
        );
        assert_eq!(enc.enable_joint_stereo(true), Err(AxErr::CodecNotSupported));
    }

    #[test]
    fn params_and_reset() {
        let enc = backend();
        assert_eq!(enc.get_min_samples_required(), 960);
        let p = enc.get_current_parameters();
        assert_eq!(p.primary_profile, Profile::Ull);
        assert_eq!(p.sample_rate, 48_000);
        let mut enc = backend();
        assert_eq!(enc.reset(&p), Ok(()));
        let mut off = p;
        off.bit_rate = 1;
        assert_eq!(enc.reset(&off), Err(AxErr::BadConfig));
    }
}
