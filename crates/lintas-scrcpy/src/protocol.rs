use crate::error::{Result, ScrcpyError};
use lintas_core::{EncodedAudioPacket, EncodedVideoPacket, QualityPreset};
use std::io::Read;

pub const SCRCPY_SERVER_VERSION: &str = "3.1";
pub const HANDSHAKE_TIMEOUT_MS: u64 = 3_000;

/// FourCC `h264` in big-endian (`0x68323634`).
pub const CODEC_ID_H264: u32 = 0x6832_3634;
/// FourCC `opus` in big-endian (`0x6f707573`).
pub const CODEC_ID_OPUS: u32 = 0x6f70_7573;
/// `scrcpy-server` sends 0 when audio is disabled on the device (e.g., locked Android 11 screen).
pub const AUDIO_DISABLED_BY_DEVICE: u32 = 0;
/// `scrcpy-server` sends 1 when audio encoder initialization failed on the device.
pub const AUDIO_CONFIG_ERROR: u32 = 1;

pub const DEVICE_NAME_FIELD_LEN: usize = 64;
pub const PACKET_FLAG_CONFIG: u64 = 1 << 63;
pub const PACKET_FLAG_KEYFRAME: u64 = 1 << 62;
pub const PACKET_PTS_MASK: u64 = !(PACKET_FLAG_CONFIG | PACKET_FLAG_KEYFRAME);

pub const MAX_VIDEO_PACKET_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_AUDIO_PACKET_BYTES: usize = 1024 * 1024;

/// Returns the versioned remote path on Android to prevent collisions with third-party tools.
pub fn versioned_remote_jar_path() -> String {
    format!("/data/local/tmp/lintas-scrcpy-server-{SCRCPY_SERVER_VERSION}.jar")
}

/// Generates a 31-bit cryptographically random session identifier (`scid`) via OS CSPRNG.
pub fn generate_scid() -> Result<u32> {
    let mut bytes = [0u8; 4];
    getrandom::getrandom(&mut bytes).map_err(|err| ScrcpyError::Rng(err.to_string()))?;
    let scid = u32::from_be_bytes(bytes) & 0x7FFF_FFFF;
    // Avoid scid=0 which scrcpy treats as "no scid suffix"
    Ok(if scid == 0 { 1 } else { scid })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrcpyLaunchConfig {
    /// 31-bit cryptographically random session identifier (`scid`).
    pub scid: u32,
    pub preset: QualityPreset,
    pub video_enabled: bool,
    pub audio_enabled: bool,
    pub control_enabled: bool,
    pub cleanup: bool,
}

impl ScrcpyLaunchConfig {
    pub fn new(scid: u32, preset: QualityPreset, video_enabled: bool, audio_enabled: bool) -> Self {
        Self {
            scid: scid & 0x7FFF_FFFF,
            preset,
            video_enabled,
            audio_enabled,
            control_enabled: true,
            cleanup: true,
        }
    }

    pub fn new_random(
        preset: QualityPreset,
        video_enabled: bool,
        audio_enabled: bool,
    ) -> Result<Self> {
        let scid = generate_scid()?;
        Ok(Self::new(scid, preset, video_enabled, audio_enabled))
    }

    pub fn abstract_socket_name(&self) -> String {
        format!("localabstract:scrcpy_{:08x}", self.scid)
    }

    /// Builds `adb shell` argv for launching `com.genymobile.scrcpy.Server` in forward tunnel mode.
    pub fn build_server_shell_argv(&self) -> Vec<String> {
        let jar = versioned_remote_jar_path();
        vec![
            format!("CLASSPATH={jar}"),
            "app_process".into(),
            "/".into(),
            "com.genymobile.scrcpy.Server".into(),
            SCRCPY_SERVER_VERSION.into(),
            format!("scid={:08x}", self.scid),
            "log_level=warn".into(),
            "tunnel_forward=true".into(),
            format!("cleanup={}", self.cleanup),
            "send_device_meta=true".into(),
            "send_frame_meta=true".into(),
            "send_codec_meta=true".into(),
            format!("video={}", self.video_enabled),
            "video_codec=h264".into(),
            format!("max_size={}", self.preset.max_size()),
            format!("video_bit_rate={}", self.preset.bit_rate_bps()),
            format!("max_fps={}", self.preset.max_fps()),
            format!("audio={}", self.audio_enabled),
            "audio_codec=opus".into(),
            format!("control={}", self.control_enabled),
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceMeta {
    pub device_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoStreamHeader {
    pub codec_id: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioCodecHeader {
    Active { codec_id: u32 },
    DisabledByDevice,
    ConfigError,
}

pub fn read_dummy_byte(reader: &mut impl Read) -> Result<()> {
    let mut b = [0u8; 1];
    reader.read_exact(&mut b)?;
    if b[0] != 0 {
        return Err(ScrcpyError::InvalidDummyByte(b[0]));
    }
    Ok(())
}

pub fn read_device_meta(reader: &mut impl Read) -> Result<DeviceMeta> {
    let mut buf = [0u8; DEVICE_NAME_FIELD_LEN];
    reader.read_exact(&mut buf)?;
    let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let device_name = String::from_utf8_lossy(&buf[..nul_pos]).trim().to_string();
    Ok(DeviceMeta { device_name })
}

pub fn read_video_header(reader: &mut impl Read) -> Result<VideoStreamHeader> {
    let mut buf = [0u8; 12];
    reader.read_exact(&mut buf)?;
    let codec_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let width = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let height = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if codec_id != CODEC_ID_H264 {
        return Err(ScrcpyError::UnsupportedVideoCodec(codec_id));
    }
    Ok(VideoStreamHeader {
        codec_id,
        width,
        height,
    })
}

pub fn read_audio_header(reader: &mut impl Read) -> Result<AudioCodecHeader> {
    let mut buf = [0u8; 4];
    reader.read_exact(&mut buf)?;
    let codec_id = u32::from_be_bytes(buf);
    Ok(match codec_id {
        AUDIO_DISABLED_BY_DEVICE => AudioCodecHeader::DisabledByDevice,
        AUDIO_CONFIG_ERROR => AudioCodecHeader::ConfigError,
        other => AudioCodecHeader::Active { codec_id: other },
    })
}

pub fn read_video_packet(reader: &mut impl Read) -> Result<EncodedVideoPacket> {
    let mut hdr = [0u8; 12];
    reader.read_exact(&mut hdr)?;
    let pts_and_flags = u64::from_be_bytes([
        hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
    ]);
    let packet_size = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if packet_size > MAX_VIDEO_PACKET_BYTES {
        return Err(ScrcpyError::PacketTooLarge {
            size: packet_size,
            limit: MAX_VIDEO_PACKET_BYTES,
        });
    }
    let mut data = vec![0u8; packet_size];
    reader.read_exact(&mut data)?;

    Ok(EncodedVideoPacket {
        pts_us: pts_and_flags & PACKET_PTS_MASK,
        is_config: (pts_and_flags & PACKET_FLAG_CONFIG) != 0,
        is_keyframe: (pts_and_flags & PACKET_FLAG_KEYFRAME) != 0,
        data,
    })
}

pub fn read_audio_packet(reader: &mut impl Read) -> Result<EncodedAudioPacket> {
    let mut hdr = [0u8; 12];
    reader.read_exact(&mut hdr)?;
    let pts_and_flags = u64::from_be_bytes([
        hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
    ]);
    let packet_size = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if packet_size > MAX_AUDIO_PACKET_BYTES {
        return Err(ScrcpyError::PacketTooLarge {
            size: packet_size,
            limit: MAX_AUDIO_PACKET_BYTES,
        });
    }
    let mut data = vec![0u8; packet_size];
    reader.read_exact(&mut data)?;

    Ok(EncodedAudioPacket {
        pts_us: pts_and_flags & PACKET_PTS_MASK,
        data,
    })
}
