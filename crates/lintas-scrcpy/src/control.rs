use crate::error::{Result, ScrcpyError};
use lintas_adb::sha256_hex_bytes;
use lintas_core::{ControlEvent, CLIPBOARD_SUPPRESSION_WINDOW_MS, MAX_CLIPBOARD_BYTES};
use std::io::Read;
use std::time::{Duration, Instant};

// Official scrcpy v3 control message types (PC -> Android)
pub const MSG_INJECT_KEYCODE: u8 = 0;
pub const MSG_INJECT_TOUCH_EVENT: u8 = 2;
pub const MSG_INJECT_SCROLL_EVENT: u8 = 3;
pub const MSG_SET_CLIPBOARD: u8 = 9;
pub const MSG_SET_DISPLAY_POWER: u8 = 10;

// Official scrcpy v3 device message types (Android -> PC)
pub const DEV_MSG_CLIPBOARD: u8 = 0;
pub const DEV_MSG_ACK_CLIPBOARD: u8 = 1;

// Android MotionEvent / KeyEvent constants
pub const ACTION_DOWN: u8 = 0;
pub const ACTION_UP: u8 = 1;
pub const ACTION_MOVE: u8 = 2;

pub const KEYCODE_HOME: u32 = 3;
pub const KEYCODE_BACK: u32 = 4;
pub const KEYCODE_APP_SWITCH: u32 = 187;

pub const POINTER_ID_MOUSE: u64 = u64::MAX - 1;
pub const BUTTON_PRIMARY: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceMessage {
    Clipboard(String),
    AckClipboard(u64),
}

pub fn encode_keycode(keycode: u32, pressed: bool) -> Vec<u8> {
    let mut buf = Vec::with_capacity(14);
    buf.push(MSG_INJECT_KEYCODE);
    buf.push(if pressed { ACTION_DOWN } else { ACTION_UP });
    buf.extend_from_slice(&keycode.to_be_bytes());
    buf.extend_from_slice(&0u32.to_be_bytes()); // repeat
    buf.extend_from_slice(&0u32.to_be_bytes()); // metastate
    buf
}

pub fn encode_touch(
    action: u8,
    x: i32,
    y: i32,
    screen_width: u16,
    screen_height: u16,
    pressed: bool,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(32);
    buf.push(MSG_INJECT_TOUCH_EVENT);
    buf.push(action);
    buf.extend_from_slice(&POINTER_ID_MOUSE.to_be_bytes());
    buf.extend_from_slice(&x.to_be_bytes());
    buf.extend_from_slice(&y.to_be_bytes());
    buf.extend_from_slice(&screen_width.to_be_bytes());
    buf.extend_from_slice(&screen_height.to_be_bytes());
    let pressure: u16 = if pressed { u16::MAX } else { 0 };
    buf.extend_from_slice(&pressure.to_be_bytes());
    let action_button: u32 = if action == ACTION_DOWN || action == ACTION_UP {
        BUTTON_PRIMARY
    } else {
        0
    };
    let buttons: u32 = if pressed { BUTTON_PRIMARY } else { 0 };
    buf.extend_from_slice(&action_button.to_be_bytes());
    buf.extend_from_slice(&buttons.to_be_bytes());
    buf
}

pub fn encode_scroll(
    x: i32,
    y: i32,
    screen_width: u16,
    screen_height: u16,
    hscroll: f32,
    vscroll: f32,
) -> Vec<u8> {
    let h_fixed = float_to_i16_fixed(hscroll);
    let v_fixed = float_to_i16_fixed(vscroll);
    let mut buf = Vec::with_capacity(21);
    buf.push(MSG_INJECT_SCROLL_EVENT);
    buf.extend_from_slice(&x.to_be_bytes());
    buf.extend_from_slice(&y.to_be_bytes());
    buf.extend_from_slice(&screen_width.to_be_bytes());
    buf.extend_from_slice(&screen_height.to_be_bytes());
    buf.extend_from_slice(&h_fixed.to_be_bytes());
    buf.extend_from_slice(&v_fixed.to_be_bytes());
    buf.extend_from_slice(&0u32.to_be_bytes()); // buttons
    buf
}

pub fn encode_set_display_power(on: bool) -> Vec<u8> {
    vec![MSG_SET_DISPLAY_POWER, u8::from(on)]
}

/// Encodes `SET_CLIPBOARD`, rejecting payloads larger than `MAX_CLIPBOARD_BYTES` (256 KB).
pub fn encode_set_clipboard(sequence: u64, paste: bool, text: &str) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() > MAX_CLIPBOARD_BYTES {
        return Err(ScrcpyError::PacketTooLarge {
            size: bytes.len(),
            limit: MAX_CLIPBOARD_BYTES,
        });
    }
    let mut buf = Vec::with_capacity(14 + bytes.len());
    buf.push(MSG_SET_CLIPBOARD);
    buf.extend_from_slice(&sequence.to_be_bytes());
    buf.push(u8::from(paste));
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(buf)
}

/// Translates a high-level `lintas_core::ControlEvent` into 1 or more wire packets.
/// Coordinates `x`/`y` are normalized `[0.0, 1.0]` and mapped to `(screen_width, screen_height)`.
pub fn encode_control_event(
    event: &ControlEvent,
    screen_width: u16,
    screen_height: u16,
) -> Vec<Vec<u8>> {
    let map_x = |nx: f32| -> i32 {
        (nx.clamp(0.0, 1.0) * f32::from(screen_width.saturating_sub(1))).round() as i32
    };
    let map_y = |ny: f32| -> i32 {
        (ny.clamp(0.0, 1.0) * f32::from(screen_height.saturating_sub(1))).round() as i32
    };

    match *event {
        ControlEvent::PointerDown { x, y } => vec![encode_touch(
            ACTION_DOWN,
            map_x(x),
            map_y(y),
            screen_width,
            screen_height,
            true,
        )],
        ControlEvent::PointerMove { x, y } => vec![encode_touch(
            ACTION_MOVE,
            map_x(x),
            map_y(y),
            screen_width,
            screen_height,
            true,
        )],
        ControlEvent::PointerUp { x, y } => vec![encode_touch(
            ACTION_UP,
            map_x(x),
            map_y(y),
            screen_width,
            screen_height,
            false,
        )],
        ControlEvent::Scroll { dx, dy } => vec![encode_scroll(
            i32::from(screen_width / 2),
            i32::from(screen_height / 2),
            screen_width,
            screen_height,
            dx,
            dy,
        )],
        ControlEvent::KeyCode { code, pressed } => vec![encode_keycode(code, pressed)],
        ControlEvent::NavBack => vec![
            encode_keycode(KEYCODE_BACK, true),
            encode_keycode(KEYCODE_BACK, false),
        ],
        ControlEvent::NavHome => vec![
            encode_keycode(KEYCODE_HOME, true),
            encode_keycode(KEYCODE_HOME, false),
        ],
        ControlEvent::NavRecents => vec![
            encode_keycode(KEYCODE_APP_SWITCH, true),
            encode_keycode(KEYCODE_APP_SWITCH, false),
        ],
        ControlEvent::SetScreenPower { on } => vec![encode_set_display_power(on)],
        ControlEvent::SetStayAwake { .. } => Vec::new(),
    }
}

/// Reads one Android -> PC device message from the control socket.
pub fn read_device_message(reader: &mut impl Read) -> Result<DeviceMessage> {
    let mut kind = [0u8; 1];
    reader.read_exact(&mut kind)?;
    match kind[0] {
        DEV_MSG_CLIPBOARD => {
            let mut len_buf = [0u8; 4];
            reader.read_exact(&mut len_buf)?;
            let len = u32::from_be_bytes(len_buf) as usize;
            if len > MAX_CLIPBOARD_BYTES {
                return Err(ScrcpyError::PacketTooLarge {
                    size: len,
                    limit: MAX_CLIPBOARD_BYTES,
                });
            }
            let mut data = vec![0u8; len];
            reader.read_exact(&mut data)?;
            Ok(DeviceMessage::Clipboard(
                String::from_utf8_lossy(&data).into_owned(),
            ))
        }
        DEV_MSG_ACK_CLIPBOARD => {
            let mut seq_buf = [0u8; 8];
            reader.read_exact(&mut seq_buf)?;
            Ok(DeviceMessage::AckClipboard(u64::from_be_bytes(seq_buf)))
        }
        other => Err(ScrcpyError::InvalidDummyByte(other)),
    }
}

/// Privacy-preserving anti-loop clipboard filter:
/// normalizes `\r\n` -> `\n`, enforces 256 KB limit, stores ONLY the latest SHA-256 hash
/// (zero plaintext history), and suppresses echo loops within 500 ms.
#[derive(Debug, Default)]
pub struct ClipboardGuard {
    last_hash: Option<String>,
    last_synced_at: Option<Instant>,
}

impl ClipboardGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `Some(normalized_text)` if this text should be propagated, or `None` if suppressed/oversized.
    pub fn should_propagate(&mut self, raw: &str, now: Instant) -> Option<String> {
        if raw.len() > MAX_CLIPBOARD_BYTES {
            return None;
        }
        let normalized = raw.replace("\r\n", "\n");
        if normalized.len() > MAX_CLIPBOARD_BYTES {
            return None;
        }
        let hash = sha256_hex_bytes(normalized.as_bytes());
        let window = Duration::from_millis(CLIPBOARD_SUPPRESSION_WINDOW_MS);

        if let (Some(prev_hash), Some(prev_time)) = (&self.last_hash, self.last_synced_at) {
            if prev_hash == &hash && now.saturating_duration_since(prev_time) < window {
                return None;
            }
        }

        self.last_hash = Some(hash);
        self.last_synced_at = Some(now);
        Some(normalized)
    }
}

fn float_to_i16_fixed(v: f32) -> i16 {
    let clamped = v.clamp(-1.0, 1.0);
    if clamped >= 1.0 {
        i16::MAX
    } else if clamped <= -1.0 {
        i16::MIN
    } else {
        (clamped * 32768.0).round() as i16
    }
}
