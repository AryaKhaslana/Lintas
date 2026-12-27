use crate::error::{Result, ScrcpyError};
use crate::protocol::{
    read_audio_header, read_device_meta, read_dummy_byte, read_video_header,
    versioned_remote_jar_path, AudioCodecHeader, DeviceMeta, ScrcpyLaunchConfig, VideoStreamHeader,
    HANDSHAKE_TIMEOUT_MS,
};
use lintas_adb::{verify_file_sha256, AdbClient, ForwardGuard};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::process::Child;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct ConnectedStreams {
    pub device_meta: DeviceMeta,
    pub video_header: Option<VideoStreamHeader>,
    pub video_stream: Option<TcpStream>,
    pub audio_header: Option<AudioCodecHeader>,
    pub audio_stream: Option<TcpStream>,
    pub control_stream: Option<TcpStream>,
}

/// Active `scrcpy-server` session bound strictly to localhost (`127.0.0.1`) with immediate forward cleanup.
#[derive(Debug)]
pub struct ScrcpySession {
    pub config: ScrcpyLaunchConfig,
    pub streams: ConnectedStreams,
    server_child: Child,
}

impl ScrcpySession {
    /// Verifies local jar SHA-256, pushes to versioned `/data/local/tmp` path, spawns `app_process`,
    /// completes the `< 3s` handshake, and immediately removes `adb forward` once sockets connect.
    pub fn start(
        adb: &AdbClient,
        transport_serial: &str,
        local_server_jar: &Path,
        expected_jar_sha256: &str,
        config: ScrcpyLaunchConfig,
    ) -> Result<Self> {
        verify_file_sha256(local_server_jar, expected_jar_sha256)?;
        let remote_jar = versioned_remote_jar_path();
        adb.push_file(transport_serial, local_server_jar, &remote_jar)?;

        let mut forward: ForwardGuard =
            adb.forward_abstract(transport_serial, &config.abstract_socket_name())?;

        let argv = config.build_server_shell_argv();
        let mut child = adb.spawn_shell_argv(transport_serial, &argv)?;

        let connect_result = connect_forwarded_streams(forward.local_port(), &config);

        // Security Gate #2: remove `adb forward` immediately after socket connect (or failure).
        let _ = forward.remove_now();

        match connect_result {
            Ok(streams) => Ok(Self {
                config,
                streams,
                server_child: child,
            }),
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(err)
            }
        }
    }

    pub fn shutdown(mut self) {
        let _ = self.server_child.kill();
        let _ = self.server_child.wait();
    }
}

impl Drop for ScrcpySession {
    fn drop(&mut self) {
        let _ = self.server_child.kill();
        let _ = self.server_child.wait();
    }
}

/// Connects to the `127.0.0.1:<port>` forwarded scrcpy sockets and parses the v3 handshake headers.
///
/// Protocol order (matches `scrcpy-server` v3 `DesktopConnection.open()`):
/// 1. Connect ALL enabled sockets first (`video` + dummy byte -> `audio` -> `control`).
/// 2. Only AFTER every socket is accepted does `scrcpy-server` write `device_meta` and codec headers.
pub fn connect_forwarded_streams(
    local_port: u16,
    config: &ScrcpyLaunchConfig,
) -> Result<ConnectedStreams> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, local_port));
    let deadline = Instant::now() + Duration::from_millis(HANDSHAKE_TIMEOUT_MS);

    let mut first_socket_done = false;
    let mut video_stream = None;
    let mut audio_stream = None;
    let mut control_stream = None;

    // Phase 1: Accept all enabled sockets before reading any metadata (avoids real-device deadlock).
    if config.video_enabled {
        video_stream = Some(connect_first_socket_with_dummy(addr, deadline)?);
        first_socket_done = true;
    }

    if config.audio_enabled {
        let s = if !first_socket_done {
            first_socket_done = true;
            connect_first_socket_with_dummy(addr, deadline)?
        } else {
            connect_secondary_socket(addr, deadline)?
        };
        audio_stream = Some(s);
    }

    if config.control_enabled {
        let s = if !first_socket_done {
            connect_first_socket_with_dummy(addr, deadline)?
        } else {
            connect_secondary_socket(addr, deadline)?
        };
        control_stream = Some(s);
    }

    // Phase 2: Read 64-byte device_meta from the FIRST connected socket, then stream codec headers.
    let mut device_meta = None;
    let mut video_header = None;
    let mut audio_header = None;

    if let Some(ref mut s) = video_stream {
        device_meta = Some(read_device_meta(s)?);
        video_header = Some(read_video_header(s)?);
        s.set_read_timeout(None)?;
    }

    if let Some(mut s) = audio_stream.take() {
        if device_meta.is_none() {
            device_meta = Some(read_device_meta(&mut s)?);
        }
        let header = read_audio_header(&mut s)?;
        audio_header = Some(header);
        // Handle Android 11 locked-screen audio disable gracefully without breaking video.
        if matches!(header, AudioCodecHeader::Active { .. }) {
            s.set_read_timeout(None)?;
            audio_stream = Some(s);
        }
    }

    if let Some(ref mut s) = control_stream {
        if device_meta.is_none() {
            device_meta = Some(read_device_meta(s)?);
        }
        s.set_read_timeout(None)?;
    }

    Ok(ConnectedStreams {
        device_meta: device_meta.unwrap_or(DeviceMeta {
            device_name: "Android".into(),
        }),
        video_header,
        video_stream,
        audio_header,
        audio_stream,
        control_stream,
    })
}

fn connect_first_socket_with_dummy(addr: SocketAddr, deadline: Instant) -> Result<TcpStream> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(ScrcpyError::HandshakeTimeout);
        }
        let remaining = deadline.saturating_duration_since(now);
        match TcpStream::connect_timeout(&addr, remaining.min(Duration::from_millis(250))) {
            Ok(mut stream) => {
                stream.set_nodelay(true)?;
                stream.set_read_timeout(Some(remaining))?;
                match read_dummy_byte(&mut stream) {
                    Ok(()) => return Ok(stream),
                    Err(ScrcpyError::Io(e))
                        if e.kind() == std::io::ErrorKind::UnexpectedEof
                            || e.kind() == std::io::ErrorKind::ConnectionReset =>
                    {
                        // adb forward accepts before scrcpy-server binds localabstract; retry cleanly.
                        thread::sleep(Duration::from_millis(35));
                    }
                    Err(err) => return Err(err),
                }
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(35));
            }
        }
    }
}

fn connect_secondary_socket(addr: SocketAddr, deadline: Instant) -> Result<TcpStream> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ScrcpyError::HandshakeTimeout);
    }
    let stream = TcpStream::connect_timeout(&addr, remaining)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(remaining))?;
    Ok(stream)
}
