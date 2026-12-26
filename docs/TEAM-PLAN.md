# Lintas — Team Plan & Pembagian Tugas (2 Developer + 2 AI Agent)

- **Referensi Utama:** `LINTAS-PRD-v2.md` (Security-Audited & Cross-Platform Edition)
- **Tim:**
  - **Arya** — Backend, Core Engine, Protokol ADB/`scrcpy`, Security & Linux/NixOS
  - **Fatih** — Frontend (`egui`), Renderer (`wgpu`), Media Decode/Audio & Windows
- **Target:** MVP v0.1 siap uji HP fisik dalam **7–10 hari** (kerja paralel dengan AI coding agent, zero file conflict).

---

## 1. Aturan Main Kerja Paralel (Anti Merge Conflict)

1. **Kepemilikan Crate Ketat:** Setiap orang (dan AI agent-nya) **hanya mengedit crate miliknya**. Dilarang mengubah file milik partner di luar PR koordinasi.
2. **Kunci Kontrak di Hari 0:** Semua struct & trait penghubung di `lintas-core` dan `lintas-platform` disepakati di awal lalu langsung di-push ke `main`. Perubahan kontrak setelah Hari 0 wajib lewat PR kecil ke `main` terlebih dahulu.
3. **Branching Sederhana:**
   - `main` selalu bisa di-compile di **Windows** dan **Linux** (wajib hijau di GitHub Actions).
   - Kerja harian di branch `arya/<fitur>` dan `fatih/<fitur>`, merge lewat PR singkat di setiap titik sync.
4. **Mock First, Integrasi Cepat:**
   - Fatih mengerjakan UI `egui`, shader `wgpu`, dan decoder FFmpeg memakai **mock `AppEvent` + 1 sampel file `.h264`** tanpa menunggu backend ADB selesai.
   - Arya mengerjakan ADB, `scrcpy-server`, `adb sync`, SQLite, dan seluruh security test lewat **`cargo test` + CLI runner kecil** tanpa menunggu UI selesai.

---

## 2. Peta Kepemilikan Workspace

| Path / Crate | Owner | Boleh `unsafe`? | Fokus Utama |
|---|---|---|---|
| `Cargo.toml`, `.github/workflows/ci.yml`, `AGENTS.md` | **Bareng (Hari 0)** | — | Workspace, CI matrix `windows-latest` + `ubuntu-latest`, guardrail AI agent |
| `flake.nix` | **Arya** | — | NixOS devShell (Rust, FFmpeg LGPL, `android-tools`, GL, Wayland, SQLite) |
| `crates/lintas-core/` | **Arya** *(kontrak disepakati berdua)* | Tidak (`forbid`) | `DeviceSession` FSM, fingerprint kanonik, `AppCommand`/`AppEvent`, config, error types |
| `crates/lintas-adb/` | **Arya** | Tidak (`forbid`) | Deteksi/unduh `adb` terpin SHA-256, `adb sync`, mDNS, pairing Wi-Fi `stdin`+`zeroize`, deteksi `udev` |
| `crates/lintas-scrcpy/` | **Arya** | Tidak (`forbid`) | Push jar berversi, `scid` CSPRNG, forward + immediate `--remove`, demux H.264/Opus, serializer kontrol & clipboard |
| `crates/lintas-storage/` | **Arya** | Tidak (`forbid`) | Dedicated SQLite WAL worker, migrasi `user_version`, 5 tabel, pembersihan `file_transfers`, redaksi log |
| `crates/lintas-platform/src/lib.rs` | **Bareng (Hari 0)** | Tidak (`forbid`) | Trait `PlatformAdapter` (tray, clipboard, IPC single-instance, disk-free) |
| `crates/lintas-platform/src/linux.rs` | **Arya** | Tidak (`forbid`) | `ksni` tray, `wayland-data-control` + cek `x-kde-passwordManagerHint`, Unix socket `0600`, `statvfs` |
| `crates/lintas-platform/src/windows.rs` | **Fatih** | Minimal/terisolasi | `tray-icon`, Win32 clipboard sensitive-flag skip, Named Pipe `FOCUS_HUB`, `SetDefaultDllDirectories` |
| `crates/lintas-media-ffi/` | **Fatih** *(Arya verifikasi Linux)* | **Ya (satu-satunya)** | FFmpeg LGPL decode (`D3D11VA` + `VA-API` + software H.264), `cpal` audio (`WASAPI`/`PipeWire`/ALSA) + auto-recover device |
| `crates/lintas-app/` | **Fatih** *(Arya verifikasi GL 3.3)* | Tidak (`forbid`) | Seluruh UI `egui`, kanvas `wgpu` (`DX12\|VULKAN\|GL` downlevel), input mouse/keyboard, tema, `fluent` EN/ID |

---

## 3. Kontrak Penghubung Hari 0 (Wajib Dikunci di `lintas-core`)

Agar kedua AI agent bisa jalan paralel sejak Hari 1 tanpa tebak-tebakan tipe data, Hari 0 cukup mengunci 5 kontrak ini:

1. **`AppCommand` (UI → Core):**
   - `ConnectDevice { device_id, mode: SessionMode }` (`Headless` / `Mirroring`)
   - `DisconnectDevice { device_id }`
   - `StartMirroring { device_id, preset: QualityPreset }`
   - `StopMirroring { device_id }`
   - `PairWireless { host, port, pairing_code: Zeroizing<String> }`
   - `SendControl(ControlEvent)` (touch down/move/up, scroll, key, nav back/home/recents, screen off, stay awake)
   - `SendClipboardText(String)`
   - `PushFiles { device_id, paths: Vec<PathBuf> }`
   - `InstallApk { device_id, path: PathBuf }`
   - `ListRecentFiles { device_id, offset, limit }`
   - `PullFiles { device_id, remote_paths: Vec<String>, dest_dir: PathBuf }`
   - `CancelTransfer { transfer_id }`
   - `ForgetDevice { device_id }`
   - `ExportRedactedLogs`
2. **`AppEvent` (Core → UI):**
   - `AdbStatus(AdbState)` (`Ready`, `Missing`, `LinuxUdevPermissionError`, `DownloadProgress`)
   - `DevicesUpdated(Vec<DeviceSummary>)`
   - `SessionStateChanged { device_id, state: SessionState }`
   - `VideoConfigChanged { width, height }`
   - `TransferProgress { transfer_id, bytes_done, total_bytes, status }`
   - `LogPreviewReady(String)`
   - `Toast { level, message_key }`
3. **Jalur Media Terpisah (High-Throughput, Bukan Lewat UI Event Loop):**
   - `EncodedVideoPacket { pts_us, is_config, is_keyframe, data: Bytes }` → dikirim dari `lintas-scrcpy` ke `lintas-media-ffi`.
   - `DecodedFrame { width, height, format: PixelFormat, planes }` → dikirim ke renderer `wgpu` lewat **bounded channel `capacity = 2` (*latest-frame-wins*)**.
   - `EncodedAudioPacket { pts_us, data: Bytes }` → dikirim ke audio worker `cpal`.
4. **`trait PlatformAdapter` (`lintas-platform`):**
   - `init_tray(...)`, `read_clipboard_if_not_sensitive()`, `write_clipboard(...)`, `try_acquire_single_instance()`, `available_disk_bytes(path)`.
5. **Mode Mock di `lintas-app`:**
   - Flag `--mock` atau feature `mock-backend` agar Fatih bisa klik seluruh flow UI & melihat video dari file sampel `.h264` lokal tanpa colok HP.

---

## 4. Porsi Tugas Detail per Orang

### A. Porsi Arya — Backend, Protokol, Security & Linux/NixOS

**1. `lintas-core` (State & Identitas)**
- [ ] Implementasi state machine `DeviceSession` (`Disconnected`, `Connecting`, `ConnectedHeadless`, `ConnectedMirroring`, `SwitchingTransport`) — 1 sesi aktif di v0.1, nol global mutable state.
- [ ] Canonical Device Fingerprint: validasi `ro.serialno` (tolak kosong/`unknown`/`0123456789ABCDEF`), fallback `ro.boot.serialno` + `ro.product.model`.
- [ ] Aturan transport: prioritas USB, debounce 2 detik sebelum fallback Wi-Fi TLS, jangan putus transfer Wi-Fi yang sedang berjalan.

**2. `lintas-adb` (ADB & Transfer File Aman)**
- [ ] Deteksi `adb` sistem (`≥ Platform-Tools 31`) + validasi path startup (absolut, bukan world-writable).
- [ ] Downloader `adb` versi terpin (URL tetap + verifikasi **SHA-256 hardcoded** + anti Zip-Slip) khusus Windows; di Linux/NixOS prioritaskan `adb` sistem + deteksi error `no permissions (udev)` dengan pesan panduan.
- [ ] Discovery mDNS Wireless Debugging + pairing lewat **`stdin` + `zeroize`** (kode tidak boleh muncul di argumen CLI/`ps aux`) + audit izin `~/.android/adbkey` (`0600` / user-only ACL).
- [ ] Protokol biner **`adb sync`** (dilarang pakai `adb shell` untuk transfer):
  - Push PC → `/sdcard/Download`, antrean sekuensial 1 file aktif.
  - Pull dari `Download`, `DCIM`, `Documents` (default 100 file terbaru + pagination).
  - Sanitasi nama file lintas OS (tolak `..`, `\0`, symlink, reserved names Windows `CON`/`PRN`/`NUL`/`COM1..9`, trailing dot/space) + cek `canonicalize().starts_with(root)`.
  - Cek sisa ruang disk (`>= file_size + 200 MB`), tulis ke `.lintas.part`, hapus jika gagal/batal, atomic rename + auto-rename `(1)`.
  - Instalasi `.apk` lewat path absolut kanonik (anti argument injection `-flag`).

**3. `lintas-scrcpy` (Protokol Server)**
- [ ] Push `scrcpy-server` ke `/data/local/tmp/lintas-scrcpy-server-<ver>.jar`, verifikasi SHA-256 lokal, jalankan dengan `cleanup=true`.
- [ ] Generate `scid` 31-bit dengan CSPRNG (`OsRng`), `adb forward` ke `127.0.0.1:0`, validasi handshake metadata `< 3 dtk`, langsung `adb forward --remove` setelah socket tersambung.
- [ ] Jangan pernah memanggil `adb kill-server` saat Lintas keluar.
- [ ] Demux stream video H.264 & audio + encoder paket kontrol sentuh/keyboard/navigasi + sinkronisasi clipboard (normalisasi `\r\n` → `\n`, hash anti-loop, batas 256 KB, jendela suppression 500 ms).

**4. `lintas-storage` (Database & Privasi)**
- [ ] Dedicated SQLite worker: `journal_mode = WAL`, `foreign_keys = ON`, `busy_timeout = 5000`, `synchronous = NORMAL`, izin file `0600` (Linux), migrasi `PRAGMA user_version`.
- [ ] 5 tabel sesuai PRD (`app_settings`, `devices`, `device_preferences`, `device_wireless_endpoints`, `file_transfers` — nol `clipboard_history`), pembersihan `file_transfers` saat exit & entri `> 24 jam`.
- [ ] Redaksi log diagnostik (sensor serial, IP, mDNS, path home `C:\Users\<REDACTED>` & `/home/<REDACTED>`, nama perangkat; buang semua nama file & isi clipboard).

**5. Linux/NixOS & Security Verification**
- [ ] `flake.nix` devShell + `lintas-platform/src/linux.rs` (`ksni` tray + fallback aman, `wayland-data-control` + skip `x-kde-passwordManagerHint=secret`, Unix socket `$XDG_RUNTIME_DIR/lintas.sock` mode `0600` menerima `FOCUS_HUB` saja).
- [ ] Unit & negative security tests: Zip-Slip, Windows reserved names, symlink escape, APK `-flag` injection, redaksi log, serial mismatch Wi-Fi, clipboard sensitive-flag skip.
- [ ] Verifikasi `wgpu` backend `GL` (OpenGL 3.3) + software decode di ASUS K43SD (i3-2350M / 8 GB RAM / Intel HD 3000) & pasang `cargo audit` + `cargo deny` di CI.

---

### B. Porsi Fatih — Frontend (`egui`), `wgpu` Renderer, Media & Windows

**1. `lintas-media-ffi` (Satu-Satunya Crate `unsafe`)**
- [ ] FFmpeg LGPL dynamic binding (bebas komponen GPL `x264`/`x265`) untuk decode H.264:
  - Prioritas: `D3D11VA` (Windows) → `VA-API` (Linux, bisa dibantu uji Arya) → fallback otomatis software decode CPU (`h264`).
  - Handle perubahan SPS/PPS saat HP rotasi tanpa memutus stream.
- [ ] Bounded channel `capacity = 2` (*latest-frame-wins*) ke renderer agar RAM & latensi terkunci.
- [ ] Audio playback lewat `cpal` (`WASAPI` Windows + `PipeWire`/`ALSA` Linux), volume PC terpisah dari HP, auto-reinit stream audio saat headset dicabut/pasang tanpa memutus video.

**2. Renderer Mirroring & Input (`lintas-app`)**
- [ ] Inisialisasi `wgpu` wajib aktifkan backend **`DX12 | VULKAN | GL`** dengan **`wgpu::Limits::downlevel_webgl2_defaults()`**.
- [ ] Konversi `YUV420P`/`NV12 → RGB` wajib memakai **Fragment Shader standar** (bukan Compute Shader) agar jalan mulus di Intel HD 3000 (OpenGL 3.3) maupun GPU modern.
- [ ] Jendela Mirroring terpisah: tangkap mouse (klik, drag, scroll), keyboard, resize proporsional saat rotasi, toolbar kontrol (Back, Home, Recents, Volume PC, Preset Rendah/Seimbang/Tinggi, Turn Screen Off, Stay Awake, Screenshot ke PC).

**3. Seluruh Halaman UI `egui` (`lintas-app`)**
- [ ] **Onboarding Wizard (Zero-CLI):** status deteksi/unduh `adb` + persetujuan lisensi SDK, panduan USB/Wireless Debugging bergambar (termasuk catatan OEM Xiaomi & panduan `udev` Linux).
- [ ] **Device Hub:** daftar HP terdeduplikasi, status USB/Wi-Fi, 1-klik Sambungkan / Buka Layar, modal Pairing Wi-Fi TLS (input IP:port + kode 6 digit), tombol *Lupakan Perangkat*.
- [ ] **Panel Transfer File:** drag-and-drop PC → HP + tombol native **"Pilih File…"** (`rfd` untuk fallback Wayland), dialog konfirmasi `.apk` dengan fokus default **"Simpan saja"** + peringatan keamanan + konfirmasi terpisah saat batch multi-file, daftar 100 file terbaru HP (`Download`/`DCIM`/`Documents` + *Muat lebih banyak*) + progress bar/batal/ulangi.
- [ ] **Settings, Privasi & Diagnostik:** toggle clipboard + banner status Wayland bila terbatas, preset kualitas, auto-connect, tombol *Ekspor Log* dengan **modal pratinjau log tersensor wajib**, cek update GitHub opt-in (`rustls`).
- [ ] **Tema & i18n:** tema kustom `egui` yang bersih dan ringan + terjemahan EN/ID (`fluent`).

**4. Windows Platform & Hardening (`lintas-platform/src/windows.rs`)**
- [ ] `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)` di awal `main()` Windows sebelum load DLL FFmpeg.
- [ ] System tray (`tray-icon`) dengan menu cepat (Buka Hub, Toggle Clipboard, Keluar) + minimize to tray.
- [ ] Clipboard Windows: cek format `ExcludeClipboardContentFromMonitorProcessing` & `CanIncludeInClipboardHistory` → skip sinkronisasi bila aktif.
- [ ] Single-instance Named Pipe Windows yang hanya menerima payload tetap `FOCUS_HUB`.
- [ ] Packaging rilis Windows (executable + LGPL FFmpeg DLL + lisensi `scrcpy-server` & FFmpeg).

---

## 5. Jadwal 7 Hari & Titik Sync

| Hari | Fokus Arya (Backend & Linux) | Fokus Fatih (Frontend, Media & Win) | Titik Sync (Merge ke `main`) |
|---|---|---|---|
| **Hari 0** | Scaffold Cargo workspace, `flake.nix`, kontrak `lintas-core` & `lintas-platform`, CI Linux | Review kontrak, setup FFmpeg LGPL Windows, CI Windows, mode `--mock` di `lintas-app` | **Sync 0:** `cargo check` hijau di Windows & Linux |
| **Hari 1–2** | `lintas-adb` USB + `lintas-scrcpy` push jar, `scid` CSPRNG, forward+remove, stream H.264 & audio | `lintas-media-ffi` H.264 decode + `cpal` audio + kanvas `wgpu` fragment shader + channel cap 2 | **Sync 1:** Layar HP + suara tampil end-to-end lewat USB di Win & Linux |
| **Hari 3–4** | Kontrol sentuh/key di `lintas-scrcpy`, SQLite WAL (`lintas-storage`), fingerprint, Wi-Fi TLS (`stdin`+`zeroize`), USB↔Wi-Fi debounce 2 dtk, `linux.rs` | Input mouse/keyboard, toolbar mirroring, Device Hub + modal Wi-Fi pairing, `windows.rs` (tray, Named Pipe, DLL hardening) | **Sync 2:** Multi-HP Hub, kontrol penuh, USB↔Wi-Fi & tray jalan di 2 OS |
| **Hari 5** | `adb sync` push/pull aman (sanitasi, anti-symlink, disk-free, `.lintas.part`, APK), clipboard anti-loop + Wayland data-control | UI File Transfer (DnD + `rfd`, dialog `.apk` default *Simpan saja*, list 100 file, progress), Win32 clipboard sensitive-flag | **Sync 3:** Clipboard privat & transfer file dua arah lolos uji |
| **Hari 6** | Downloader `adb` SHA-256 + `udev` detect + redaksi log + semua security negative tests + `cargo audit`/`deny` | Onboarding Wizard bergambar, modal pratinjau log tersensor, Settings, i18n EN/ID (`fluent`), polish tema `egui` | **Sync 4:** Feature-complete MVP v0.1 |
| **Hari 7** | Uji beban di Linux/NixOS Intel HD 3000 (`wgpu GL` + software decode, RAM `< 300 MB`, 50x cabut-colok USB) | Uji di Windows 10/11 (`D3D11VA`, RAM `< 350 MB`, cabut/pasang headset, 3 merek HP) + build rilis | **Release:** Tag `v0.1.0` |

---

## 6. Guardrail Wajib untuk Kedua AI Agent (Copy ke `AGENTS.md` Repo)

Pastikan agent AI Arya dan agent AI Fatih sama-sama membaca aturan ini di setiap sesi:

1. **Zero Unsafe Leakage:** `#![forbid(unsafe_code)]` di semua crate kecuali `lintas-media-ffi`.
2. **Kompatibilitas GPU Lawas:** `wgpu` wajib pakai `DX12 | VULKAN | GL` + `downlevel_webgl2_defaults()` + **Fragment Shader** (dilarang pakai Compute Shader untuk YUV→RGB).
3. **Anti Shell Injection:** Transfer file wajib pakai protokol biner `adb sync`; dilarang menyusun perintah `adb shell` dengan nama file user.
4. **Zero Secret Leak:** Kode pairing Wi-Fi dikirim lewat `stdin` lalu di-`zeroize`; tidak ada riwayat clipboard di DB/log; hormati flag sensitif password manager.
5. **Batas Kepemilikan File:** Agent hanya mengedit crate sesuai pemiliknya; perubahan tipe di `lintas-core` harus lewat commit/PR tersendiri agar tidak mematahkan cabang partner.
6. **Verifikasi Sebelum Push:** Wajib jalankan `cargo test --workspace` dan `cargo clippy --workspace -- -D warnings`.
