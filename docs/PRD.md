# Product Requirements Document (PRD) — Lintas

- **Nama Produk:** Lintas
- **Versi Dokumen:** 2.0 (Security-Audited & Cross-Platform Edition — Windows + Linux/NixOS)
- **Target Rilis Awal:** MVP v0.1 (6 Bulan, part-time 10–15 jam/orang/minggu, 2 kontributor)
- **Platform Target:**
  - **Desktop Resmi (v0.1):** Windows 10 & Windows 11 (64-bit)
  - **Desktop Native Dev & Experimental (v0.1):** Linux 64-bit (X11 & Wayland, termasuk NixOS + dukungan fallback GPU lama non-Vulkan seperti Intel HD 3000 via OpenGL)
  - **Mobile Resmi:** Android 11+ (API 30+); Android 8–10 (API 26–29) soft-allow USB
- **Lisensi Proyek:** Apache-2.0
- **Status:** Siap untuk perencanaan workspace Rust, Threat Model, & implementasi Bulan 1

---

## 1. Ringkasan Eksekutif & Visi Produk

### 1.1 Kalimat Posisi (Positioning Statement)
> Mirroring sekelas `scrcpy` dengan kemudahan Smart Connect, untuk HP Android apa pun — lintas Windows & Linux, tanpa akun, tanpa cloud, tanpa telemetri.

### 1.2 Latar Belakang & Masalah
Pengguna Android di PC (Windows maupun Linux) masih terjebak di antara solusi yang terpecah:
- **`scrcpy`** sangat ringan dan berlatensi rendah, tetapi berbasis CLI, butuh pengaturan manual per perangkat, dan hanya fokus pada mirroring/kontrol.
- **Lenovo Smart Connect** menawarkan ekosistem mulus, tetapi terkunci pada merek tertentu dan eksklusif Windows.
- **KDE Connect** unggul di clipboard, notifikasi, dan transfer file, tetapi tidak menyediakan mirroring performa tinggi dalam satu pengalaman terpadu.

**Lintas** menyatukan mirroring & kontrol berbasis `scrcpy-server` dengan fitur ekosistem lokal (Device Hub multi-HP, USB + Wireless Debugging TLS, clipboard dua arah privat, dan transfer file ringkas aman) dalam satu aplikasi desktop **Pure Rust** yang ringan, lintas merek Android, berjalan native di Windows & Linux, dan 100% lokal.

### 1.3 Tujuan Proyek
- **v0.1 – v1.x:** Proyek open-source (Apache-2.0), portofolio rekayasa sistem/keamanan tingkat produksi, dan *daily driver* untuk kedua developer (Windows & Linux/NixOS) serta komunitas.
- **Komersialisasi:** Ditunda hingga produk memiliki pengguna aktif dan stabilitas lintas merek tervalidasi.

### 1.4 Prinsip Produk
1. **Zero-CLI Onboarding:** Sekali klik tersambung tanpa mengetik perintah terminal.
2. **Low-Latency & Low-RAM:** Performa setara `scrcpy`, tetap lancar bahkan di laptop 8 GB RAM / GPU lawas (tanpa Vulkan) melalui arsitektur *latest-frame-wins* dan fallback OpenGL/CPU.
3. **Local-Only & Privacy-by-Default:** Tanpa akun, tanpa cloud, tanpa telemetri, tanpa riwayat clipboard, dan menghormati penanda clipboard sensitif dari password manager.
4. **Security-First Engineering:** Semua batas kepercayaan (*trust boundary*) — ADB, Wi-Fi TLS, transfer file, IPC lokal, unduhan dependensi, dan DLL/FFI — dikunci sejak arsitektur awal.
5. **Kualitas di Atas Fitur:** Jika jadwal 6 bulan ketat, pangkas fitur *Should Have*, jangan pernah mengorbankan keamanan, stabilitas, atau latensi.

---

## 2. Hasil Audit Kritis v1.0 → Perbaikan yang Dikunci di v2.0

Bagian ini merangkum **10 celah keamanan, sistem, dan kompatibilitas** yang ditemukan saat mengaudit PRD v1.0 beserta perbaikan wajib yang sekarang dikunci di PRD v2.0.

| # | Kategori | Celah di PRD v1.0 | Perbaikan Wajib di PRD v2.0 |
|---|---|---|---|
| 1 | **Supply Chain & Integrity (`adb`)** | Mengunduh URL rolling `platform-tools-latest-*.zip` dari Google tidak memiliki SHA-256 tetap sehingga "verifikasi integritas" tidak bisa dijamin; rawan Zip-Slip dan gagal di NixOS (FHS dynamic binary). | Pin **URL versi spesifik** (mis. `platform-tools_r35.0.2-*.zip`) + **SHA-256 hardcoded** di binary Lintas, tolak path traversal Zip-Slip saat ekstraksi, dan **prioritaskan `adb` sistem** (wajib untuk Linux/NixOS via `android-tools`). |
| 2 | **Localhost Port Hijack & `scid`** | `adb forward tcp:<port>` tanpa waktu tutup & `scid` yang tidak dispesifikasi CSPRNG berisiko dibajak proses lokal lain selama sesi berjalan. | Generate `scid` 31-bit dengan **CSPRNG (`getrandom` / `OsRng`)**, bind ketat ke `127.0.0.1`, validasi handshake metadata `scrcpy-server` dalam `< 3 dtk`, dan **langsung jalankan `adb forward --remove`** begitu socket tersambung (window terbuka hanya milidetik). |
| 3 | **Pairing Code Leak & `ro.serialno` Spoof/Empty** | Menjalankan `adb pair ip:port <kode>` membocorkan kode pairing ke daftar proses OS (`ps aux` / WMI); `ro.serialno` bisa kosong atau placeholder (`0123456789ABCDEF`) di sebagian OEM; izin `~/.android/adbkey` tidak diaudit. | Kirim pairing code lewat **`stdin`** (bukan argumen CLI) + **`zeroize`** dari memori setelah selesai; gunakan **Device Fingerprint kanonik** (tolak serial kosong/placeholder, gabung `ro.serialno`/`ro.boot.serialno` + `ro.product.model` + verifikasi kunci TLS ADB); pastikan izin `adbkey` `0600` (Linux) / user-only ACL (Windows). |
| 4 | **`scrcpy-server` Tamper & Cleanup** | Path statis `/data/local/tmp/scrcpy-server.jar` rawan bentrok versi atau file sisa di HP. | Push ke path berversi `/data/local/tmp/lintas-scrcpy-server-<ver>.jar`, verifikasi SHA-256 lokal sebelum push, dan jalankan dengan **`cleanup=true`** agar server langsung menghapus dirinya sendiri setelah dimuat ke memori Android. |
| 5 | **File Transfer OS Edge Cases & Disk Exhaustion** | Belum menangani nama terlarang Windows (`CON`, `PRN`, `NUL`, `COM1..9`, trailing dot/space), serangan symlink, argument injection `.apk` (nama diawali `-`), dan partisi PC penuh saat pull file besar. | Sanitasi nama terlarang Windows + strip trailing dot/space; **tolak symlink** + verifikasi `canonicalize().starts_with(root)`; cek sisa ruang disk PC (`>= file_size + 200 MB`) sebelum pull; tulis ke `.lintas.part` lalu atomic rename; gunakan path absolut / pemisah `--` saat `adb install`. |
| 6 | **Clipboard Password Manager & Wayland** | Belum menghormati flag sensitif password manager (Bitwarden/KeePass/Android 13+), dan belum membahas pembatasan Wayland di Linux (Niri/wlroots vs GNOME). | Lewati sinkronisasi jika terdeteksi flag sensitif: Windows (`ExcludeClipboardContentFromMonitorProcessing`), Android 13+ (`EXTRA_IS_SENSITIVE`), Linux (`x-kde-passwordManagerHint=secret`). Di Linux Wayland, gunakan protokol **`wlr-data-control` / `ext-data-control`** dengan degradasi halus + banner jelas bila compositor tidak mendukung (mis. GNOME). |
| 7 | **Kompatibilitas Linux, NixOS & GPU Non-Vulkan** | Target hanya Windows (`D3D11VA`, `WASAPI`, `tray-icon`, `%APPDATA%`); default `wgpu` crash di GPU lawas non-Vulkan (seperti Intel HD 3000); belum ada panduan `udev` Android di Linux. | Pisahkan OS adapter lewat `trait` sejak Hari 1: **`wgpu` wajib aktifkan backend `DX12 \| VULKAN \| GL`** (agar GPU OpenGL 3.3 jalan mulus); decoder `D3D11VA` (Win) / `VA-API` (Linux) + fallback **software H.264**; audio `cpal` (`WASAPI`/`PipeWire`/`ALSA`); tray `tray-icon` (Win) / **`ksni`** (Linux Niri/KDE); path via crate `directories`; deteksi error `no permissions (udev)` di Linux + sediakan **`flake.nix`** untuk NixOS. |
| 8 | **Backpressure Video & OOM di Hardware 8 GB** | Tidak ada batas antrean frame decode → di CPU/GPU lambat, antrean frame menumpuk menyebabkan lag berdetik-detik dan lonjakan RAM. | Wajib pakai **bounded channel (`capacity = 2`, *latest-frame-wins*)** antara decoder dan renderer GPU: jika renderer sedang sibuk, buang frame lama (kecuali referensi decoder internal FFmpeg) agar latensi selalu konstan dan RAM terkunci. |
| 9 | **SQLite Concurrency & IPC Attack Surface** | SQLite multi-thread tanpa WAL/`busy_timeout` rawan crash `SQLITE_BUSY`; single-instance IPC tanpa spesifikasi payload rawan penyalahgunaan. | Kunci SQLite di 1 dedicated DB worker dengan `PRAGMA journal_mode = WAL`, `foreign_keys = ON`, `busy_timeout = 5000`, migrasi `user_version`, izin file `0600` (Linux). IPC single-instance (Named Pipe Win / Unix socket `$XDG_RUNTIME_DIR/lintas.sock` mode `0600`) **hanya menerima 1 pesan tetap `FOCUS_HUB`** (nol eksekusi perintah). |
| 10 | **Windows DLL Hijacking & FFI Safety** | Dynamic linking FFmpeg DLL di Windows rentan *DLL Search Order Hijacking* dari direktori kerja; kode `unsafe` FFmpeg rawan tersebar ke seluruh codebase. | Panggil `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR \| LOAD_LIBRARY_SEARCH_SYSTEM32)` di awal `main()` Windows; isolasi seluruh `unsafe` hanya di crate **`lintas-media-ffi`** (`#![forbid(unsafe_code)]` di semua crate lain); pasang `cargo audit` & `cargo deny` di CI. |

*(Seluruh perbaikan review v1.0 sebelumnya — `DeviceSession` 1 server aktif, anti-loop clipboard `\r\n` + 256 KB + 500 ms, `FLAG_SECURE`, fokus default dialog APK "Simpan saja", pembersihan `file_transfers` maks 24 jam, dan redaksi log + pratinjau — tetap dipertahankan 100%.)*

---

## 3. Target Pengguna & User Stories

### 3.1 Segmen Target
- **Power user ringan** (developer, mahasiswa/pelajar IT, gadget enthusiast, pekerja kreatif) di **Windows 10/11** dan **Linux** yang bersedia menyalakan USB/Wireless Debugging lewat panduan visual, tetapi tidak mau ribet CLI/PATH manual.

### 3.2 Profil Pengguna Utama
1. **Raka (Developer Windows 11, 2 HP Android):** Butuh Device Hub 1 klik, mirroring low-latency + audio + Turn Screen Off, drag-and-drop `.apk` aman, clipboard privat, ekspor log tersensor.
2. **Nadia (Knowledge Worker Windows 10/11, 1 HP harian):** Butuh onboarding visual tanpa terminal, auto-connect ringan di tray (USB prioritas, fallback Wi-Fi), clipboard privat (aman untuk password manager/OTP), dan tarik file terbaru dari HP.
3. **Arya (Developer Linux/NixOS, laptop 8 GB RAM / Intel HD 3000 non-Vulkan):** Butuh aplikasi Pure Rust yang bisa dicompile dan dijalankan native di Linux/Wayland (`Niri`/KDE) tanpa Vulkan, memakai `adb` sistem, audio PipeWire, tray StatusNotifierItem, dan fallback software decode tanpa bikin laptop lag.

### 3.3 Daftar 8 User Stories (MVP v0.1)
1. **Onboarding & Setup Tanpa CLI:** Deteksi `adb` sistem (≥ Platform-Tools 31) atau unduh versi terpin terverifikasi SHA-256 (Windows), panduan bergambar per merek HP (termasuk catatan OEM Xiaomi & deteksi izin `udev` di Linux).
2. **Mirroring Latensi Rendah, Audio & Kontrol Layar:** Jendela terpisah H.264 60fps, hardware decode + fallback software, kontrol mouse/keyboard penuh, audio PC terpisah volume-nya dari HP, dan pemulihan otomatis saat headset dicabut/pasang.
3. **Device Hub & Perpindahan Multi-Perangkat:** Deduplikasi berbasis fingerprint serial kanonik, pindah perangkat aktif 1 klik, maksimal 1 sesi aktif di v0.1.
4. **Auto-Connect di System Tray & Prioritas USB → Wi-Fi:** Koneksi headless diam-diam di background, prioritas USB, debounce 2 detik sebelum fallback ke Wi-Fi TLS saat kabel dicabut.
5. **Sinkronisasi Clipboard Teks Dua Arah yang Privat:** Jalan di mode mirroring maupun headless tray, batas 256 KB, anti-loop, menghormati penanda sensitif password manager, tanpa history/log.
6. **Drag-and-Drop File & Instalasi APK Aman:** Kirim PC → `/sdcard/Download` via `adb sync`, dialog `.apk` dengan default *"Simpan saja"* + peringatan keamanan, konfirmasi terpisah saat batch multi-file.
7. **Tarik File Terbaru dari HP dengan Proteksi Disk:** Multi-select dari `Download`, `DCIM`, `Documents`, cek sisa ruang disk PC, tulis atomik `.lintas.part`, progress bar, batal, ulangi, dan auto-rename `(1)`.
8. **Keamanan Lokal, Kontrol Perangkat & Ekspor Log Aman:** Otorisasi eksplisit, verifikasi Wi-Fi 2 lapis, "Lupakan perangkat" (cascade DB + panduan cabut izin di HP), dan pratinjau log tersensor wajib sebelum ekspor.

---

## 4. Cakupan Produk, Prioritisasi Fitur & Non-Goals

### 4.1 Must Have (Wajib — 5 Fitur Inti MVP v0.1)
1. **Setup & Onboarding Tanpa CLI + Linux `udev`/NixOS Detection:** Deteksi `adb` sistem, unduh terverifikasi SHA-256 (Windows), `scrcpy-server` dibundel, panduan OEM + panduan `udev` Linux.
2. **Mirroring H.264 Low-Latency, Kontrol & Audio Forwarding:** `wgpu` (`DX12 | VULKAN | GL`), FFmpeg LGPL (`D3D11VA` / `VA-API` / software fallback), *latest-frame-wins* buffer, `cpal` audio (`WASAPI` / `PipeWire` / `ALSA`), 3 preset kualitas, tombol navigasi, volume PC & HP terpisah.
3. **Device Hub (1 Perangkat Aktif) & Koneksi USB + Wireless TLS (Android 11+):** Deduplikasi fingerprint kanonik, pairing lewat `stdin` + `zeroize`, verifikasi Wi-Fi 2 lapis, prioritas USB + debounce 2 detik.
4. **Clipboard Teks Dua Arah Privat (Mirroring & Headless Tray):** Toggle cepat, anti-loop (`\r\n`→`\n` + hash + 500 ms), batas 256 KB, hormati penanda sensitif password manager, dukungan `wayland-data-control` Linux, nol riwayat/log.
5. **Transfer File Ringkas Aman (`adb sync`):** Drag-and-drop PC→HP, dialog `.apk` aman, pull multi-file terbaru dari 3 folder, sanitasi nama file Windows/Linux (termasuk reserved names & tolak symlink), cek ruang disk, atomic write, antrean sekuensial 1 file aktif.

### 4.2 Should Have (Kandidat Pangkas Berurutan Bila Jadwal Ketat)
1. Auto-Connect diam-diam di background per perangkat.
2. Kontrol layar tambahan: *Turn Screen Off*, *Stay Awake (Saat Dicas)*, *Screenshot ke PC*.
3. Opsi *Power-off / Lock on Disconnect* (`--power-off-on-close`, default mati, wajib lolos QA ≥ 3 merek).
4. Ekspor Log Diagnostik Tersensor + Pratinjau & Cek Update GitHub opsional (opt-in, HTTPS `rustls`, maks 1x/24 jam).
5. Terjemahan Bahasa Indonesia penuh (`fluent`) & pemolesan tema kustom `egui`.

### 4.3 Won't Have di v0.1 (Roadmap v1.1 / v2+)
- **v1.1:** Rekam layar ke MP4 (sinkronisasi A/V + proteksi korup), paket rilis resmi Linux (`.AppImage` / `.deb` / nixpkgs).
- **v2+:** Notifikasi real-time via Companion APK opsional, Virtual Display, Multi-Session bersamaan, File Explorer penuh, Codec H.265/AV1, Clipboard gambar/file, macOS.

### 4.4 Non-Goals Permanen
- Akses jarak jauh lewat internet (cloud relay), akun pengguna, sinkronisasi cloud, telemetri/analitik.
- Dukungan iOS / iPhone.
- Virtual webcam/mic, cross-control mouse antar layar, SMS/telepon, OTG/HID fisik, Cast ke TV, fitur AI.

---

## 5. Spesifikasi Fungsional & Sistem Inti

### 5.1 Kompatibilitas OS & Hardware
- **Windows 10 / 11 (64-bit — Resmi v0.1):** GPU DX12/Vulkan/OpenGL, decoder `D3D11VA` + fallback CPU, audio `WASAPI`, tray `tray-icon`.
- **Linux 64-bit (Native Dev & Experimental v0.1):**
  - Mendukung X11 & Wayland (`Niri`, Sway, Hyprland, KDE Plasma, GNOME).
  - Wajib mendukung GPU non-Vulkan (seperti **Intel HD Graphics 3000 / OpenGL 3.3**) melalui backend `wgpu` `GL` (`glow`) + fallback software decode H.264 agar berjalan mulus di RAM 8 GB.
  - Audio via `cpal` (`PipeWire`/`PulseAudio`/`ALSA`).
  - System Tray via `ksni` (D-Bus StatusNotifierItem); jika DE tidak punya tray, fallback aman ke jendela Hub biasa tanpa crash.
  - NixOS: Mendukung `adb` sistem (`pkgs.android-tools`) dan `flake.nix` devShell tanpa mengunduh binary FHS yang tidak kompatibel.
- **Android 11+ (Resmi)** & **Android 8–10 (Soft-Allow USB)** dengan banner diagnostik non-intrusif; edge case audio Android 11 (layar harus tidak terkunci saat mulai) ditangani tanpa memutus video.

### 5.2 State Machine `DeviceSession` & Aturan Transport
Seluruh status sesi dibungkus dalam `struct DeviceSession` per perangkat (nol global mutable state):

```mermaid
stateDiagram-v2
    [*] --> Disconnected
    Disconnected --> Connecting : Auto-connect / Klik Sambungkan
    Connecting --> ConnectedHeadless : ADB + scrcpy-server (video=off, audio=off)
    Connecting --> ConnectedMirroring : Klik Buka Layar
    Connecting --> Disconnected : Gagal / Dibatalkan / Serial Mismatch
    ConnectedHeadless --> ConnectedMirroring : Buka Layar (restart 1 server)
    ConnectedMirroring --> ConnectedHeadless : Tutup Mirroring (clipboard aktif)
    ConnectedMirroring --> Disconnected : Tutup Mirroring (clipboard mati)
    ConnectedHeadless --> SwitchingTransport : USB dicabut (debounce 2 dtk) / USB dicolok
    ConnectedMirroring --> SwitchingTransport : USB dicabut (debounce 2 dtk) / USB dicolok
    SwitchingTransport --> ConnectedHeadless : Pulih (mode sebelumnya headless)
    SwitchingTransport --> ConnectedMirroring : Pulih (buka ulang Mirroring)
    SwitchingTransport --> Disconnected : Fallback gagal
```

**Aturan Wajib Transport:**
1. **Kanonik Fingerprint:** Identitas HP = `ro.serialno` yang divalidasi (tolak kosong/`unknown`/`0123456789ABCDEF`), fallback `ro.boot.serialno`, dipadukan dengan `ro.product.model` + otentikasi TLS ADB.
2. **Prioritas USB & Debounce 2 Detik:** USB selalu menang; cabut USB tunggu 2 detik sebelum fallback ke Wi-Fi TLS agar kabel longgar tidak *flapping*.
3. **Proteksi Transfer:** Jika USB baru dicolok saat transfer Wi-Fi berjalan, tunggu transfer selesai dulu. Jika USB dicabut saat transfer USB berjalan, tandai Gagal + sediakan tombol *Ulangi* + hapus file `.lintas.part` korup.
4. **Isolasi Proses & Port:** `scid` acak CSPRNG 31-bit (`localabstract:scrcpy_<scid>`), `adb forward` ke port dinamis `127.0.0.1:0` yang langsung di-`--remove` segera setelah socket tersambung, dan **jangan pernah memanggil `adb kill-server`** saat Lintas keluar.

### 5.3 Pipeline Video, Audio, Backpressure & Kontrol
- **Codec Video (MVP):** H.264. Decoder lewat `trait VideoDecoder`: `D3D11VA` (Windows) → `VA-API` (Linux) → fallback otomatis software decode CPU (`FFmpeg h264`).
- **Backpressure (Latest-Frame-Wins):** Antrean frame terdecode menuju tekstur `wgpu` dibatasi **maksimal 2 slot**. Jika GPU sibuk (mis. laptop lawas), frame lama dibuang sehingga latensi tidak pernah menumpuk dan memori stabil.
- **Kompatibilitas Shader GPU Lawas (Wajib untuk Intel HD 3000):** Pipeline `wgpu` wajib mengunci batas `wgpu::Limits::downlevel_webgl2_defaults()` — konversi warna `YUV420P`/`NV12 → RGB` wajib memakai **Fragment Shader standar** (bukan Compute Shader yang butuh OpenGL 4.3+), sehingga jalan mulus di OpenGL 3.3 (Mesa Crocus Intel HD 3000) maupun DX12/Vulkan.
- **Rotasi & `FLAG_SECURE`:** SPS/PPS baru saat rotasi memicu resize tekstur GPU tanpa memutus sesi. Layar hitam DRM/perbankan (`FLAG_SECURE`) didokumentasikan di FAQ.
- **Preset Kualitas:**
  - *Rendah:* `1280 px`, maks `60 FPS`, `4 Mbps` *(direkomendasikan untuk GPU/CPU lawas)*
  - *Seimbang (Default):* `1920 px`, maks `60 FPS`, `8 Mbps`
  - *Tinggi:* `1920 px`, maks `60 FPS`, `16 Mbps`
- **Ketahanan Audio:** Perubahan output audio OS (colok/cabut headset di Windows WASAPI maupun Linux PipeWire) melakukan *re-init* stream audio secara independen tanpa memutus video.

### 5.4 Clipboard Teks Dua Arah yang Privat
- Jalan di mode mirroring maupun headless tray, batas ukuran **256 KB**, normalisasi newline (`\r\n` → `\n`) sebelum hash anti-loop + jendela suppression `500 ms`.
- **Proteksi Password Manager (Wajib):**
  - Windows: Cek format `ExcludeClipboardContentFromMonitorProcessing` / `CanIncludeInClipboardHistory` → **skip sinkronisasi** bila aktif.
  - Linux: Cek MIME `x-kde-passwordManagerHint` (`secret`) → **skip sinkronisasi** bila aktif.
  - Android 13+: Hormati flag `EXTRA_IS_SENSITIVE` (dokumentasikan batasan jika `scrcpy-server` meneruskan event).
- **Linux Wayland:** Gunakan `wayland-data-control` (`wlr-data-control`/`ext-data-control`) agar headless sync berjalan di Niri/Sway/KDE; bila compositor tidak mendukung (mis. GNOME), tampilkan banner informatif dan jalankan sinkronisasi saat jendela aktif saja.
- **Privasi Mutlak:** Nol tabel riwayat di DB, nol penyimpanan jangka panjang di RAM, nol logging isi clipboard.

### 5.5 Transfer File Ringkas Aman (`adb sync`)
- Wajib memakai protokol biner **`adb sync`** secara langsung (bukan menyusun string `adb shell`, mencegah *shell injection*).
- **Sanitasi & Proteksi Path (Windows + Linux):**
  - Tolak segmen `..`, `\0`, path absolut dari HP, dan **tolak symlink** di kedua arah.
  - Di Windows, ganti karakter ilegal (`: * ? " < > |`), hapus spasi/titik di akhir nama, dan beri prefiks `_` pada nama terlarang (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
  - Validasi `canonicalize(dest_dir)` dan pastikan file tujuan berada di dalam `dest_dir` sebelum menulis.
- **Proteksi Disk & Atomicity:** Sebelum pull HP → PC, periksa ruang kosong partisi tujuan (`>= file_size + 200 MB`); unduh ke `<nama>.lintas.part`, hapus jika batal/gagal, dan lakukan *atomic rename* + auto-rename `(1)`, `(2)` bila nama sudah ada.
- **Keamanan `.apk`:** Fokus tombol default dialog wajib **"Simpan saja"** (bukan *Install*), tampilkan nama file + ukuran + peringatan sumber APK, konfirmasi `.apk` terpisah saat drag-and-drop multi-file, dan jalankan `adb install` dengan path absolut kanonik (anti argument injection).
- **Antrean & Skala Folder Besar:** Sekuensial (1 file aktif per sesi) agar tidak mengganggu latensi mirroring; daftar pull (`Download`/`DCIM`/`Documents`) dibatasi default **100 file terbaru** (+ tombol *Muat lebih banyak*) agar ribuan foto kamera tidak membebani RAM/UI.
- **Fallback Drag-and-Drop Linux/Wayland:** Selain drag-and-drop, panel Transfer File wajib menyediakan tombol **"Pilih File…"** via dialog native OS (`rfd` / XDG Desktop Portal) agar pengiriman tetap jalan meski compositor Wayland membatasi DnD.

---

## 6. Arsitektur Workspace Rust & Pembagian Kerja 2 Orang

Struktur Cargo Workspace dirancang agar seluruh kode `unsafe` (FFmpeg/Win32) terisolasi ketat, build cepat di laptop 8 GB RAM, dan kerja berdua tidak saling konflik:

```text
lintas/
├── Cargo.toml                  # Workspace manifest
├── flake.nix                   # NixOS devShell (Rust, FFmpeg, android-tools, GL, Wayland, SQLite)
├── crates/
│   ├── lintas-core/            # #![forbid(unsafe_code)] DeviceSession FSM, fingerprint, config, i18n
│   ├── lintas-adb/             # #![forbid(unsafe_code)] ADB client, adb sync, mDNS, TLS pair (stdin+zeroize)
│   ├── lintas-scrcpy/          # #![forbid(unsafe_code)] Protokol scrcpy-server (video/audio/control/clip)
│   ├── lintas-storage/         # #![forbid(unsafe_code)] SQLite WAL actor, migrasi user_version, redaksi log
│   ├── lintas-platform/        # OS traits: tray (tray-icon/ksni), clipboard (arboard+sensitive), IPC, disk-free
│   ├── lintas-media-ffi/       # SATU-SATUNYA crate yang boleh unsafe: FFmpeg LGPL decoder + cpal audio
│   └── lintas-app/             # UI egui + winit + wgpu (DX12|VULKAN|GL) + entry point + DLL hardening Win
```

**Pembagian Kerja Ideal (Windows + Linux/NixOS):**
- **Kontributor A (mis. Fatih — Windows):** `lintas-media-ffi` (`FFmpeg D3D11VA` + `cpal WASAPI`), `lintas-scrcpy` video/audio demux, renderer `wgpu` di `lintas-app`, Windows tray/single-instance/DLL hardening & installer.
- **Kontributor B (mis. Arya — Linux/NixOS):** `lintas-core` (`DeviceSession` FSM, fingerprint), `lintas-adb` (`adb sync`, mDNS, pairing `stdin`+`zeroize`, deteksi `udev`), `lintas-storage` (SQLite WAL + redaksi log), `lintas-platform` adapter Linux (`ksni`, `wayland-data-control`, Unix socket IPC, `flake.nix`), dan validasi backend `wgpu GL` + software decode di Intel HD 3000.

---

## 7. Rancangan Database Lokal (SQLite Hardened)

- **Lokasi:**
  - Windows: `%APPDATA%\Lintas\lintas.db`
  - Linux: `$XDG_DATA_HOME/lintas/lintas.db` (izin file `0600`, direktori `0700`)
- **Konfigurasi Wajib Saat Open:**
  - `PRAGMA foreign_keys = ON;`
  - `PRAGMA journal_mode = WAL;`
  - `PRAGMA busy_timeout = 5000;`
  - `PRAGMA synchronous = NORMAL;`
  - Skema dikelola lewat migrasi deterministik berbasis `PRAGMA user_version`.
- **Tabel (5 tabel, nol `clipboard_history`, nol pairing code, nol akun/telemetri):**
  1. `app_settings` (Singleton `CHECK (id = 1)`): `locale`, `adb_path`, `adb_license_accepted_at`, `default_quality_preset`, `clipboard_disclosure_shown`, `check_updates_enabled`, `minimize_to_tray_on_close`, `default_download_dir`, `updated_at`.
  2. `devices`: `id` (UUID v4 PK), `serial_number` (UNIQUE, kanonik), `display_name`, `manufacturer`, `model`, `android_version`, `api_level`, `is_officially_supported`, `paired_at`, `last_connected_at`, `last_transport`, `created_at`, `updated_at`.
  3. `device_preferences` (1:1 `ON DELETE CASCADE`): `auto_connect`, `clipboard_sync_enabled`, `quality_preset_override`, `audio_enabled`, `pc_audio_volume` (`0..100`), `pc_audio_muted`, `turn_screen_off_on_mirror`, `stay_awake_while_charging`, `power_off_on_disconnect`, `mirror_window_width`, `mirror_window_height`, `updated_at`.
  4. `device_wireless_endpoints` (1:N `ON DELETE CASCADE`, `UNIQUE(device_id, last_ip, last_port)`): `mdns_service_name`, `last_ip`, `last_port`, `is_tls_paired`, `last_seen_at`.
  5. `file_transfers` (1:N `ON DELETE CASCADE`, sementara): dibersihkan otomatis saat aplikasi keluar normal dan pada startup untuk entri `> 24 jam`; **tidak pernah masuk ekspor log**.

---

## 8. Daftar Periksa Keamanan & Kepatuhan Lisensi (Security Gate)

Sebelum rilis v0.1, seluruh item berikut **wajib lulus**:
1. **Zero Unsafe Leakage:** `#![forbid(unsafe_code)]` aktif di semua crate kecuali `lintas-media-ffi`.
2. **Dependency Hygiene:** `cargo audit` (0 kerentanan kritikal/tinggi) & `cargo deny` (verifikasi lisensi kompatibel Apache-2.0/MIT/BSD/LGPL, nol crate GPL).
3. **Lisensi Pihak Ketiga:**
   - `scrcpy-server` (Apache-2.0): dibundel + teks lisensi & atribusi.
   - `adb` (Android SDK License): tidak dibundel; pakai sistem jika ≥ Platform-Tools 31, atau unduh URL versi terpin + verifikasi SHA-256 + persetujuan lisensi.
   - `FFmpeg` (LGPL v2.1/v3): dynamic linking build LGPL murni (tanpa GPL `x264`/`x265`) + sertakan lisensi & informasi source.
4. **Windows & Binary Path Hardening:** Panggil `SetDefaultDllDirectories` sebelum load DLL FFmpeg di Windows; validasi `app_settings.adb_path` saat startup (harus path absolut, bukan file world-writable, dan lolos cek `adb version ≥ 31`) sebelum dieksekusi.
5. **Network Egress Minimal:** Nol telemetri. Hanya maksimal 2 koneksi keluar (keduanya opt-in/dengan persetujuan): unduhan `adb` terpin HTTPS, dan cek update GitHub opsional via `rustls` (timeout `< 5 dtk`, maks 1x/24 jam, tanpa auto-download/execute).
6. **Ekspor Log Tersensor + Pratinjau:** Sensor otomatis `serial_number`, IP, nama mDNS, path home user (`C:\Users\<REDACTED>` dan `/home/<REDACTED>`), nama kustom perangkat, buang seluruh nama file transfer & isi clipboard, dan wajib tampilkan pratinjau sebelum simpan.

---

## 9. Kriteria Siap Rilis (Launch Readiness) & Metode Uji

| Area | Target v0.1 | Metode Verifikasi |
|---|---|---|
| **Idle di Tray** | RAM `< 100 MB`, CPU `< 1%` | Pengukuran 15 menit mode headless (Windows Task Manager & Linux `ps`/`htop`). |
| **Mirroring 1080p60 (Windows)** | RAM `< 350 MB`, CPU `< 15%` | Preset Seimbang + D3D11VA aktif di Windows 10/11. |
| **Fallback Laptop Lawas (Linux)** | RAM `< 300 MB`, stabil tanpa OOM/freeze | Uji di Intel i3-2350M / 8 GB RAM / HD 3000 (`wgpu GL` + software decode, preset Rendah 720p60). |
| **Latensi End-to-End** | Selisih `≤ 16 ms` (~1 frame) vs `scrcpy` | Kamera `≥ 240 fps` berdampingan HP & PC, median `≥ 10` sampel. |
| **Ketahanan & Recovery** | 4 jam tanpa leak + 50x cabut-colok USB | Uji beban 4 jam + 50 siklus transisi USB↔Wi-Fi + uji cabut/colok headset. |
| **Security Tests** | 100% pass unit & negative tests | Test Zip-Slip, Windows reserved filenames (`CON`/`NUL`), symlink escape, APK `-flag` injection, redaksi log, serial mismatch Wi-Fi, dan clipboard sensitive-flag skip. |
| **Kompatibilitas Perangkat** | Lulus `≥ 3` merek Android 11+ | Samsung, Xiaomi (termasuk Security settings), Oppo/vivo di Windows 10/11 + uji harian di Linux/NixOS. |
| **Usability Onboarding** | `≥ 4/5` peserta tersambung mandiri | Sesi usability test tanpa bantuan terminal. |

---

## 10. Roadmap 6 Bulan (2 Kontributor: Windows + Linux/NixOS)

| Bulan | Target Milestone | Fokus Kerja Paralel (Windows & Linux) |
|---|---|---|
| **Bulan 1** | Video tampil lewat USB di Windows & Linux | Setup Cargo workspace + `flake.nix`, `DeviceSession`, protokol `scrcpy-server` (`scid` CSPRNG, `cleanup=true`), FFmpeg LGPL (`D3D11VA` + software fallback), kanvas `wgpu` (`DX12 \| VULKAN \| GL`) + *latest-frame-wins* buffer. |
| **Bulan 2** | Kontrol, audio, toolbar & benchmark awal | Input mouse/keyboard, audio `cpal` (`WASAPI` + `PipeWire`/ALSA + recovery ganti output), 3 preset kualitas, toolbar kontrol, benchmark latensi pertama vs `scrcpy`. |
| **Bulan 3** | Device Hub, Wireless TLS & auto-connect | SQLite WAL + migrasi, deduplikasi fingerprint kanonik, Wireless Debugging TLS (pairing `stdin`+`zeroize` + verifikasi 2 lapis), prioritas USB + debounce 2 dtk, auto-connect tray (`tray-icon` + `ksni`). |
| **Bulan 4** | Clipboard privat & transfer file aman | Headless clipboard (`arboard` + sensitive flag skip + `wayland-data-control`, batas 256 KB, anti-loop), protokol `adb sync` (drag-and-drop, dialog `.apk` aman, pull 3 folder, sanitasi nama/symlink, cek ruang disk, atomic `.part`). |
| **Bulan 5** | Onboarding, single-instance, i18n & hardening | Deteksi `adb` sistem + unduh versi terpin SHA-256 (Win) + panduan `udev` (Linux), panduan OEM bergambar, IPC single-instance (`FOCUS_HUB` only), `fluent` EN/ID, tema kustom `egui`, ekspor log tersensor + pratinjau, DLL hardening Windows. |
| **Bulan 6** | QA Security, uji 3 merek & rilis v0.1 | Security negative tests + `cargo audit`/`cargo deny`, uji 4 jam + 50x cabut-colok, uji di Intel HD 3000 NixOS & Windows 10/11, usability test 5 pengguna, pangkas *Should Have* bila perlu, rilis GitHub v0.1 (Apache-2.0). |
