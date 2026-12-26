{
  description = "Lintas — Local-only Android-to-PC mirroring, private clipboard, and safe file transfer in pure Rust";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in {
      devShells = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          cargoEnv = ''
            export CARGO_HOME="$PWD/.cargo-home"
            export CARGO_TARGET_DIR="$PWD/target"
          '';
        in {
          # Lightweight Day-0 / core devShell (fast on 8 GB RAM, low disk footprint)
          default = pkgs.mkShell {
            packages = with pkgs; [
              rustc
              cargo
              rustfmt
              clippy
              pkg-config
              sqlite
            ];
            shellHook = cargoEnv;
          };

          # Full desktop + media devShell for UI/wgpu/FFmpeg/ADB integration on Linux/NixOS
          desktop = pkgs.mkShell {
            packages = with pkgs; [
              rustc
              cargo
              rustfmt
              clippy
              pkg-config
              sqlite
              android-tools
              ffmpeg-headless
              libGL
              wayland
              libxkbcommon
              alsa-lib
            ];
            shellHook = cargoEnv + ''
              export LD_LIBRARY_PATH="${pkgs.lib.makeLibraryPath [
                pkgs.libGL
                pkgs.wayland
                pkgs.libxkbcommon
                pkgs.alsa-lib
              ]}:''${LD_LIBRARY_PATH:-}"
            '';
          };
        });
    };
}
