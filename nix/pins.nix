/*
  Local Nix derivations for armada-client's commit-boundary gate and agent tooling:
  pkgs.nodejs_22 (exact version 22.20.0, pinned nixpkgs ac62194c), official agy CLI, omp,
  and the Aeneas (c5eb4a2) verification-backend extractor used by `lean/`.
*/
{ pkgs }:
{
  nodejs = pkgs.nodejs_22;

  agy = pkgs.stdenv.mkDerivation {
    pname = "agy";
    version = "1.5.15";
    src = pkgs.fetchurl {
      url = "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.15-5514532022517760/linux-x64/cli_linux_x64.tar.gz";
      hash = "sha512-rz8L5YuEdZQNefmr6hnnYuzD0mXqn1bP+N2AXie6KZtEowWnlQSn/+br36KaKUxW7cTK7Rh1mQv68v7xUI7IsA==";
    };
    nativeBuildInputs = [ pkgs.autoPatchelfHook ];
    buildInputs = [
      pkgs.stdenv.cc.cc.lib
      pkgs.zlib
    ];
    sourceRoot = ".";
    installPhase = ''
      runHook preInstall
      install -Dm755 antigravity $out/bin/agy
      runHook postInstall
    '';
    meta.mainProgram = "agy";
  };

  omp = pkgs.stdenvNoCC.mkDerivation {
    pname = "omp";
    version = "19.1.1";
    src = pkgs.fetchurl {
      url = "https://github.com/can1357/oh-my-pi/releases/download/v19.1.1/omp-linux-x64";
      hash = "sha256-BOlJD5OU2m1oBEdMwuQes9GPjiYhXfSzS91K1MDYpAE=";
    };
    dontUnpack = true;
    dontStrip = true;
    dontPatchELF = true;
    installPhase = ''
      runHook preInstall
      install -Dm755 $src $out/bin/omp
      runHook postInstall
    '';
    meta.mainProgram = "omp";
  };

  # Aeneas nightly-2026.11.08-c5eb4a2: extracts Rust MIR into the Lean backend
  # consumed by lean/ (see lean-toolchain, lean/lakefile.lean). Ships its own
  # `backends/lean` Lean library sources alongside the `aeneas` binary.
  aeneas = pkgs.stdenv.mkDerivation {
    pname = "aeneas";
    version = "nightly-2026.11.08-c5eb4a2";
    src = pkgs.fetchurl {
      url = "https://github.com/AeneasVerif/aeneas/releases/download/nightly-2026.11.08-c5eb4a2/aeneas-linux-x86_64.tar.gz";
      hash = "sha256-L+mDzEQveUOxiv0Q61d8h8FXJLnKVC7gN5N/LcWr6Xs=";
    };
    nativeBuildInputs = [ pkgs.autoPatchelfHook ];
    buildInputs = [
      pkgs.stdenv.cc.cc.lib
      pkgs.gmp
      pkgs.zlib
    ];
    sourceRoot = ".";
    installPhase = ''
      runHook preInstall
      install -Dm755 aeneas $out/bin/aeneas
      mkdir -p $out/share/aeneas/backends
      cp -r backends/lean $out/share/aeneas/backends/lean
      chmod -R u+w $out/share/aeneas/backends/lean
      runHook postInstall
    '';
    meta.mainProgram = "aeneas";
  };
}
