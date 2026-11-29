/*
  Lean 4.35.0 toolchain pin (STAGE 0 for `lean/` — see lean-toolchain and
  docs referenced from lean/ArmadaClient.lean).

  `lean4350` unpacks the official linux release tarball as-is (autoPatchelfHook
  rewrites its ELF interpreter/rpath against the Nix-built runtime libs it was
  linked against upstream: libstdc++, libgmp, libuv, zlib).

  `leanDispatch` is a thin exec shim: it reads the repo-root `lean-toolchain`
  file (the same file `elan`/`lake` would read) and refuses to run anything it
  was not built to run. Today that is exactly one pin, `leanprover/lean4:v4.35.0`;
  a second supported pin is a second `case` arm here, never a silent fallback.
  It wraps `lean`, `lake`, `leanc`, and `lean4checker` — the last of those ships
  in this release under the name `leanchecker` (there is no `lean4checker`
  binary in the v4.35.0 linux tarball; the shim keeps the conventional name for
  callers and execs the binary that actually exists).
*/
{ pkgs }:
let
  lean4350 = pkgs.stdenv.mkDerivation {
    pname = "lean4";
    version = "4.35.0";
    src = pkgs.fetchurl {
      url = "https://github.com/leanprover/lean4/releases/download/v4.35.0/lean-4.35.0-linux.tar.zst";
      hash = "sha256-colZekRUMkbJInuMrlAXZ+CVzhf21Ei5X8So3Jcmj20=";
    };
    nativeBuildInputs = [
      pkgs.autoPatchelfHook
      pkgs.zstd
    ];
    buildInputs = [
      pkgs.stdenv.cc.cc.lib
      pkgs.gmp
      pkgs.libuv
      pkgs.zlib
    ];
    installPhase = ''
      runHook preInstall
      mkdir -p $out
      cp -r --no-preserve=ownership . $out/
      chmod -R u+w $out
      runHook postInstall
    '';
    meta.mainProgram = "lean";
  };

  wrappedPrograms = {
    lean = "lean";
    lake = "lake";
    leanc = "leanc";
    lean4checker = "leanchecker";
  };

  # One tiny `writeShellScriptBin` per wrapped program name: each checks the
  # repo-root `lean-toolchain` pin and execs the matching real binary out of
  # `lean4350`, or fails loud on an unrecognized pin — never a silent fallback.
  mkShim =
    shimName: realName:
    pkgs.writeShellScriptBin shimName ''
      pin="leanprover/lean4:v4.35.0"
      if [ -f lean-toolchain ]; then
        pin="$(tr -d '[:space:]' < lean-toolchain)"
      fi
      case "$pin" in
        leanprover/lean4:v4.35.0)
          exec ${lean4350}/bin/${realName} "$@"
          ;;
        *)
          echo "leanDispatch: unsupported lean-toolchain pin: $pin" >&2
          exit 1
          ;;
      esac
    '';

  leanDispatch = pkgs.symlinkJoin {
    name = "lean-dispatch";
    paths = pkgs.lib.mapAttrsToList mkShim wrappedPrograms;
  };
in
{
  inherit lean4350 leanDispatch;
}
