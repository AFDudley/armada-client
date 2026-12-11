#!/usr/bin/env node
/**
 * S2-2: standalone, zero-Node Rust `armada-daemon` Linux x64 release
 * tarball — the production packager that replaces the deprecated Node
 * daemon release (`scripts/package-linux.mjs`, P1-10) for deployment.
 *
 * Compiles `crates/daemon` (the `armada-daemon` binary, release profile)
 * and `apps/web` (the browser static assets: `dist/api.js`, `dist/app.js`,
 * `index.html`, `src/styles.css`, `public/favicon.svg`), then stages them
 * under a release directory:
 *   armada-daemon                 <- launcher: exec bin/armada-daemon "$@"
 *   bin/armada-daemon             <- the compiled release binary
 *   web/index.html
 *   web/dist/{api,app}.js(.map)
 *   web/src/styles.css
 *   web/public/favicon.svg        <- served at GET /public/favicon.svg
 *                                    by crates/daemon's --static-dir
 *                                    (image/svg+xml via content_type_for)
 *   web/wasm/armada_wasm.wasm     <- OPTIONAL: only when
 *                                    `packages/wasm-core/dist/armada_wasm.wasm`
 *                                    exists in this checkout
 *   circuits-manifest.json        <- OPTIONAL: only with `--circuits-manifest
 *                                    <path>` — verification metadata for the
 *                                    circuit artifacts the release expects
 *                                    `apps/web`'s `artifactsBaseUrl` to serve,
 *                                    copied through byte-for-byte
 *   SHA256SUMS                    <- sha256 of every file above, relative paths
 *
 * and packs that directory into a real ustar `.tar.gz` under `--out-dir`
 * (default `dist-release/`) via `tar-mini.mjs` — a dependency-free Node
 * builtin archiver, not a shelled-out system `tar` (see that module's own
 * doc comment for why). Zero `node` binary, zero `node_modules`, zero
 * `apps/daemon` JS file anywhere in the staged tree.
 *
 * `scripts/test.mjs --verify-production-pack` is the live oracle: it runs
 * this packager into a scratch directory, extracts the resulting tarball,
 * verifies every `SHA256SUMS` entry, confirms there is no Node anywhere in
 * the extracted tree, and spawns the extracted `bin/armada-daemon` for a
 * full HTTP E2E loop — see that function for the behavioral proof this
 * packaging exists to satisfy.
 */
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative } from "node:path";
import { createHash } from "node:crypto";
import { packDirToTarGz } from "./tar-mini.mjs";

const VERSION = "0.1.0";
const DAEMON_BIN_REL = "target/release/armada-daemon";
const WASM_SRC_REL = "packages/wasm-core/dist/armada_wasm.wasm";

/** Mirror `scripts/test.mjs`'s `sqliteLinkEnv`/`cargoRuntimeEnv`: outside
 * the Nix gate, `rusqlite`'s non-bundled feature links the *system*
 * `libsqlite3` via `pkg-config`; fall back to a prebuilt `/nix/store` `.so`
 * if there is no `sqlite3.pc` on the search path. Kept as its own small
 * copy here (rather than imported from `scripts/test.mjs`) so this
 * packager runs standalone, exactly as a release engineer would invoke it
 * outside any test harness. */
function cargoRuntimeEnv() {
  const probe = spawnSync("pkg-config", ["--exists", "sqlite3"]);
  if (probe.status === 0) return { ...process.env };
  const storeDir = "/nix/store";
  if (!existsSync(storeDir)) return { ...process.env };
  for (const name of readdirSync(storeDir)) {
    if (!/^[a-z0-9]+-sqlite-[0-9]/.test(name)) continue;
    const libDir = join(storeDir, name, "lib");
    if (existsSync(join(libDir, "libsqlite3.so"))) {
      const ld = process.env.LD_LIBRARY_PATH
        ? `${libDir}:${process.env.LD_LIBRARY_PATH}`
        : libDir;
      return { ...process.env, SQLITE3_LIB_DIR: libDir, LD_LIBRARY_PATH: ld };
    }
  }
  return { ...process.env };
}

function buildDaemonRelease(cwd) {
  const r = spawnSync(
    "cargo",
    [
      "build",
      "--release",
      "--manifest-path",
      join(cwd, "crates/daemon/Cargo.toml"),
    ],
    { cwd, encoding: "utf8", env: cargoRuntimeEnv() },
  );
  if (r.status !== 0) {
    process.stderr.write(r.stderr ?? "");
    return null;
  }
  const bin = join(cwd, DAEMON_BIN_REL);
  return existsSync(bin) ? bin : null;
}

function buildWebAssets(cwd) {
  const node = process.execPath;
  const buildScript = join(cwd, "apps/web/build.mjs");
  const r = spawnSync(node, [buildScript], { cwd, encoding: "utf8" });
  if (r.status !== 0) process.stderr.write(r.stderr ?? "");
  return (
    r.status === 0 &&
    existsSync(join(cwd, "apps/web/dist/app.js")) &&
    existsSync(join(cwd, "apps/web/dist/api.js")) &&
    existsSync(join(cwd, "apps/web/dist/bundle.js")) &&
    existsSync(join(cwd, "apps/web/dist/vendor/snarkjs.min.js"))
  );
}

function launcherScript() {
  return [
    "#!/bin/sh",
    "# S2-2: zero-Node launcher for the standalone Rust armada-daemon release.",
    "# The daemon itself serves the HTTP API; ./web holds the static browser",
    "# assets a reverse proxy (or the operator) fronts alongside it — see",
    "# stack/README.md.",
    'dir=$(cd "$(dirname "$0")" && pwd)',
    'exec "$dir/bin/armada-daemon" "$@"',
    "",
  ].join("\n");
}

function listFilesRecursive(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listFilesRecursive(full));
    else out.push(full);
  }
  return out;
}

function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

/** Stage the release tree under `stageDir` (`bin/`, `web/`, the launcher,
 * and the two optional additions below), then write a `SHA256SUMS`
 * manifest over every staged file.
 *
 * `circuitsManifestPath`, when non-null, is copied byte-for-byte to
 * `circuits-manifest.json` at the release root — verification metadata
 * the release ships alongside the binary, never parsed or validated
 * here (this packager has no opinion on the manifest's schema).
 *
 * `packages/wasm-core/dist/armada_wasm.wasm`, when present in this
 * checkout, is copied to `web/wasm/armada_wasm.wasm`; absent, `web/wasm/`
 * is never created — `packages/wasm-core` does not exist yet in this
 * repo, so this is forward-compatible staging, not a current output. */
function stageRelease(cwd, stageDir, daemonBinPath, circuitsManifestPath) {
  mkdirSync(join(stageDir, "bin"), { recursive: true });
  writeFileSync(
    join(stageDir, "bin/armada-daemon"),
    readFileSync(daemonBinPath),
  );
  chmodSync(join(stageDir, "bin/armada-daemon"), 0o755);

  mkdirSync(join(stageDir, "web/dist"), { recursive: true });
  mkdirSync(join(stageDir, "web/src"), { recursive: true });
  mkdirSync(join(stageDir, "web/public"), { recursive: true });
  writeFileSync(
    join(stageDir, "web/index.html"),
    readFileSync(join(cwd, "apps/web/index.html")),
  );
  writeFileSync(
    join(stageDir, "web/src/styles.css"),
    readFileSync(join(cwd, "apps/web/src/styles.css")),
  );
  writeFileSync(
    join(stageDir, "web/public/favicon.svg"),
    readFileSync(join(cwd, "apps/web/public/favicon.svg")),
  );
  const webDistSrc = join(cwd, "apps/web/dist");
  for (const file of listFilesRecursive(webDistSrc)) {
    const rel = relative(webDistSrc, file);
    const dest = join(stageDir, "web/dist", rel);
    mkdirSync(join(dest, ".."), { recursive: true });
    writeFileSync(dest, readFileSync(file));
  }

  const wasmSrc = join(cwd, WASM_SRC_REL);
  if (existsSync(wasmSrc)) {
    mkdirSync(join(stageDir, "web/wasm"), { recursive: true });
    writeFileSync(
      join(stageDir, "web/wasm/armada_wasm.wasm"),
      readFileSync(wasmSrc),
    );
  }

  if (circuitsManifestPath !== null) {
    writeFileSync(
      join(stageDir, "circuits-manifest.json"),
      readFileSync(circuitsManifestPath),
    );
  }

  writeFileSync(join(stageDir, "armada-daemon"), launcherScript());
  chmodSync(join(stageDir, "armada-daemon"), 0o755);

  const manifestLines = listFilesRecursive(stageDir)
    .map((f) => relative(stageDir, f))
    .sort()
    .map((rel) => `${sha256File(join(stageDir, rel))}  ${rel}`);
  writeFileSync(join(stageDir, "SHA256SUMS"), manifestLines.join("\n") + "\n");
}

function releaseName() {
  return `armada-daemon-${VERSION}-linux-x64`;
}

/** Pack `stageDir`'s contents into `<outDir>/<releaseName>.tar.gz` as a
 * real ustar archive (`tar-mini.mjs` — see there for why this packer
 * never shells out to a system `tar`), rooted under `releaseName()` so
 * the tarball extracts into a single top-level release directory. */
function packTarball(stageDir, outDir) {
  mkdirSync(outDir, { recursive: true });
  const name = releaseName();
  const tarballPath = join(outDir, `${name}.tar.gz`);
  packDirToTarGz(stageDir, tarballPath, name);
  return existsSync(tarballPath) ? tarballPath : null;
}

function parseArgs(argv) {
  let outDir = "dist-release";
  let circuitsManifest = null;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--out-dir" && argv[i + 1] !== undefined) {
      outDir = argv[i + 1];
      i++;
    } else if (argv[i] === "--circuits-manifest" && argv[i + 1] !== undefined) {
      circuitsManifest = argv[i + 1];
      i++;
    }
  }
  return { outDir, circuitsManifest };
}

function main(argv) {
  const cwd = process.cwd();
  const { outDir, circuitsManifest } = parseArgs(argv);

  let circuitsManifestPath = null;
  if (circuitsManifest !== null) {
    circuitsManifestPath = isAbsolute(circuitsManifest)
      ? circuitsManifest
      : join(cwd, circuitsManifest);
    if (!existsSync(circuitsManifestPath)) {
      process.stderr.write(
        `package-rust-linux.mjs: --circuits-manifest ${circuitsManifest} not found\n`,
      );
      process.exit(1);
    }
  }

  const daemonBinPath = buildDaemonRelease(cwd);
  if (!daemonBinPath) {
    process.stderr.write(
      "package-rust-linux.mjs: cargo build --release crates/daemon failed\n",
    );
    process.exit(1);
  }
  if (!buildWebAssets(cwd)) {
    process.stderr.write("package-rust-linux.mjs: tsc -b apps/web failed\n");
    process.exit(1);
  }

  const stageDir = mkdtempSync(join(tmpdir(), "armada-rust-release-"));
  try {
    stageRelease(cwd, stageDir, daemonBinPath, circuitsManifestPath);

    const resolvedOutDir = isAbsolute(outDir) ? outDir : join(cwd, outDir);
    const tarballPath = packTarball(stageDir, resolvedOutDir);
    if (!tarballPath) {
      process.stderr.write("package-rust-linux.mjs: tar packing failed\n");
      process.exit(1);
    }

    process.stdout.write(
      JSON.stringify({ ok: true, tarballPath, releaseName: releaseName() }) +
        "\n",
    );
  } finally {
    rmSync(stageDir, { recursive: true, force: true });
  }
}

main(process.argv.slice(2));
