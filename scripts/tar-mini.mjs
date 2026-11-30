// S2-2: a minimal, dependency-free POSIX ustar + gzip reader/writer.
//
// The hermetic Nix gate image (`nix/gate.nix`'s `toolPaths`) carries no
// `tar`/`gzip` binary — only `coreutils`, `gnugrep`, `gnused`, `findutils`,
// `which`, `git`, `curl`, `util-linux`, plus the Node/Rust/Python toolchains
// it actually needs. Shelling out to a system `tar` would therefore work on
// a bare dev host but silently fail offline inside the real merge gate; and
// the hermetic-gate rule for this task forbids editing `nix/*` to add one.
// `node:zlib` (gzip) is a Node builtin, not a new npm dependency, so this
// module builds and reads real, standard ustar-format `.tar.gz` archives —
// genuinely extractable by any POSIX `tar` — using only builtins.
import { gunzipSync, gzipSync } from "node:zlib";
import { dirname, join, sep } from "node:path";
import { chmodSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";

const BLOCK = 512;

function writeStrField(buf, offset, length, value) {
  const bytes = Buffer.from(value, "utf8");
  bytes.copy(buf, offset, 0, Math.min(bytes.length, length));
}

function readStrField(buf, offset, length) {
  const slice = buf.subarray(offset, offset + length);
  const nul = slice.indexOf(0);
  return (nul === -1 ? slice : slice.subarray(0, nul)).toString("utf8");
}

// Numeric ustar fields are `length - 1` octal digits (left-padded with
// `0`) followed by a single trailing NUL.
function writeOctalField(buf, offset, length, value) {
  const digits = value.toString(8).padStart(length - 1, "0");
  writeStrField(buf, offset, length - 1, digits);
  buf[offset + length - 1] = 0;
}

function readOctalField(buf, offset, length) {
  const text = readStrField(buf, offset, length).trim();
  return text.length === 0 ? 0 : parseInt(text, 8);
}

function buildHeader(path, size, mode) {
  const buf = Buffer.alloc(BLOCK);
  writeStrField(buf, 0, 100, path);
  writeOctalField(buf, 100, 8, mode);
  writeOctalField(buf, 108, 8, 0); // uid
  writeOctalField(buf, 116, 8, 0); // gid
  writeOctalField(buf, 124, 12, size);
  writeOctalField(buf, 136, 12, Math.floor(Date.now() / 1000));
  buf.fill(0x20, 148, 156); // chksum computed below, blank for the sum
  buf[156] = 0x30; // typeflag '0': regular file
  writeStrField(buf, 257, 6, "ustar");
  writeStrField(buf, 263, 2, "00"); // ustar version, not NUL-terminated

  let sum = 0;
  for (let i = 0; i < BLOCK; i++) sum += buf[i];
  writeStrField(buf, 148, 6, sum.toString(8).padStart(6, "0"));
  buf[154] = 0;
  buf[155] = 0x20;
  return buf;
}

/**
 * Pack every regular file under `srcDir` into a real ustar `.tar.gz` at
 * `outPath`, with archive paths relative to `srcDir` (prefixed by
 * `archiveRoot` when given, e.g. the release directory name so the
 * archive extracts into a single top-level folder like a normal release
 * tarball). File mode bits (notably the executable bit on the daemon
 * binary and launcher) are read from disk and preserved in the header.
 */
export function packDirToTarGz(srcDir, outPath, archiveRoot) {
  const files = [];
  (function walk(dir) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else files.push(full);
    }
  })(srcDir);
  files.sort();

  const blocks = [];
  for (const file of files) {
    const rel = file.slice(srcDir.length + 1).split(sep).join("/");
    const archivePath = archiveRoot ? `${archiveRoot}/${rel}` : rel;
    const data = readFileSync(file);
    const mode = statSync(file).mode & 0o777;
    blocks.push(buildHeader(archivePath, data.length, mode));
    blocks.push(data);
    const pad = (BLOCK - (data.length % BLOCK)) % BLOCK;
    if (pad > 0) blocks.push(Buffer.alloc(pad));
  }
  blocks.push(Buffer.alloc(BLOCK * 2)); // end-of-archive marker: two zero blocks
  const tarBuf = Buffer.concat(blocks);
  writeFileSync(outPath, gzipSync(tarBuf));
}

/** Parse a `.tar.gz` built by `packDirToTarGz` (or any standard ustar
 * archive of regular files) into `{ path, mode, data }` entries. */
export function listTarGzEntries(tarGzPath) {
  const buf = gunzipSync(readFileSync(tarGzPath));
  const entries = [];
  let offset = 0;
  while (offset + BLOCK <= buf.length) {
    const header = buf.subarray(offset, offset + BLOCK);
    if (header.every((b) => b === 0)) break;
    const path = readStrField(header, 0, 100);
    if (path.length === 0) break;
    const mode = readOctalField(header, 100, 8);
    const size = readOctalField(header, 124, 12);
    const typeflag = String.fromCharCode(header[156]);
    offset += BLOCK;
    const data = buf.subarray(offset, offset + size);
    offset += Math.ceil(size / BLOCK) * BLOCK;
    if (typeflag === "0" || typeflag === "\0") entries.push({ path, mode, data: Buffer.from(data) });
  }
  return entries;
}

/** Extract a `.tar.gz` built by `packDirToTarGz` into `destDir`, recreating
 * directories and the executable bit as needed. Returns the extracted
 * entries' archive-relative paths. */
export function extractTarGz(tarGzPath, destDir) {
  const entries = listTarGzEntries(tarGzPath);
  for (const entry of entries) {
    const outPath = join(destDir, entry.path);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, entry.data);
    chmodSync(outPath, entry.mode || 0o644);
  }
  return entries.map((e) => e.path);
}
