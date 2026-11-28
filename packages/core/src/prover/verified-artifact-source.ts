import { createHash } from "node:crypto";
import {
  ArtifactIntegrityError,
  type ArtifactKind,
  type ArtifactManifest,
  type ArtifactSource,
} from "./types.js";

/**
 * Wraps an underlying `ArtifactSource`, computing the SHA-256 digest of every
 * fetched artifact and comparing it against `manifest` before returning the
 * bytes. Any missing manifest entry or any digest mismatch (including a
 * single flipped bit) throws `ArtifactIntegrityError` instead of returning
 * unverified bytes (AC-028).
 */
export class VerifiedArtifactSource implements ArtifactSource {
  constructor(
    private readonly inner: ArtifactSource,
    private readonly manifest: ArtifactManifest,
  ) {}

  async fetch(circuit: string, kind: ArtifactKind): Promise<Uint8Array> {
    const entry = this.manifest.circuits[circuit]?.[kind];
    if (entry === undefined) {
      throw new ArtifactIntegrityError(circuit, kind, "missing-entry");
    }
    const bytes = await this.inner.fetch(circuit, kind);
    const actual = createHash("sha256").update(bytes).digest("hex");
    const expected = entry.sha256.toLowerCase();
    if (actual !== expected) {
      throw new ArtifactIntegrityError(circuit, kind, "digest-mismatch", expected, actual);
    }
    return bytes;
  }
}
