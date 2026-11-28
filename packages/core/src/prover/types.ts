// Typed domain model: a SHA-256-pinned circuit artifact manifest and the
// port it verifies against (AC-028). Illegal states unrepresentable: a kind
// without a manifest entry is a distinct, typed failure (`"missing-entry"`),
// never a null digest silently skipped.

export type ArtifactKind = "wasm" | "zkey" | "vkey";

export interface ArtifactManifestEntry {
  /** Source-relative or URL path the entry describes (diagnostic only; not trusted for integrity). */
  readonly path: string;
  /** Lowercase hex SHA-256 digest the fetched bytes must match exactly. */
  readonly sha256: string;
}

export type CircuitArtifacts = Readonly<Record<ArtifactKind, ArtifactManifestEntry>>;

/** Mirrors `circuits.manifest.json`: one `CircuitArtifacts` entry per named circuit. */
export interface ArtifactManifest {
  readonly circuits: Readonly<Record<string, CircuitArtifacts>>;
}

/** Port fetching raw artifact bytes; HTTP/filesystem/bundled implementations live outside this package. */
export interface ArtifactSource {
  fetch(circuit: string, kind: ArtifactKind): Promise<Uint8Array>;
}

export type ArtifactIntegrityReason = "missing-entry" | "digest-mismatch";

/** Thrown by `VerifiedArtifactSource` instead of ever returning unverified bytes. */
export class ArtifactIntegrityError extends Error {
  readonly circuit: string;
  readonly kind: ArtifactKind;
  readonly reason: ArtifactIntegrityReason;
  readonly expectedSha256: string | undefined;
  readonly actualSha256: string | undefined;

  constructor(
    circuit: string,
    kind: ArtifactKind,
    reason: ArtifactIntegrityReason,
    expectedSha256?: string,
    actualSha256?: string,
  ) {
    super(
      reason === "missing-entry"
        ? `artifact manifest has no entry for circuit "${circuit}" kind "${kind}"`
        : `artifact digest mismatch for circuit "${circuit}" kind "${kind}": expected ${expectedSha256}, got ${actualSha256}`,
    );
    this.name = "ArtifactIntegrityError";
    this.circuit = circuit;
    this.kind = kind;
    this.reason = reason;
    this.expectedSha256 = expectedSha256;
    this.actualSha256 = actualSha256;
  }
}
