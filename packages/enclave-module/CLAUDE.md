# packages/enclave-module — Native enclave bridge (`@armada-client/enclave-module`)

Strict-TS ESM package. The hardware enclave bridge: wraps a 32-byte secret
through a native enclave (Android StrongBox Titan M2, iOS Secure Enclave) and
verifies GrapheneOS Titan M2 attestation. Typed errors and verdicts are
distinct values, not free-text reasons.

- `android/`: Android Kotlin native sources.
  - `StrongBoxKeyWrap.kt` — Titan M2 StrongBox AES-256-GCM KEK with
    `setIsStrongBoxBacked(true)` and `setUserAuthenticationRequired(true)`
    (AC-014, AC-015).
  - `GrapheneAttestation.kt` — StrongBox P-256 peer-identity key with
    `setAttestationChallenge` returning a cert chain for GrapheneOS
    SELF_SIGNED AVB verification (AC-025).
  - `android/src/main/AndroidManifest.xml` — declares `android:allowBackup="false"`
    so a real hardware-locked KEK is never carried by the backup/restore path
    (AC-015).
- `ios/`: iOS Swift native sources.
  - `SEKeyWrap.swift` — Secure Enclave P-256 KeyAgreement.PrivateKey ->
    HKDF-SHA256 -> AES-256-GCM KEK, bound to the device
    (kSecAttrAccessibleWhenUnlockedThisDeviceOnly) with a fail-closed
    biometric/passcode gate (AC-014, AC-015).
  - `AppAttestPeer.swift` — optional iOS peer attestation (DCAppAttestService).
  - `EnclaveModule.swift` — `ENAVEnclaveModule: Module` (Expo Modules
    `Name("ArmadaEnclave")`, pebble arc-583): the imperative shell bridging
    `wrap`/`unwrap`/`destroyKey` (`SecureEnclaveKeyWrap`, `SEKeyWrap.swift`)
    and `getAttestation` (`AppAttestPeer`, `AppAttestPeer.swift`) to
    JavaScript, one handle per `keyId`. Leaves both of those files
    untouched/standalone-compilable.
  - `ArmadaEnclaveModule.podspec` — iOS 15.1, Swift 5.9, static framework,
    `ExpoModulesCore` dependency (pebble arc-583).
- `app.plugin.js` — the Expo config-plugin entrypoint `apps/consumer` and
  `apps/institutional`'s `app.json` `plugins: ["@armada-client/enclave-module"]`
  entry resolves to (`@expo/config-plugins`'s resolver loads it with
  `require()`; see `expo-module.config.json`'s `apple.modules: ["ENAVEnclaveModule"]`
  / `android.modules` for the autolinked native classes).
- `src/`:
  - `types.ts` — `NativeEnclaveDriver`, `EnclaveWrapResult`,
    `GrapheneAttestation`, `GrapheneAttestationPolicy`,
    `AttestationVerificationResult`.
  - `driver.ts` — `InMemoryDriver` (node:crypto AES-256-GCM), a hermetic,
    test-only in-memory driver for Node 18 contract tests.
  - `adapter.ts` — `EnclaveKeyWrapAdapter` implementing the custody
    `EnclaveKeyWrapPort`; fails closed on auth failure (AC-014) and
    invalidates subsequent unwraps after a complete `destroyKey` wipe
    (AC-016).
  - `attestation.ts` — `verifyGrapheneAttestation` (AC-025): asserts
    `attested`, `deviceLocked`, `verifiedBootState === "SELF_SIGNED"`,
    and the pinned GrapheneOS verified-boot key SHA-256 + APK digest; rejects
    unlocked, software-key, or unpinned attestations.
- `test/enclave.test.ts` — the `node:test` contract suite (wrap round-trip,
  fail-closed auth, wipe, attestation verifier).

The package imports the custody port via the relative path
`../../custody/dist/index.js` and references `../custody` in its tsconfig; it
uses only Node 18 `node:crypto` for the in-memory driver.

`node scripts/test.mjs --verify-enclave` builds the package and exercises all
five checks (native files, wrap round-trip, fail-closed auth, attestation
verifier, and the composite), printing
`{ ok, native_files_ok, wrap_ok, auth_fail_closed_ok, attestation_ok }`.

`node scripts/test.mjs --verify-ios-app-wiring` (pebble arc-583) validates
`expo-module.config.json`'s Expo 54 schema, `ArmadaEnclaveModule.podspec`,
`EnclaveModule.swift`, and `app.plugin.js` resolving as a real function
through `@expo/config-plugins`'s own resolver as part of that oracle's
`enclave_module_ios_ok`.
