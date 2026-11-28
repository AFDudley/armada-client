# packages/config/src — Strict typed `ClientConfig` core

`index.ts` is the functional core: a typed domain model in which illegal states
are unrepresentable. `parseConfig(json, baseDir)` parses an unknown JSON value
into `ClientConfig`, refusing (throwing `ConfigError`) on unknown or missing
keys, malformed addresses, negative integers, or non-numeric fee strings.

Exports:
- `type Address` — 0x-prefixed address.
- `interface ClientConfig` — the config shape.
- `class ConfigError extends Error` — `readonly path` names the failing field.
- `parseConfig(json, baseDir)` — pure parse/validate.
- `loadConfig(file)` — reads a config file and parses it against its own directory.
- `readSecretFile(file)` — reads a 0x-prefixed 32-byte hex secret into `Uint8Array`.

The shell is thin: `loadConfig` does the file I/O, then hands the parsed JSON to
the pure `parseConfig`. File paths in the config resolve relative to the config
file's directory (`baseDir`); a relative `dataDir` becomes an absolute path.
