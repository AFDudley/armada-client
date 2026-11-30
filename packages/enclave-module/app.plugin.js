// Expo config plugin entrypoint for @armada-client/enclave-module.
//
// `@expo/config-plugins`' plugin resolver loads this file with `require()`
// (Node 22's CJS loader can require an ESM module synchronously — see
// https://nodejs.org/api/modules.html#loading-ecmascript-modules-using-require)
// and reads its default export. Autolinking (expo-module.config.json's
// `apple.modules` / `android.modules`) already wires the native
// `ENAVEnclaveModule` / `com.armada.enclave.EnclaveModule` classes into the
// app, so this plugin has no config to mutate yet; it exists as the named,
// resolvable entrypoint `apps/consumer` and `apps/institutional`'s
// `app.json` `plugins: ["@armada-client/enclave-module"]` entry resolves to.

/** @param {import("@expo/config-types").ExpoConfig} config */
export default function withArmadaEnclave(config) {
  return config;
}
