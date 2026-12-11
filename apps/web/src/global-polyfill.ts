/**
 * `@armada/sdk/wallet`'s real dependency graph pulls in `@railgun-
 * community/circomlibjs`'s unused Solidity-gencontract helpers
 * (`evmasm.js`/`mimc_gencontract.js`/`poseidon_gencontract.js`), which in
 * turn drag in `web3-utils` -> `randombytes/browser.js`. That legacy,
 * browserify-targeted module reads the bare `global` identifier at its
 * own top level (`var crypto = global.crypto || global.msCrypto`) —
 * every bundler that targets a real browser (webpack's `node: {global:
 * true}`, Vite's `define`) polyfills exactly this for the same reason;
 * `esbuild` does not, by design, so this app supplies it itself.
 *
 * MUST be the very first import in `app.ts` (before any transitive
 * import of the above chain) — ECMAScript modules execute each import
 * statement's own subtree, in written order, before moving to the next;
 * this module has no imports of its own, so it finishes (and this
 * assignment runs) before any sibling import's module body ever does.
 */
const globalWithNodeGlobal = globalThis as { global?: typeof globalThis };
if (globalWithNodeGlobal.global === undefined) {
  globalWithNodeGlobal.global = globalThis;
}
