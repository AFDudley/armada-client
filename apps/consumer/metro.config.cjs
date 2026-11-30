/* eslint-disable @typescript-eslint/no-require-imports */
// Metro config (CommonJS: Metro loads config files directly with
// `require`, never through this ESM package's `"type": "module"` loader).
// Watches the monorepo root so workspace packages and relative NodeNext
// `.js` -> `.ts`/`.tsx` imports resolve cleanly in Hermes release bundles,
// and disables Watchman so headless macOS / external-volume builds never
// hang waiting on Watchman TCC/FSEvents sockets.

const fs = require("node:fs");
const path = require("node:path");
const { getDefaultConfig } = require("expo/metro-config");

const projectRoot = __dirname;
const monorepoRoot = path.resolve(projectRoot, "../..");

const config = getDefaultConfig(projectRoot);

config.watchFolders = [monorepoRoot];
config.resolver.nodeModulesPaths = [
  path.resolve(projectRoot, "node_modules"),
  path.resolve(monorepoRoot, "node_modules"),
];
config.resolver.unstable_enablePackageExports = true;
config.resolver.useWatchman = false;
const existingBlockList = config.resolver.blockList
  ? Array.isArray(config.resolver.blockList)
    ? config.resolver.blockList
    : [config.resolver.blockList]
  : [];
config.resolver.blockList = [
  ...existingBlockList,
  /[/\\]target[/\\].*/,
  /[/\\]\.worktrees[/\\].*/,
  /[/\\]lean[/\\]\.lake[/\\].*/,
];
config.resolver.resolveRequest = (context, moduleName, platform) => {
  if (
    (moduleName.startsWith("./") || moduleName.startsWith("../")) &&
    moduleName.endsWith(".js") &&
    context.originModulePath
  ) {
    const dir = path.dirname(context.originModulePath);
    const exact = path.resolve(dir, moduleName);
    if (!fs.existsSync(exact)) {
      const stem = moduleName.slice(0, -3);
      for (const ext of [".ts", ".tsx"]) {
        if (fs.existsSync(path.resolve(dir, stem + ext))) {
          return context.resolveRequest(context, stem + ext, platform);
        }
      }
    }
  }
  return context.resolveRequest(context, moduleName, platform);
};

module.exports = config;
