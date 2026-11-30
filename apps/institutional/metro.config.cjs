// Metro config (CommonJS: Metro loads config files directly with
// `require`, never through this ESM package's `"type": "module"` loader).
// Watches the monorepo root so the app's `packages/*` workspace
// dependencies (imported by their relative `dist/` paths, see
// `apps/institutional/CLAUDE.md`) are resolvable and hot-reloadable, and
// resolves node_modules from both this app and the workspace root.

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

module.exports = config;
