// Babel config (CommonJS: Expo's Babel loader requires this file directly,
// never through this ESM package's `"type": "module"` loader).
module.exports = function (api) {
  api.cache(true);
  return {
    presets: ["babel-preset-expo"],
  };
};
