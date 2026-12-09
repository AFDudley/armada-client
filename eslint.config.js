// ESLint for every tracked JavaScript/TypeScript file (packages/, apps/, scripts/):
// the typescript-eslint recommended set, with `no-unused-vars` configured to ignore
// a leading-underscore name (`_chainId`, `_e`, ...) — the convention this codebase
// already uses everywhere for an intentionally-unused binding (an interface-required
// parameter, a destructured field kept only for its sibling, a caught error nothing
// inspects), which the bare `recommended` preset does not special-case on its own.
import tseslint from "typescript-eslint";

export default tseslint.config(...tseslint.configs.recommended, {
  rules: {
    "@typescript-eslint/no-unused-vars": [
      "error",
      {
        argsIgnorePattern: "^_",
        varsIgnorePattern: "^_",
        caughtErrorsIgnorePattern: "^_",
      },
    ],
  },
});
