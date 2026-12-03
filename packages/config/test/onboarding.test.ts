import * as assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { checkOnboarding } from "../../../scripts/config-from-manifest.mjs";

function makeValidOnboardingRepo(): string {
  const root = mkdtempSync(join(tmpdir(), "armada-onboarding-"));
  const irRaw = JSON.stringify({
    version: 1,
    records: [
      {
        id: "AC-000",
        parent: null,
        ace: "Root invariant",
        rung: "check",
        proof_ref: null,
        module: "docs/SPEC.md",
        stage: "phase-1",
      },
    ],
  });
  const irSha = createHash("sha256").update(irRaw, "utf8").digest("hex");

  mkdirSync(join(root, ".exophial"), { recursive: true });
  writeFileSync(join(root, ".exophial/invariants.ir.json"), irRaw, "utf8");

  mkdirSync(join(root, "packages/invariants/src"), { recursive: true });
  writeFileSync(
    join(root, "packages/invariants/src/invariants_gen.ts"),
    [
      "// Generated from canonical InvariantIRRegistry (root=AC-000, count=1).",
      "// Do not hand-edit.",
      "// source_target=npm:@armada-client/core",
      `// provenance_sha256=${irSha}`,
      "",
    ].join("\n"),
    "utf8",
  );

  mkdirSync(join(root, ".agents/plugins/exophial/rules"), { recursive: true });
  mkdirSync(join(root, ".agents/plugins/exophial/skills/intake"), {
    recursive: true,
  });
  writeFileSync(
    join(root, ".agents/plugins/exophial/hooks.json"),
    JSON.stringify({
      "exophial-guards": {
        SessionStart: [
          {
            type: "command",
            command: "exophial hook agy-bridge --event session-start",
          },
        ],
        PreInvocation: [
          {
            type: "command",
            command: "exophial hook agy-bridge --event pre-invocation",
          },
        ],
        PreToolUse: [
          {
            matcher: "run_command|write_file|edit_file",
            hooks: [
              {
                type: "command",
                command: "exophial hook agy-bridge --event pre-tool-use",
              },
            ],
          },
        ],
        PostToolUse: [
          {
            matcher: "write_file|edit_file",
            hooks: [
              {
                type: "command",
                command: "exophial hook agy-bridge --event post-tool-use",
              },
            ],
          },
        ],
        PostInvocation: [
          {
            type: "command",
            command: "exophial hook agy-bridge --event post-invocation",
          },
        ],
        Stop: [
          { type: "command", command: "exophial hook agy-bridge --event stop" },
        ],
      },
    }),
    "utf8",
  );
  writeFileSync(
    join(root, ".agents/plugins/exophial/mcp_config.json"),
    JSON.stringify({
      mcpServers: { exophial: { command: "exophial", args: ["mcp-server"] } },
    }),
    "utf8",
  );
  writeFileSync(
    join(root, ".agents/plugins/exophial/rules/AGENTS.md"),
    "# Rules\n",
    "utf8",
  );
  writeFileSync(
    join(root, ".agents/plugins/exophial/skills/intake/SKILL.md"),
    "# Intake\n",
    "utf8",
  );

  mkdirSync(join(root, "scripts/gates"), { recursive: true });
  writeFileSync(
    join(root, "scripts/gates/check_invariant_amendment.py"),
    "#!/usr/bin/env python3\n",
    "utf8",
  );
  writeFileSync(
    join(root, ".pre-commit-config.yaml"),
    [
      "repos:",
      "  - repo: local",
      "    hooks:",
      "      - id: invariant-amendment-guard",
      "        name: Guard invariant amendments",
      "        entry: python3 scripts/gates/check_invariant_amendment.py",
      "        language: system",
      "        stages: [pre-commit]",
      "        pass_filenames: false",
      "        always_run: true",
      "",
    ].join("\n"),
    "utf8",
  );

  mkdirSync(join(root, "docs"), { recursive: true });
  writeFileSync(
    join(root, "docs/the-gates.md"),
    "# Gates\n\n- `invariant-amendment-guard`\n",
    "utf8",
  );

  return root;
}

describe("config-from-manifest --check-onboarding", () => {
  it("reports ok=true when provenance, 6-hook agy plugin, and amendment guard are all wired", () => {
    const root = makeValidOnboardingRepo();
    try {
      assert.deepEqual(checkOnboarding(root), {
        ok: true,
        invariants_provenance_ok: true,
        agy_plugin_present: true,
        amendment_guard_wired: true,
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("fails closed when invariants_gen.ts provenance hash drifts", () => {
    const root = makeValidOnboardingRepo();
    try {
      writeFileSync(
        join(root, "packages/invariants/src/invariants_gen.ts"),
        "// source_target=npm:@armada-client/core\n// provenance_sha256=" +
          "0".repeat(64) +
          "\n",
        "utf8",
      );
      assert.deepEqual(checkOnboarding(root), {
        ok: false,
        invariants_provenance_ok: false,
        agy_plugin_present: true,
        amendment_guard_wired: true,
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("fails closed when hooks.json omits PostToolUse or PreToolUse lacks edit_file", () => {
    const root = makeValidOnboardingRepo();
    try {
      writeFileSync(
        join(root, ".agents/plugins/exophial/hooks.json"),
        JSON.stringify({
          "exophial-guards": {
            SessionStart: [
              {
                type: "command",
                command: "exophial hook agy-bridge --event session-start",
              },
            ],
            PreInvocation: [
              {
                type: "command",
                command: "exophial hook agy-bridge --event pre-invocation",
              },
            ],
            PreToolUse: [
              {
                matcher: "write_file",
                hooks: [
                  {
                    type: "command",
                    command: "exophial hook agy-bridge --event pre-tool-use",
                  },
                ],
              },
            ],
            PostInvocation: [
              {
                type: "command",
                command: "exophial hook agy-bridge --event post-invocation",
              },
            ],
            Stop: [
              {
                type: "command",
                command: "exophial hook agy-bridge --event stop",
              },
            ],
          },
        }),
        "utf8",
      );
      assert.deepEqual(checkOnboarding(root), {
        ok: false,
        invariants_provenance_ok: true,
        agy_plugin_present: false,
        amendment_guard_wired: true,
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("fails closed when invariant-amendment-guard is only in comments", () => {
    const root = makeValidOnboardingRepo();
    try {
      writeFileSync(
        join(root, ".pre-commit-config.yaml"),
        "repos:\n  # id: invariant-amendment-guard scripts/gates/check_invariant_amendment.py\n  - repo: local\n    hooks: []\n",
        "utf8",
      );
      assert.deepEqual(checkOnboarding(root), {
        ok: false,
        invariants_provenance_ok: true,
        agy_plugin_present: true,
        amendment_guard_wired: false,
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
