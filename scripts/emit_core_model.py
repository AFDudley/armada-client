#!/usr/bin/env python3
"""Deterministic Lean -> Rust emitter for `crates/core-model`.

Reads the closed algebraic types in `lean/ArmadaClient/Spec/Types.lean`,
`lean/ArmadaClient/Spec/MetaLeX.lean`, and `lean/ArmadaClient/Spec/HubSwap.lean`,
the pure `step`/`watchtowerDecide` functions in
`lean/ArmadaClient/Spec/Machine.lean`, the pure `engagementStep` function in
`lean/ArmadaClient/Spec/MetaLeX.lean`, and the pure `hubSwapStep` function in
`lean/ArmadaClient/Spec/HubSwap.lean`, and emits
`crates/core-model/src/generated.rs`: a `#![no_std] + alloc`,
`#![forbid(unsafe_code)]` Rust translation with exhaustive `match`.

This is a tiny, special-purpose transpiler for exactly the Lean subset these
source files use (closed `inductive` ADTs; a `def` body built from
`if/then/else`, `match ... with`, tuple literals, and constructor
application) -- not a general Lean compiler. It is deterministic: the same
Lean source always produces byte-identical Rust, which is what `--check`
verifies (zero drift between the committed `generated.rs` and what the Lean
source would produce today).

Usage:
    python3 scripts/emit_core_model.py           # write generated.rs
    python3 scripts/emit_core_model.py --check    # verify zero drift (exit 1 on drift)
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TYPES_LEAN = REPO_ROOT / "lean/ArmadaClient/Spec/Types.lean"
MACHINE_LEAN = REPO_ROOT / "lean/ArmadaClient/Spec/Machine.lean"
METALEX_LEAN = REPO_ROOT / "lean/ArmadaClient/Spec/MetaLeX.lean"
HUBSWAP_LEAN = REPO_ROOT / "lean/ArmadaClient/Spec/HubSwap.lean"
GENERATED_RS = REPO_ROOT / "crates/core-model/src/generated.rs"

# Lean `abbrev NAME := Nat`-style unit aliases that collapse to a Rust
# primitive at the boundary (see docs/process.md Layer 2, "units are
# types": the Lean side keeps each quantity's own name all the way to the
# ADT definition; only the emitted Rust representation is the bare `u64`).
PRIMITIVE_ALIASES = {
    "Amount": "u64",
    "ChannelId": "u64",
    "TurnNum": "u64",
    "EngagementIndex": "u64",
    "PersonaId": "u64",
    "TokenAmount": "u64",
    "SwapChannelId": "u64",
    "SwapTurnNum": "u64",
    "Nat": "u64",
}


def strip_comments(text: str) -> str:
    text = re.sub(r"/-.*?-/", "", text, flags=re.DOTALL)
    text = re.sub(r"--[^\n]*", "", text)
    return text


def camel_to_pascal(name: str) -> str:
    return name[0:1].upper() + name[1:]


def camel_to_snake(name: str) -> str:
    out = []
    for ch in name:
        if ch.isupper():
            out.append("_")
            out.append(ch.lower())
        else:
            out.append(ch)
    return "".join(out)


# ---------------------------------------------------------------------------
# ADT parsing (Types.lean)
# ---------------------------------------------------------------------------


@dataclass
class Field:
    name: str
    lean_type: str


@dataclass
class Ctor:
    name: str
    fields: list[Field]


@dataclass
class Adt:
    name: str
    ctors: list[Ctor]


FIELD_RE = re.compile(r"\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)")
INDUCTIVE_RE = re.compile(
    r"inductive\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s+where(?P<body>.*?)deriving",
    re.DOTALL,
)


def parse_adts(text: str) -> list[Adt]:
    adts: list[Adt] = []
    for m in INDUCTIVE_RE.finditer(text):
        name = m.group("name")
        body = m.group("body")
        # Each constructor starts at a line beginning (after indentation)
        # with `|`; split on that boundary, keeping multi-line field lists
        # (e.g. ClientMode.channelOpen) joined into one chunk.
        chunks = re.split(r"\n\s*\|", body)
        ctors: list[Ctor] = []
        for chunk in chunks:
            chunk = chunk.strip()
            if not chunk:
                continue
            chunk = chunk.lstrip("|").strip()
            flat = " ".join(chunk.split())
            ctor_name_m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", flat)
            if not ctor_name_m:
                continue
            ctor_name = ctor_name_m.group(1)
            fields = [Field(fname, ftype) for fname, ftype in FIELD_RE.findall(flat)]
            ctors.append(Ctor(ctor_name, fields))
        adts.append(Adt(name, ctors))
    return adts


# ---------------------------------------------------------------------------
# Expression parsing (Machine.lean function bodies)
# ---------------------------------------------------------------------------


@dataclass
class Tok:
    kind: str
    text: str
    col: int


TOKEN_RE = re.compile(
    r"""
    (?P<ws>\s+)
  | (?P<arrow>=>)
  | (?P<ddot>\.\.)
  | (?P<dotident>\.[A-Za-z_][A-Za-z0-9_]*)
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<num>[0-9]+)
  | (?P<punct>[(),|=<>+\-])
    """,
    re.VERBOSE,
)

KEYWORDS = {"if", "then", "else", "match", "with", "def"}


def tokenize(text: str) -> list[Tok]:
    toks: list[Tok] = []
    pos = 0
    line_start = 0
    while pos < len(text):
        m = TOKEN_RE.match(text, pos)
        if not m:
            raise ValueError(f"emitter: cannot tokenize at {text[pos:pos + 30]!r}")
        if m.lastgroup == "ws":
            nl = text.rfind("\n", pos, m.end())
            if nl != -1:
                line_start = nl + 1
            pos = m.end()
            continue
        col = m.start() - line_start
        pos = m.end()
        kind = m.lastgroup
        tval = m.group(kind)
        if kind == "ident" and tval in KEYWORDS:
            kind = tval
        elif kind == "punct":
            kind = tval
        toks.append(Tok(kind, tval, col))
    return toks


# AST node tags: "if", "match", "tuple", "apply", "var", "num", "binop"


@dataclass
class Node:
    tag: str
    payload: object


class Parser:
    def __init__(self, toks: list[Tok]):
        self.toks = toks
        self.i = 0

    def peek(self) -> Tok | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def next(self) -> Tok:
        t = self.toks[self.i]
        self.i += 1
        return t

    def expect(self, kind: str) -> Tok:
        t = self.peek()
        if t is None or t.kind != kind:
            raise ValueError(f"emitter: expected {kind!r}, got {t!r} at token {self.i}")
        return self.next()

    def at(self, kind: str) -> bool:
        t = self.peek()
        return t is not None and t.kind == kind

    # expr := "if" ... | "match" ... | binop
    def parse_expr(self) -> Node:
        if self.at("if"):
            return self.parse_if()
        if self.at("match"):
            return self.parse_match()
        return self.parse_binop()

    def parse_if(self) -> Node:
        self.expect("if")
        cond = self.parse_cond()
        self.expect("then")
        then_e = self.parse_expr()
        self.expect("else")
        else_e = self.parse_expr()
        return Node("if", (cond, then_e, else_e))

    def parse_cond(self) -> Node:
        left = self.parse_additive()
        t = self.peek()
        if t is not None and t.kind in ("=", "<", ">"):
            op = self.next().kind
            right = self.parse_additive()
            return Node("cmp", (op, left, right))
        return left

    def parse_match(self) -> Node:
        self.expect("match")
        scrutinees = [self.parse_additive()]
        while self.at(","):
            self.next()
            scrutinees.append(self.parse_additive())
        self.expect("with")
        arms: list[tuple[list[Node], Node]] = []
        arm_col: int | None = None
        while self.at("|") and (arm_col is None or self.peek().col == arm_col):
            arm_col = self.peek().col
            self.next()
            pats = [self.parse_pattern()]
            while self.at(","):
                self.next()
                pats.append(self.parse_pattern())
            self.expect("arrow")
            body = self.parse_expr()
            arms.append((pats, body))
        return Node("match", (scrutinees, arms))

    def parse_pattern(self) -> Node:
        t = self.peek()
        if t is not None and t.kind == "ddot":
            self.next()
            return Node("pwild_rest", None)
        if t is not None and t.kind == "ident" and t.text == "_":
            self.next()
            return Node("pwild", None)
        if t is not None and t.kind == "dotident":
            ctor = self.next().text[1:]
            binds: list[str] = []
            while True:
                nt = self.peek()
                if nt is not None and nt.kind == "ident":
                    binds.append(self.next().text)
                elif nt is not None and nt.kind == "ddot":
                    self.next()
                    binds.append("..")
                else:
                    break
            return Node("pctor", (ctor, binds))
        if t is not None and t.kind == "ident":
            # bare identifier pattern (variable binding the whole scrutinee)
            name = self.next().text
            return Node("pvar", name)
        raise ValueError(f"emitter: unexpected pattern token {t!r}")

    def parse_additive(self) -> Node:
        left = self.parse_atom()
        while self.peek() is not None and self.peek().kind in ("+", "-"):
            op = self.next().kind
            right = self.parse_atom()
            left = Node("binop", (op, left, right))
        return left

    def parse_atom(self) -> Node:
        t = self.peek()
        if t is None:
            raise ValueError("emitter: unexpected end of input")
        if t.kind == "(":
            self.next()
            items = [self.parse_expr()]
            while self.at(","):
                self.next()
                items.append(self.parse_expr())
            self.expect(")")
            if len(items) == 1:
                return items[0]
            return Node("tuple", items)
        if t.kind == "num":
            self.next()
            return Node("num", int(t.text))
        if t.kind == "dotident":
            self.next()
            ctor = t.text[1:]
            args = self.parse_arg_list()
            return Node("apply", (None, ctor, args))
        if t.kind == "ident":
            self.next()
            name = t.text
            # Dotted path application, e.g. `ClientMode.channelOpen a b c`.
            if self.at("."):
                pass
            if "." in name:
                path, ctor = name.rsplit(".", 1)
                args = self.parse_arg_list()
                return Node("apply", (path, ctor, args))
            # A bare identifier may still be a zero-arg call to another
            # `def` (e.g. `watchtowerDecide turnNum challengeTurn`).
            args = self.parse_arg_list()
            if args:
                return Node("call", (name, args))
            return Node("var", name)
        raise ValueError(f"emitter: unexpected atom token {t!r}")

    def parse_arg_list(self) -> list[Node]:
        args: list[Node] = []
        while True:
            t = self.peek()
            if t is None:
                break
            if t.kind in ("ident", "num", "dotident"):
                args.append(self.parse_simple_arg())
            elif t.kind == "(":
                self.next()
                e = self.parse_expr()
                self.expect(")")
                args.append(e)
            else:
                break
        return args

    def parse_simple_arg(self) -> Node:
        t = self.next()
        if t.kind == "num":
            return Node("num", int(t.text))
        if t.kind == "dotident":
            return Node("apply", (None, t.text[1:], []))
        return Node("var", t.text)

    def parse_binop(self) -> Node:
        return self.parse_cond()


def parse_def_body(full_text: str, def_name: str) -> Node:
    m = re.search(rf"\bdef\s+{re.escape(def_name)}\b.*?:=\s*", full_text, re.DOTALL)
    if not m:
        raise ValueError(f"emitter: def {def_name} not found")
    rest = full_text[m.end():]
    # The body runs until the next top-level `def`/`theorem`/`end` at column
    # 0, or EOF — `theorem` is needed because `lean/ArmadaClient/Spec/
    # MetaLeX.lean` (unlike `Machine.lean`) states its proofs in the same
    # file right after `engagementStep`, not in a separate `Theorems.lean`.
    end_m = re.search(r"\n(def\s|theorem\s|end\s|end$)", rest)
    body_text = rest[: end_m.start()] if end_m else rest
    toks = tokenize(body_text)
    return Parser(toks).parse_expr()


# ---------------------------------------------------------------------------
# Rust codegen
# ---------------------------------------------------------------------------


class Codegen:
    def __init__(self, adts: dict[str, Adt]):
        self.adts = adts
        # Map constructor name -> owning ADT name, for bare `.ctor` patterns
        # (anonymous-constructor notation) where the enum isn't named.
        self.ctor_owner: dict[str, str] = {}
        for adt in adts.values():
            for c in adt.ctors:
                self.ctor_owner[c.name] = adt.name

    def rust_type(self, lean_type: str) -> str:
        if lean_type in PRIMITIVE_ALIASES:
            return PRIMITIVE_ALIASES[lean_type]
        return lean_type

    def emit_adts(self) -> str:
        out = []
        for adt in self.adts.values():
            out.append(f"#[derive(Debug, Clone, Copy, PartialEq, Eq)]")
            out.append(f"pub enum {adt.name} {{")
            for c in adt.ctors:
                variant = camel_to_pascal(c.name)
                if not c.fields:
                    out.append(f"    {variant},")
                else:
                    fields = ", ".join(
                        f"{camel_to_snake(f.name)}: {self.rust_type(f.lean_type)}"
                        for f in c.fields
                    )
                    out.append(f"    {variant} {{ {fields} }},")
            out.append("}")
            out.append("")
        return "\n".join(out)

    # -- expression codegen -------------------------------------------------

    def expr(self, node: Node) -> str:
        if node.tag == "num":
            return f"{node.payload}u64"
        if node.tag == "var":
            return camel_to_snake(node.payload)
        if node.tag == "binop":
            op, l, r = node.payload
            return f"({self.expr(l)} {op} {self.expr(r)})"
        if node.tag == "cmp":
            op, l, r = node.payload
            rust_op = {"=": "==", "<": "<", ">": ">"}[op]
            return f"{self.expr(l)} {rust_op} {self.expr(r)}"
        if node.tag == "tuple":
            return "(" + ", ".join(self.expr(i) for i in node.payload) + ")"
        if node.tag == "apply":
            path, ctor, args = node.payload
            owner = path or self.ctor_owner[ctor]
            variant = camel_to_pascal(ctor)
            ctor_obj = next(c for c in self.adts[owner].ctors if c.name == ctor)
            if not ctor_obj.fields:
                return f"{owner}::{variant}"
            field_assigns = []
            for f, a in zip(ctor_obj.fields, args):
                snake_field = camel_to_snake(f.name)
                if a.tag == "var" and camel_to_snake(a.payload) == snake_field:
                    field_assigns.append(snake_field)
                else:
                    field_assigns.append(f"{snake_field}: {self.expr(a)}")
            return f"{owner}::{variant} {{ {', '.join(field_assigns)} }}"
        if node.tag == "call":
            name, args = node.payload
            return f"{camel_to_snake(name)}({', '.join(self.expr(a) for a in args)})"
        if node.tag == "if":
            cond, then_e, else_e = node.payload
            return f"if {self.expr(cond)} {{ {self.expr(then_e)} }} else {{ {self.expr(else_e)} }}"
        if node.tag == "match":
            scrutinees, arms = node.payload
            scrut = ", ".join(self.expr(s) for s in scrutinees)
            if len(scrutinees) > 1:
                scrut = f"({scrut})"
            lines = [f"match {scrut} {{"]
            for pats, body in arms:
                pat_strs = [self.pattern(p) for p in pats]
                pat = ", ".join(pat_strs)
                if len(pat_strs) > 1:
                    pat = f"({pat})"
                lines.append(f"    {pat} => {{ {self.expr(body)} }}")
                lines[-1] += ","
            lines.append("}")
            return "\n".join(lines)
        raise ValueError(f"emitter: cannot codegen node {node.tag}")

    def pattern(self, node: Node) -> str:
        if node.tag == "pwild":
            return "_"
        if node.tag == "pwild_rest":
            return "_"
        if node.tag == "pvar":
            return camel_to_snake(node.payload)
        if node.tag == "pctor":
            ctor, binds = node.payload
            owner = self.ctor_owner[ctor]
            variant = camel_to_pascal(ctor)
            ctor_obj = next(c for c in self.adts[owner].ctors if c.name == ctor)
            if not ctor_obj.fields:
                return f"{owner}::{variant}"
            bind_strs = []
            for f, b in zip(ctor_obj.fields, binds):
                snake_field = camel_to_snake(f.name)
                if b in ("_", ".."):
                    bind_strs.append(f"{snake_field}: _")
                elif camel_to_snake(b) == snake_field:
                    bind_strs.append(snake_field)
                else:
                    bind_strs.append(f"{snake_field}: {camel_to_snake(b)}")
            return f"{owner}::{variant} {{ {', '.join(bind_strs)}, .. }}"
        raise ValueError(f"emitter: cannot codegen pattern {node.tag}")


HEADER = '''// GENERATED FILE — do not hand-edit.
//
// Emitted from `lean/ArmadaClient/Spec/Types.lean`,
// `lean/ArmadaClient/Spec/Machine.lean`, and
// `lean/ArmadaClient/Spec/MetaLeX.lean` by `scripts/emit_core_model.py`.
// Regenerate with `python3 scripts/emit_core_model.py`; verify zero drift
// with `python3 scripts/emit_core_model.py --check`.
//
// Stage 0 (S0-1) pure core: the shield -> HubCustodian yield -> watchtower
// checkpoint -> SHIELD settle -> unshield state machine. Stage 3 (M1) adds
// the MetaLeX engagement core: key-index monotonic non-reuse, durable
// persona disjointness, and inbound/outbound funding provenance
// (`EngagementState`/`EngagementEvent`/`EngagementEffect`/`engagement_step`).
// The crate's `#![no_std]`/`#![forbid(unsafe_code)]` attributes live in
// `src/lib.rs` (the crate root) — an inner attribute only takes effect
// there, never in a submodule, so this generated module declares no crate
// attributes of its own (see `docs/process.md` Layer 2): no ambient IO, no
// clock, no filesystem, no network, no randomness — every value this
// module's functions produce is a pure function of its explicit arguments.

use alloc::vec::Vec;

'''

TOUR_FOOTER = '''
/// Stratum 7 — the computed minimal transition tour: one canonical event
/// sequence from `ClientMode::Idle` that touches every `ClientMode` and
/// `ClientEvent` constructor at least once (shield, open, accrue, a
/// challenge the watchtower disputes, settle through a dispute, settle
/// finalization, unshield). Computed here (not hand-drawn elsewhere) so the
/// Rust property tests and the Lean reachability theorem
/// (`shield_yield_watchtower_settle_unshield_tour`) walk the identical path.
pub fn minimal_tour_events(amount: u64, delta: u64, challenge_turn: u64) -> Vec<ClientEvent> {
    alloc::vec![
        ClientEvent::Shield { amount },
        ClientEvent::OpenYieldChannel { channel_id: 0, amount },
        ClientEvent::AccrueYield { delta },
        ClientEvent::ChallengeRegistered { challenge_turn },
        ClientEvent::SettleShield,
        ClientEvent::SettleShield,
        ClientEvent::Unshield { amount: amount + delta },
    ]
}

/// Run a sequence of events from a starting mode, returning the final mode
/// and the effect emitted by each step (exhaustive match over
/// `ClientEffect` — see `effect_is_reject`, which the Stratum 5 mutation
/// gate relies on to prove the match is genuinely exhaustive).
pub fn run_tour(mut mode: ClientMode, events: &[ClientEvent]) -> (ClientMode, Vec<ClientEffect>) {
    let mut effects = Vec::with_capacity(events.len());
    for event in events {
        let (next_mode, effect) = step(mode, *event);
        mode = next_mode;
        effects.push(effect);
    }
    (mode, effects)
}

/// Exhaustive match over every `ClientEffect` variant: whether the effect is
/// a rejection. Exhaustive by construction (no wildcard arm) so that an
/// unhandled variant is a compile error — this is exactly the match the
/// Stratum 5 mutation gate mutates against (`scripts/test.mjs
/// --verify-core-model`, "inject an unhandled `ClientEffect` variant, assert
/// `cargo check` fails with a non-exhaustive-match error").
pub fn effect_is_reject(effect: &ClientEffect) -> bool {
    match effect {
        ClientEffect::None => false,
        ClientEffect::SubmitShield { .. } => false,
        ClientEffect::SubmitDepositFromNote { .. } => false,
        ClientEffect::SubmitCheckpoint { .. } => false,
        ClientEffect::SubmitConcludeShield { .. } => false,
        ClientEffect::SubmitUnshield { .. } => false,
        ClientEffect::Reject { .. } => true,
    }
}
'''


def emit(
    adts: list[Adt],
    watchtower_body: Node,
    step_body: Node,
    metalex_step_body: Node,
    hub_swap_step_body: Node,
) -> str:
    adt_map = {a.name: a for a in adts}
    cg = Codegen(adt_map)
    out = [HEADER]
    out.append(cg.emit_adts())
    out.append(
        "/// The Nitro watchtower's pure decision -- see "
        "`lean/ArmadaClient/Spec/Machine.lean` `watchtowerDecide`."
    )
    out.append("pub fn watchtower_decide(held_turn: u64, challenge_turn: u64) -> WatchtowerDecision {")
    out.append(f"    {cg.expr(watchtower_body)}")
    out.append("}")
    out.append("")
    out.append(
        "/// The pure core step function -- see "
        "`lean/ArmadaClient/Spec/Machine.lean` `step`. Total: every "
        "`(ClientMode, ClientEvent)` pair is matched explicitly, no wildcard arm."
    )
    out.append("pub fn step(mode: ClientMode, event: ClientEvent) -> (ClientMode, ClientEffect) {")
    out.append(f"    {cg.expr(step_body)}")
    out.append("}")
    out.append(TOUR_FOOTER)
    out.append(
        "/// The MetaLeX engagement core's pure step function -- see "
        "`lean/ArmadaClient/Spec/MetaLeX.lean` `engagementStep`. Total: every "
        "`(EngagementState, EngagementEvent)` pair is matched explicitly, no "
        "wildcard arm — this is the Stage 3 (M1) AC-036 non-reuse/disjointness "
        "and AC-038 funding-provenance core."
    )
    out.append(
        "pub fn engagement_step(state: EngagementState, event: EngagementEvent) "
        "-> (EngagementState, EngagementEffect) {"
    )
    out.append(f"    {cg.expr(metalex_step_body)}")
    out.append("}")
    out.append("")
    out.append(
        "/// ADR-0017 Option 2 Hub swap channel core's pure step function -- see "
        "`lean/ArmadaClient/Spec/HubSwap.lean` `hubSwapStep`. Total: every "
        "`(HubSwapState, HubSwapEvent)` pair is matched explicitly, no "
        "wildcard arm (except the single state-generic `executeVaultOp` arm, "
        "deliberately uniform across every `HubSwapState` by design) — this "
        "is the Stage 3 (W9/A1) AC-040 multi-asset swap/inventory core."
    )
    out.append(
        "pub fn hub_swap_step(state: HubSwapState, event: HubSwapEvent) "
        "-> (HubSwapState, HubSwapEffect) {"
    )
    out.append(f"    {cg.expr(hub_swap_step_body)}")
    out.append("}")
    return "\n".join(out) + "\n"


def generate() -> str:
    types_text = strip_comments(TYPES_LEAN.read_text())
    machine_text = strip_comments(MACHINE_LEAN.read_text())
    metalex_text = strip_comments(METALEX_LEAN.read_text())
    hubswap_text = strip_comments(HUBSWAP_LEAN.read_text())
    adts = parse_adts(types_text) + parse_adts(metalex_text) + parse_adts(hubswap_text)
    watchtower_body = parse_def_body(machine_text, "watchtowerDecide")
    step_body = parse_def_body(machine_text, "step")
    metalex_step_body = parse_def_body(metalex_text, "engagementStep")
    hub_swap_step_body = parse_def_body(hubswap_text, "hubSwapStep")
    return emit(adts, watchtower_body, step_body, metalex_step_body, hub_swap_step_body)


def main(argv: list[str]) -> int:
    content = generate()
    if "--check" in argv:
        if not GENERATED_RS.exists():
            print(f"emit_core_model: {GENERATED_RS} does not exist", file=sys.stderr)
            return 1
        existing = GENERATED_RS.read_text()
        if existing != content:
            print("emit_core_model: drift detected between Lean source and generated.rs", file=sys.stderr)
            return 1
        print("emit_core_model: zero drift")
        return 0
    GENERATED_RS.parent.mkdir(parents=True, exist_ok=True)
    GENERATED_RS.write_text(content)
    print(f"emit_core_model: wrote {GENERATED_RS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
