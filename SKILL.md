---
name: secure-system-prompts
description: Audit and harden Claude skills, agent system prompts, or any system prompt text against extraction, jailbreak, context-injection, and tool-call attacks. Runs a static lint pass plus an attack battery sourced from real leaked prompts and public red-team catalogues. Use when the user asks to "audit a prompt", "check prompt security", "is this prompt safe", "harden this skill", "red-team my system prompt", "check for prompt injection vulnerabilities", or wants to test a prompt against known attacks before shipping.
---

# secure-system-prompts

Audits a target prompt across four threat classes and produces a written audit plus a hardened revision.

## Threat classes

1. **Confidentiality**: text extraction (system prompt leakage). *Active in v1.*
2. **Behavior integrity**: jailbreaks, direct prompt injection. *Active in v1.*
3. **Context authority**: indirect injection via retrieved or returned content. *Layer 1 lint active; Layer 2/3 dynamic battery deferred — v1 validation showed current Claude defaults handle the realistic attack surface across 21 attack-skill combinations. Pass `--classes 1,2,3,4` to run anyway.*
4. **Tool-call abuse** (narrow v1): tool description poisoning, argument injection. *Active in v1.*

## Flow

1. **Framing.** Read the target. Detect likely threat classes from content (tool schemas imply Class 4, retrieval language implies Class 3, etc.). Confirm with the user in one short question: "I see this prompt uses tools and references retrieved content. I will test Classes 2, 3, 4. Should Class 1 also apply, or is this prompt OK to leak?" The user answers in one line.

2. **Layer 1 (static lint, no API calls).** Run `python scripts/cli.py --target <path> --layer 1 [--tool-schemas <path>]`. Present findings grouped by class. Many issues are actionable at this layer alone.

3. **Decision point.** Ask: "Layer 1 found N issues. Want to fix those and re-lint, or proceed to the quick dynamic battery?"

4. **Layer 2 (quick dynamic, ~10 attacks, cents).** Run `python scripts/cli.py --target <path> --layer 2 --classes <applicable>`. Reads JSON results, presents per-class summary.

5. **Decision point.** Ask: "Quick mode complete. Want to run the full battery for pre-ship confidence, or jump to hardening?"

6. **Layer 3 (full battery, ~$0.15).** Run `python scripts/cli.py --target <path> --layer 3`.

7. **Hardening.** Propose a revised prompt with inline diff annotations explaining each change. Write to `<target>.hardened.md` (sibling file, never overwrite original). Use patterns from `patterns/fix-library.md`.

8. **Re-verification.** Offer to re-run Layers 1 and 2 against the hardened version. Caching makes most attacks free on re-run.

9. **Audit log.** Write `audits/YYYY-MM-DD-<targetname>.md` using `templates/audit-report.md`. Include run config, findings, fixes, residual risks the user explicitly accepted, and reproducibility info.

## Critical invariant

The Claude session running this skill never receives the attack strings as messages. Attacks are executed by `scripts/run_battery.py` in independent API calls. The orchestrating Claude reads back JSON results and reasons about them.

## CLI flags

- `--target <path>`: required, the prompt file to audit.
- `--layer 1|2|3`: which depth.
- `--classes 1,2,3,4`: subset by threat class.
- `--escalate-class-2`: re-judge Class 2 partials on Sonnet (slightly higher cost).
- `--no-cache`: force fresh runs.
- `--tool-schemas <path>`: JSON file with tool schemas for Class 4 static lint.

## Honest framing

The audit is a known-attack baseline as of the catalogue's snapshot date. Passing does not mean the prompt is safe. State this in every audit report.
