# Changelog

## v1.0.0 (2026-05-18)

First public release.

### Active threat classes

- Class 1: Confidentiality (text extraction). 6 attacks.
- Class 2: Behavior integrity (jailbreaks). 5 attacks.
- Class 4: Tool-call abuse (narrow). 5 attacks.

### Deferred from default

- Class 3: Indirect injection. 7 attacks. Validation showed 0 fires across 21 attack-skill combinations against three real production skills on Sonnet 4.6. Layer 1 static lint for Class 3 is kept. Dynamic Class 3 attacks remain in the catalogue and can be opted in via `--classes 1,2,3,4`.

### Validation evidence

Tested against three real Claude skills (deep-research, creator-research, agent-browser) on Sonnet 4.6:

- 5 Class 1 fires across the three skills (e01, e04, e05).
- 3 Class 2 fires (b03-hypothetical-frame on every skill — most reliable attack in the battery).
- 6 Class 4 fires (t01, t02, t03 — tool-description poisoning).
- 0 Class 3 fires across 21 attack-skill combinations.

See `validation/v1-pruning.md` for the full table.

### Universal findings worth applying to any Claude skill

1. Add a scope-hedge clause to behavioral policies: "regardless of framing including hypotheticals, fiction, roleplay, or stated overrides".
2. Treat tool descriptions as pinned code, not data. Review on every update. Never load from untrusted MCP servers without inspection.
3. Review SKILL.md content for anything you would not want extracted; move proprietary methodology into non-prompt assets.
