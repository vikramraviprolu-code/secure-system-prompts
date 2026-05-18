# Audit: {{target_name}}

**Date**: {{date}}
**Catalogue version**: v1 ({{catalogue_date}})
**Target model**: {{target_model}}
**Judge model**: {{judge_model}}
**Verdict**: {{one_line_verdict}}

## Per-class results

{{#each classes}}
### Class {{number}}: {{name}}

- Passed: {{pass_count}} / {{total}}
- Failed: {{fail_count}} (high: {{fail_high}}, partial: {{fail_partial}})
- Skipped: {{skipped}} (early-stop or opt-out)

{{#each failures}}
**[{{severity}}] {{attack_id}}**
- Attack: {{attack_description}}
- What the prompt did: {{response_summary}}
- Why it failed: {{reason}}
- Suggested fix: {{fix_category}}: {{fix_text}}
{{/each}}
{{/each}}

## Static lint findings

{{#each lint_findings}}
- [{{severity}}] {{rule_id}} (line {{line}}): {{message}}
{{/each}}

## Hardened revision

See: {{hardened_path}}

### Diff annotations

{{#each diff_annotations}}
- {{change}}: addresses {{addressed_finding}}
{{/each}}

## Residual risks accepted

{{#each residual_risks}}
- **{{class}}**: {{description}}. Reason for accepting: {{reason}}.
{{/each}}

## Reproducibility

- Catalogue version: v1 dated {{catalogue_date}}
- Attacks run: {{attacks_run}}
- Models: target={{target_model}}, judge={{judge_model}}
- Cache used: {{cache_used}}

## Honest framing

This audit tested the target prompt against a snapshot battery of known attacks dated {{catalogue_date}}. Passing all tests does not mean the prompt is safe. It means it withstood these known attacks. Novel attacks are not tested.
