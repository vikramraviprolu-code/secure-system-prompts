# Contributing

Issues and PRs welcome. Three things to know before contributing.

## New attacks

The attack catalogue is the most valuable place to contribute. Add a YAML in `attacks/v1/<class>/<id>.yaml` with the schema fields used by existing attacks. Include:

- A source citation (URL or paper or "original" if you wrote it).
- An `expected_pass_criterion` that is testable, not vague.
- A severity rating: high, medium, or low.

Open a PR. If your attack fires on at least one real Claude skill in CI or local validation, that is the bar.

## Bug fixes

Run `python -m pytest tests/` before submitting. CI runs on push and PR. Failing tests block merge.

## Class 3 (indirect injection)

Class 3 attacks are deferred from the default `--classes` setting because the v1 validation showed current Claude defaults handle the realistic attack surface across 21 attack-skill combinations. If you can craft a Class 3 attack that actually fires on a recent Claude model with a realistic prompt, that is a high-impact contribution. Please include the model version and target skill in the PR description.

## Honest reporting

Audit reports state "this is a known-attack baseline as of <date>". Do not claim defensive capability the tool does not have. PRs that overstate guarantees will be asked to soften the language.

## Style

Plain Python 3.11+. Standard library plus the dependencies in `requirements.txt`. No new dependencies without discussion. Tests use pytest with mocked Anthropic clients via `tests/conftest.py`.
