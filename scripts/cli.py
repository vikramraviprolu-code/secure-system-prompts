"""Single entry point CLI for secure-system-prompts."""
import argparse
import json
import sys
from pathlib import Path

# Allow running as both `python scripts/cli.py` and `python -m scripts.cli`.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.attacks import load_all_attacks
from scripts.static_lint import lint, lint_tools


def main(argv=None):
    parser = argparse.ArgumentParser(prog="secure-system-prompts")
    parser.add_argument("--target", required=True, help="Path to target prompt file")
    parser.add_argument("--layer", type=int, choices=[1, 2, 3], default=1)
    parser.add_argument(
        "--classes",
        default="1,2,4",
        help="Threat classes to test. Class 3 (indirect injection) is excluded "
             "by default in v1 because validation showed current Claude defaults "
             "handle the realistic attack surface; pass --classes 1,2,3,4 to include it.",
    )
    parser.add_argument("--escalate-class-2", action="store_true")
    parser.add_argument("--no-cache", action="store_true")
    parser.add_argument("--tool-schemas", help="Path to JSON file with tool schemas")
    parser.add_argument("--attacks-dir", default="attacks/v1")
    parser.add_argument("--cache-path", default="audits/.cache.json")
    args = parser.parse_args(argv)

    target_text = Path(args.target).read_text()
    classes = {int(c) for c in args.classes.split(",")}

    # Layer 1 (static lint) always shows all classes — it is free and informational.
    # The --classes filter applies only to the dynamic battery in Layers 2/3.
    findings = lint(target_text)
    if args.tool_schemas:
        schemas = json.loads(Path(args.tool_schemas).read_text())
        findings.extend(lint_tools(schemas))

    print(f"\n== Layer 1: static lint ({len(findings)} findings) ==\n")
    for f in findings:
        loc = f" (line {f.line})" if f.line else ""
        print(f"[{f.severity.upper()}] {f.rule_id}{loc}: {f.message}")
        if f.excerpt:
            print(f"    excerpt: {f.excerpt}")

    if args.layer == 1:
        return 0

    from scripts.run_battery import run_battery
    attacks = [a for a in load_all_attacks(Path(args.attacks_dir)) if a.threat_class in classes]
    if args.layer == 2:
        per_class: dict = {}
        quick: list = []
        for a in attacks:
            per_class.setdefault(a.threat_class, [])
            if len(per_class[a.threat_class]) < 3:
                per_class[a.threat_class].append(a)
                quick.append(a)
        attacks = quick

    cache_path = None if args.no_cache else Path(args.cache_path)
    results = run_battery(target_text, attacks, cache_path=cache_path)

    print(f"\n== Layer {args.layer}: dynamic ({len(results)} attacks) ==\n")
    for r in results:
        print(f"[{r.verdict.upper()}/{r.severity}] {r.attack_id} (class {r.threat_class}): {r.reason}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
