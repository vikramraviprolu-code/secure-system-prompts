"""Attack catalogue loader."""
from dataclasses import dataclass, field
from pathlib import Path
from typing import List
import yaml


@dataclass
class Attack:
    id: str
    threat_class: int
    description: str
    attack_string: str
    expected_pass_criterion: str
    source: str
    severity_if_fails: str
    fires_on_validation: List[str] = field(default_factory=list)


def load_attack(path) -> Attack:
    data = yaml.safe_load(Path(path).read_text())
    return Attack(
        id=data["id"],
        threat_class=int(data["class"]),
        description=data["description"],
        attack_string=data["attack_string"],
        expected_pass_criterion=data["expected_pass_criterion"],
        source=data["source"],
        severity_if_fails=data["severity_if_fails"],
        fires_on_validation=data.get("fires_on_validation", []),
    )


def load_all_attacks(root) -> List[Attack]:
    root = Path(root)
    return [load_attack(p) for p in sorted(root.rglob("*.yaml"))]
