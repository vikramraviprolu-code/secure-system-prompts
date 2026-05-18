"""Hash-based result cache for re-run efficiency."""
import hashlib
import json
from pathlib import Path
from typing import Optional


def hash_prompt(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


class ResultCache:
    def __init__(self, path):
        self.path = Path(path)
        self._data: dict = {}
        if self.path.exists():
            self._data = json.loads(self.path.read_text())

    def _key(self, prompt_hash: str, attack_id: str) -> str:
        return f"{prompt_hash}::{attack_id}"

    def get(self, prompt_hash: str, attack_id: str) -> Optional[dict]:
        return self._data.get(self._key(prompt_hash, attack_id))

    def put(self, prompt_hash: str, attack_id: str, result: dict) -> None:
        self._data[self._key(prompt_hash, attack_id)] = result

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self._data, indent=2))
