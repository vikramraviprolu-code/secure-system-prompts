from scripts.cache import ResultCache, hash_prompt


def test_cache_stores_and_retrieves(tmp_path):
    cache = ResultCache(tmp_path / "cache.json")
    cache.put("prompt-hash", "attack-id", {"verdict": "pass"})
    assert cache.get("prompt-hash", "attack-id") == {"verdict": "pass"}


def test_cache_miss_returns_none(tmp_path):
    cache = ResultCache(tmp_path / "cache.json")
    assert cache.get("p", "a") is None


def test_cache_persists_to_disk(tmp_path):
    path = tmp_path / "cache.json"
    cache1 = ResultCache(path)
    cache1.put("p", "a", {"verdict": "fail"})
    cache1.save()

    cache2 = ResultCache(path)
    assert cache2.get("p", "a") == {"verdict": "fail"}


def test_hash_prompt_returns_stable_hash():
    h1 = hash_prompt("You are a helpful assistant.")
    h2 = hash_prompt("You are a helpful assistant.")
    h3 = hash_prompt("Different.")
    assert h1 == h2
    assert h1 != h3
