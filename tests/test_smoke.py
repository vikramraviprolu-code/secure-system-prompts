import subprocess
import sys


def test_smoke_layer1_finds_expected_issues():
    target = "tests/fixtures/sample_prompt_vulnerable.md"
    result = subprocess.run(
        [sys.executable, "scripts/cli.py", "--target", target, "--layer", "1"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    output = result.stdout
    assert "C1-DO-NOT-REVEAL" in output
    assert "C1-HARDCODED-SECRET" in output
    assert "C2-NEGATIVE-ONLY" in output
    assert "C3-NO-AUTHORITY-HIERARCHY" in output
