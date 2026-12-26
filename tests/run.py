"""All tests, in six parts side by side (most of them only wait). Needs pytest.   python3 tests/run.py [-k word]"""
import subprocess
import sys
from pathlib import Path

ROOT, PARTS = Path(__file__).resolve().parents[1], 6
BASE = [sys.executable, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", "-W", "ignore", "-c", str(ROOT / "pytest.ini"), "--rootdir", str(ROOT)]
listed = subprocess.run([*BASE, "--collect-only", *sys.argv[1:], str(ROOT / "tests")], cwd=ROOT, capture_output=True, text=True)
ids = [line for line in listed.stdout.splitlines() if "::" in line and not line.startswith(("ERROR", "FAILED"))]
if listed.returncode or not ids:
    sys.exit(listed.stdout + listed.stderr)
jobs = [subprocess.Popen([*BASE, *ids[i::PARTS]], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) for i in range(PARTS) if ids[i::PARTS]]
bad = 0
for j in jobs:
    out = j.communicate()[0]
    print(out if j.returncode else out.strip().splitlines()[-1])
    bad |= j.returncode != 0
print(f"{len(ids)} tests, " + ("FAILED" if bad else "all passed"))
sys.exit(bad)
