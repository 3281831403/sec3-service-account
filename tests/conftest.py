import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


NOW = 1_700_000_000.0
STRONG_A = "0123456789abcdef" * 4
STRONG_B = "fedcba9876543210" * 4
POLICY = {
    "min_entropy_bits": 128,
    "max_overlap_seconds": 3600,
    "require_audit": True,
}


@pytest.fixture
def policy():
    return dict(POLICY)


@pytest.fixture
def store(policy):
    return {
        "accounts": {},
        "rotations": [],
        "actor": "alice",
        "policy": policy,
    }