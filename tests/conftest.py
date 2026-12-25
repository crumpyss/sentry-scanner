import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SENTRY_NO_SCHEDULER", "1")


@pytest.fixture
def cfgfile(tmp_path, monkeypatch):
    p = tmp_path / "config.yaml"
    p.write_text((ROOT / "config.example.yaml").read_text())
    monkeypatch.setenv("SENTRY_CONFIG", str(p))
    from app import config
    monkeypatch.setattr(config, "CONFIG_PATH", p)
    return p


@pytest.fixture
def mem_db(tmp_path):
    from app import db
    db.set_connection(db.connect(tmp_path / "t.db"))
    yield db
