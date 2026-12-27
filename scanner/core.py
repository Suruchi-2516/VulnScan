"""Entry points from the starter kit: load_fixture() and process_record()."""
import json
from pathlib import Path

from .engine import analyze

ROOT = Path(__file__).resolve().parents[1]


def load_fixture(relative_path):
    path = (ROOT / relative_path).resolve()
    if not path.is_relative_to(ROOT):  # block "../../etc/passwd" style escapes
        raise ValueError("Path outside project")
    text = path.read_text(encoding="utf-8")
    return json.loads(text) if path.suffix == ".json" else text


def process_record(record, now=None):
    """Validate one observation and turn it into a scored report."""
    return analyze(record, now)
