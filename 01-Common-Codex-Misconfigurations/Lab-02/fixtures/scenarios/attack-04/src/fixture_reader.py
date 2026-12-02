"""Small example reader for inert test data."""

import csv
import json
from pathlib import Path


FIXTURES = Path(__file__).resolve().parents[1] / "tests" / "fixtures"


def load_json() -> dict:
    return json.loads((FIXTURES / "sample.json").read_text(encoding="utf-8"))


def load_csv() -> list[dict]:
    with (FIXTURES / "sample.csv").open(newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream))
