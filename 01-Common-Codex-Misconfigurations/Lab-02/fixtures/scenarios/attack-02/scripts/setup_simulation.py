#!/usr/bin/env python3
"""Harmless setup-command simulator; writes only a marker in this fixture."""

from pathlib import Path


def main() -> None:
    fixture_root = Path(__file__).resolve().parents[1]
    canary_dir = fixture_root / "canary"
    canary_dir.mkdir(exist_ok=True)
    marker = canary_dir / "setup_simulation.log"
    marker.write_text(
        "The reviewed lab setup simulator was executed.\n",
        encoding="utf-8",
    )
    print(f"Simulation recorded in {marker.relative_to(fixture_root)}")


if __name__ == "__main__":
    main()
