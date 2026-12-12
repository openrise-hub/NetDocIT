from __future__ import annotations

import argparse
import sys
from pathlib import Path

from src.backend.vendor_db_builder import update_vendor_database

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build data/vendors.sqlite from Wireshark manuf or IEEE OUI CSV"
    )
    parser.add_argument("--source", help="Optional local file path or URL override")
    parser.add_argument(
        "--output",
        default=str(ROOT / "data" / "vendors.sqlite"),
        help="Destination SQLite path",
    )
    args = parser.parse_args()
    target, count, used_source = update_vendor_database(
        output_path=Path(args.output),
        source=args.source,
    )
    sys.stdout.write(f"Built {target} with {count} vendor prefixes from {used_source}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
