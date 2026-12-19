"""Rotate the data-encryption key while the application is stopped."""

import argparse
import sys
from pathlib import Path

from backend import crypto, db

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_key_file", type=Path)
    args = parser.parse_args()
    try:
        new_key = crypto.parse_key(args.new_key_file.read_text(encoding="ascii"))
        db.rotate_key(new_key)
    except Exception as exc:
        print(f"Key rotation failed: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    print(
        "Database re-encrypted and vacuumed. Update KITPRO_DATA_KEY or KITPRO_DATA_KEY_FILE to the new key before restart."
    )
