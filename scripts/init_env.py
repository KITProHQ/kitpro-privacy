"""Create a private deployment environment with a fresh external data key."""

import base64
import os
import secrets
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
source = root / ".env.example"
target = root / ".env"
key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
setup_token = secrets.token_urlsafe(32)
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
try:
    fd = os.open(target, flags, 0o600)
except FileExistsError:
    print(
        f"{target} already exists. Refusing to overwrite your existing KITPRO_DATA_KEY "
        "and KITPRO_SETUP_TOKEN. Move or back up the existing .env first if you "
        "genuinely want a fresh installation.",
        file=sys.stderr,
    )
    raise
try:
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        output.write(source.read_text(encoding="utf-8"))
        output.write(f"\nKITPRO_DATA_KEY={key}\nKITPRO_SETUP_TOKEN={setup_token}\n")
except Exception:
    target.unlink(missing_ok=True)
    raise
print(f"Created {target} with mode 0600. Keep it separate from database backups.")
