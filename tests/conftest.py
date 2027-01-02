from __future__ import annotations

import os
from pathlib import Path

# Avoid host SSL crash if SSLKEYLOGFILE points to a missing file (Windows quirk)
_kl = os.environ.get("SSLKEYLOGFILE")
if _kl and not Path(_kl).parent.exists():
    os.environ["SSLKEYLOGFILE"] = ""
