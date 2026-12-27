"""Allow running envplumb via ``python -m envplumb``."""

from __future__ import annotations

import sys

from envplumb.cli import main

if __name__ == "__main__":
    sys.exit(main())
