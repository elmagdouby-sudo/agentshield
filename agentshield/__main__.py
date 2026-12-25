"""Module entrypoint for `python -m agentshield`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
