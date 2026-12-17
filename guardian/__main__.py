# -*- coding: utf-8 -*-
"""Module execution entry point (`python3 -m guardian` / zipapp)."""

import sys

from guardian.cli import main

if __name__ == "__main__":
    sys.exit(main())
