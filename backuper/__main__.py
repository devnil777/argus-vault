"""Entry point: python -m backuper <command> [options]."""

import sys

from backuper.cli import main

sys.exit(main())
