"""Module entrypoint for ``python -m tls_extract``."""
# ruff: noqa: N999

from __future__ import annotations

from tls_extract.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
