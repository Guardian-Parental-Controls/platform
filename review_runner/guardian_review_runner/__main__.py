"""Allow ``python -m guardian_review_runner``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
