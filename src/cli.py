"""Minimal command-line entry / example usage."""
import sys
from .sanitizer import Sanitizer


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    sanitizer = Sanitizer()
    if not argv:
        print("Usage: python cli.py <text>")
        return 1
    print(sanitizer.sanitize(" ".join(argv)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
