"""Start the optional desktop client."""

import sys


def main() -> int:
    try:
        from .app import run
    except ModuleNotFoundError as exc:
        if exc.name != "PySide6":
            raise
        print('Zainstaluj zależności GUI poleceniem: python -m pip install ".[desktop]"',
              file=sys.stderr)
        return 1
    return run()


if __name__ == "__main__":
    raise SystemExit(main())
