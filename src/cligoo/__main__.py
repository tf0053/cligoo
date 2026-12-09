"""Allow ``python -m cligoo`` (used by the interactive shell to re-invoke itself)."""

from .cli import main

if __name__ == "__main__":
    main()
