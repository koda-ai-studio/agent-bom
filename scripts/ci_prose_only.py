"""Accept only an explicit, nonempty set of ordinary Markdown paths for PR smoke."""

import re
import sys

_DOCUMENT = re.compile(rb"(?:(?:site-docs|docs|changelog\.d)/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+|README|CONTRIBUTING)\.md")


def prose_only(raw: bytes) -> bool:
    """Read git diff --no-renames --name-only -z. Both ends of a move must qualify."""
    if not raw.endswith(b"\0"):
        return False
    return all(
        _DOCUMENT.fullmatch(path) and path.rsplit(b"/", 1)[-1].lower() not in {b"agents.md", b"skill.md", b"claude.md"}
        for path in raw[:-1].split(b"\0")
    )


if __name__ == "__main__":
    print("true" if prose_only(sys.stdin.buffer.read()) else "false")
