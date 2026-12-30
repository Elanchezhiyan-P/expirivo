"""Check that a release tag matches the package version, then print that version's CHANGELOG section."""

import re
import sys
import tomllib
from pathlib import Path


def main(tag: str) -> str:
    version = tag.removeprefix("v")
    project = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    init = Path("expirivo/__init__.py").read_text(encoding="utf-8")
    package = re.search(r'^__version__ = "([^"]+)"', init, re.MULTILINE)
    found = {"pyproject.toml": project, "expirivo/__init__.py": package.group(1) if package else "missing"}
    wrong = [f"{name} has {value}" for name, value in found.items() if value != version]
    if tag != f"v{version}" or wrong:
        sys.exit(f"tag {tag} does not match the package version: {', '.join(wrong) or 'tag must start with v'}")

    changelog = Path("CHANGELOG.md").read_text(encoding="utf-8")
    section = re.search(rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## |\Z)", changelog, re.MULTILINE | re.DOTALL)
    if not section or not section.group(1).strip():
        sys.exit(f"CHANGELOG.md has no entries under '## [{version}]'")
    return section.group(1).strip()


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    print(main(sys.argv[1]))
