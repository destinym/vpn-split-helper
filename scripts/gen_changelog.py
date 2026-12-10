#!/usr/bin/env python3
"""Generate Markdown changelog from Conventional Commits git history.

Usage:
  # Release notes between previous tag and current ref (used by GitHub Actions)
  python3 scripts/gen_changelog.py --release v0.0.6

  # Full CHANGELOG.md across all v* tags
  python3 scripts/gen_changelog.py --all
"""

import argparse
import re
import subprocess
import sys
from collections import defaultdict


COMMIT_RE = re.compile(r"^(?P<type>[a-zA-Z]+)(?:\((?P<scope>[^)]+)\))?!?:\s*(?P<desc>.+)$")

SECTIONS = [
    ("feat", "### ✨ Features"),
    ("fix", "### 🐛 Bug Fixes"),
    ("perf", "### ⚡ Performance"),
    ("refactor", "### ♻️ Refactor"),
    ("other", "### 🔧 Other Changes"),
]


def run_git(*args: str) -> str:
    out = subprocess.check_output(
        ["git", *args],
        encoding="utf-8",
        errors="replace",
        stderr=subprocess.DEVNULL,
    )
    return out.strip()


def list_tags_desc() -> list[str]:
    try:
        out = run_git("tag", "-l", "v*", "--sort=-version:refname")
    except subprocess.CalledProcessError:
        return []
    return [line.strip() for line in out.splitlines() if line.strip()]


def tag_date(tag: str) -> str:
    try:
        return run_git("log", "-1", "--format=%as", tag)
    except subprocess.CalledProcessError:
        return ""


def get_commits(rev_range: str) -> list[tuple[str, str]]:
    try:
        out = run_git("log", rev_range, "--no-merges", "--format=%h%x1f%s")
    except subprocess.CalledProcessError:
        return []
    commits = []
    for line in out.splitlines():
        if "\x1f" not in line:
            continue
        sha, subject = line.split("\x1f", 1)
        subject = subject.strip()
        # Skip pure version bump and auto-changelog commits
        if re.match(r"^(chore\(release\):\s*bump version|docs\(changelog\):\s*update CHANGELOG)", subject, re.I):
            continue
        commits.append((sha.strip(), subject))
    return commits


def format_commits(commits: list[tuple[str, str]]) -> str:
    groups: dict[str, list[str]] = defaultdict(list)
    for sha, subject in commits:
        m = COMMIT_RE.match(subject)
        if m:
            ctype = m.group("type").lower()
            scope = m.group("scope")
            desc = m.group("desc").strip()
            bullet = f"- **{scope}**: {desc} (`{sha}`)" if scope else f"- {desc} (`{sha}`)"
            key = ctype if ctype in {"feat", "fix", "perf", "refactor"} else "other"
            groups[key].append(bullet)
        else:
            groups["other"].append(f"- {subject} (`{sha}`)")

    blocks = []
    for key, title in SECTIONS:
        if groups[key]:
            blocks.append(title + "\n" + "\n".join(groups[key]))
    if not blocks:
        return "- Maintenance and routine updates."
    return "\n\n".join(blocks)


def build_release_notes(current_tag: str) -> str:
    tags = list_tags_desc()
    prev_tag = None
    if current_tag in tags:
        idx = tags.index(current_tag)
        if idx + 1 < len(tags):
            prev_tag = tags[idx + 1]
    elif tags:
        prev_tag = tags[0]

    rev_range = f"{prev_tag}..{current_tag}" if prev_tag else current_tag
    commits = get_commits(rev_range)
    # Hide docs-only commits (e.g. README updates) when the release has code changes
    non_docs = [
        c for c in commits
        if not re.match(r"^docs(\([^)]+\))?!?:", c[1], re.I)
    ]
    notes = format_commits(non_docs if non_docs else commits)
    downloads = (
        "### 📦 Downloads\n"
        "- **macOS (Apple Silicon / M1–M4)**: `VPNSplitHelper_*_aarch64.dmg`\n"
        "- **macOS (Intel)**: `VPNSplitHelper_*_x64.dmg`\n"
        "- **Windows 10 / 11 (x64)**: `VPNSplitHelper_*_x64-setup.exe`"
    )
    return f"{notes}\n\n{downloads}\n"


def build_full_changelog() -> str:
    tags = list_tags_desc()
    lines = ["# Changelog", ""]
    if not tags:
        lines.append(format_commits(get_commits("HEAD")))
        return "\n".join(lines) + "\n"

    # Unreleased commits above latest tag
    unreleased = get_commits(f"{tags[0]}..HEAD")
    if unreleased:
        lines.append("## Unreleased\n")
        lines.append(format_commits(unreleased))
        lines.append("")

    for i, tag in enumerate(tags):
        prev_tag = tags[i + 1] if i + 1 < len(tags) else None
        rev_range = f"{prev_tag}..{tag}" if prev_tag else tag
        date = tag_date(tag)
        header = f"## {tag} ({date})" if date else f"## {tag}"
        lines.append(header + "\n")
        lines.append(format_commits(get_commits(rev_range)))
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace", newline="\n")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace", newline="\n")

    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--release", help="Generate release notes for a specific tag (e.g. v0.0.6)")
    group.add_argument("--all", action="store_true", help="Generate full CHANGELOG.md")
    args = parser.parse_args()

    if args.release:
        sys.stdout.write(build_release_notes(args.release))
    else:
        sys.stdout.write(build_full_changelog())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
