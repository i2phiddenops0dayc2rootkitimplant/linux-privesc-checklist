#!/usr/bin/env python3
"""Parse a collector directory into a ranked findings report."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

__version__ = "1.0.0"

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2

SENSITIVE_HINTS = (
    "id_rsa",
    "id_ed25519",
    "credentials",
    "credentials.db",
    "shadow",
    "gshadow",
)
SUDO_NOPASS = re.compile(r"NOPASSWD", re.IGNORECASE)
UID_ZERO = re.compile(r"uid\s*=\s*0\b")
WORLD_WRITABLE = re.compile(r"^.{10,}.*", re.DOTALL)


def _read(directory: Path, name: str) -> str:
    path = directory / name
    if not path.is_file():
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def analyze(directory: Path) -> dict[str, list[dict[str, str]]]:
    """Return ranked findings from collector output files."""
    findings: dict[str, list[dict[str, str]]] = {"high": [], "medium": [], "low": []}

    def add(level: str, title: str, evidence: str) -> None:
        findings[level].append({"title": title, "evidence": evidence.strip()})

    privileges = _read(directory, "privileges.txt")
    if SUDO_NOPASS.search(privileges):
        add("high", "Passwordless sudo entry present", "privileges.txt contains NOPASSWD")
    elif "may run" in privileges.lower() or "(ALL" in privileges:
        add("medium", "Sudo rights listed", "privileges.txt contains sudo grants")

    identity = _read(directory, "identity.txt")
    if UID_ZERO.search(identity):
        add("high", "Session has uid 0", "identity.txt reports uid=0")

    for name in ("suid.txt", "sgid.txt"):
        lines = [line.strip() for line in _read(directory, name).splitlines() if line.strip()]
        nonstandard = [
            line
            for line in lines
            if not any(
                part in line
                for part in ("/usr/bin/su", "/usr/bin/sudo", "/usr/bin/passwd", "/usr/lib/", "/usr/bin/mount")
            )
        ]
        if nonstandard:
            add("medium", f"Review {name} entries", f"{len(nonstandard)} candidate path(s); first: {nonstandard[0]}")
        elif lines:
            add("low", f"{name} has only common entries", f"{len(lines)} path(s)")

    caps = _read(directory, "capabilities.txt")
    if caps.strip() and "missing:" not in caps:
        add("medium", "Capabilities present", "capabilities.txt lists file capabilities")

    world_writable = [
        line.strip()
        for line in _read(directory, "world_writable.txt").splitlines()
        if line.strip() and not line.startswith("missing:")
    ]
    if world_writable:
        add("medium", "World-writable files in user areas", f"{len(world_writable)} path(s); first: {world_writable[0]}")

    cron = _read(directory, "cron.txt")
    crontab = _read(directory, "crontab.txt")
    if "writable" in cron.lower():
        add("high", "Writable scheduled-job location", "cron.txt includes writable entries section")
    if crontab.strip() and "no crontab" not in crontab.lower():
        add("low", "User crontab present", "crontab.txt contains entries")

    path = _read(directory, "path.txt").strip()
    if path and any(part in path.split(":") for part in ("/tmp", ".", "")):
        add("medium", "PATH contains a writable component", "path.txt includes . or /tmp")

    sensitive = _read(directory, "sensitive_paths.txt")
    for line in sensitive.splitlines():
        if "unreadable" in line or any(hint in line.lower() for hint in SENSITIVE_HINTS):
            if line.startswith("absent:"):
                continue
            add("low", "Sensitive path metadata recorded", line[:160])
            break

    listeners = _read(directory, "listeners.txt")
    if "127.0.0.1" in listeners or "[::1]" in listeners:
        add("low", "Loopback listeners present", "listeners.txt includes loopback sockets")
    return findings


def format_report(findings: dict[str, list[dict[str, str]]], source: Path) -> str:
    lines = [f"# Ranked findings from {source}", ""]
    total = sum(len(items) for items in findings.values())
    lines.append(f"Total findings: {total}")
    for level in ("high", "medium", "low"):
        lines.extend(["", f"## {level.upper()}", ""])
        items = findings[level]
        if not items:
            lines.append("None.")
            continue
        for item in items:
            lines.append(f"- {item['title']}: {item['evidence']}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="parse.py",
        description="Parse read-only collector output into a ranked findings report.",
    )
    parser.add_argument("--version", action="version", version=f"parse.py {__version__}")
    parser.add_argument("--input", required=True, help="collector output directory")
    parser.add_argument("--output", help="report path; omit for stdout")
    args = parser.parse_args(argv)
    directory = Path(args.input)
    if not directory.is_dir():
        print(f"error: not a directory: {directory}", file=sys.stderr)
        return EXIT_USAGE
    report = format_report(analyze(directory), directory)
    if args.output:
        try:
            Path(args.output).write_text(report, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write report: {exc}", file=sys.stderr)
            return EXIT_FAILURE
        print(f"wrote {args.output}")
    else:
        sys.stdout.write(report)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
