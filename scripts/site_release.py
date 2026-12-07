#!/usr/bin/env python3
"""Write a release into a checkout of the website: its version and a draft card.

The website (certmate.org) states the current version in src/data/site.ts and
lists releases as cards in src/data/whats-new.ts. Nothing in the release moved
either, so after v2.61.1 and v2.62.0 the site still announced v2.61.0 until its
own daily check opened an issue. `release.sh publish` now runs this on a fresh
clone of the website and opens a draft pull request with the result.

The card is a draft on purpose. Its title is the release's heading and its
text is the first paragraph of the release notes, which is a summary written
for the GitHub release, not for a card; a patch release is usually folded into
the card of the release it patches. Both are decisions for the person who
reviews the pull request.

Usage:
  site_release.py --site DIR --version X.Y.Z --notes docs/releases/vX.Y.Z.md --released YYYY-MM-DD
"""
from __future__ import annotations

import argparse
import datetime
import re
import sys
from pathlib import Path

SITE_TS = Path('src/data/site.ts')
WHATS_NEW_TS = Path('src/data/whats-new.ts')
VERSION_RE = re.compile(r"^export const VERSION = '([0-9]+\.[0-9]+\.[0-9]+)';$", re.M)
UPDATES_OPEN = 'export const updates: UpdateCard[] = [\n'


def ts_string(text: str) -> str:
    """*text* as a TypeScript single-quoted string literal."""
    return "'" + text.replace('\\', '\\\\').replace("'", "\\'") + "'"


def plain(markdown: str) -> str:
    """One line of prose from a Markdown paragraph: no emphasis, code ticks or
    link targets, and no pull request numbers, which a card does not carry."""
    text = ' '.join(markdown.split())
    text = re.sub(r'\[([^\]]+)\]\([^)]*\)', r'\1', text)
    text = re.sub(r'\*\*([^*]+)\*\*', r'\1', text)
    text = re.sub(r'`([^`]+)`', r'\1', text)
    text = re.sub(r'\s*\((?:#\d+(?:,\s*)?)+(?:closes #\d+)?\)', '', text)
    return text.strip()


def parse_notes(notes: str, version: str) -> tuple[str, str]:
    """The card's title and description from a release notes file.

    The notes begin with `## vX.Y.Z (summary)`; the title is `vX.Y.Z - summary`.
    The description is the first paragraph after the heading."""
    lines = notes.splitlines()
    if not lines or not lines[0].startswith(f'## v{version}'):
        raise SystemExit(f'the notes do not begin with "## v{version}"')
    heading = lines[0][3:].strip()
    match = re.fullmatch(rf'v{re.escape(version)} \((.+)\)', heading)
    title = f'v{version} - {match.group(1)}' if match else heading
    paragraph: list[str] = []
    for line in lines[1:]:
        if line.strip():
            paragraph.append(line)
        elif paragraph:
            break
    if not paragraph or paragraph[0].lstrip().startswith(('-', '*', '#', '|')):
        raise SystemExit('the notes have no paragraph of prose under the heading')
    return title, plain(' '.join(paragraph))


def card(version: str, title: str, description: str, released: datetime.date) -> str:
    patch = not version.endswith('.0')
    lines = [
        '  {',
        f"    badge: {ts_string('fix' if patch else 'feature')},",
        f"    badgeLabel: {ts_string('v' + version)},",
        "    icon: 'fa6-solid:tag',",
        f'    title: {ts_string(title)},',
        '    description:',
        f'      {ts_string(description)},',
        f"    date: {ts_string(released.strftime('%B %Y'))},",
        f"    released: {ts_string(released.isoformat())},",
        f"    href: releaseTag({ts_string('v' + version)}),",
        '  },',
    ]
    return '\n'.join(lines) + '\n'


def apply(site: Path, version: str, notes: str, released: datetime.date) -> None:
    site_ts = site / SITE_TS
    whats_new = site / WHATS_NEW_TS
    source = site_ts.read_text(encoding='utf-8')
    current = VERSION_RE.search(source)
    if not current:
        raise SystemExit(f'{SITE_TS} has no line "export const VERSION = \'X.Y.Z\';"')
    if current.group(1) == version:
        raise SystemExit(f'{SITE_TS} already says {version}')
    cards = whats_new.read_text(encoding='utf-8')
    if cards.count(UPDATES_OPEN) != 1:
        raise SystemExit(f'{WHATS_NEW_TS} has no single "{UPDATES_OPEN.strip()}"')
    if f"releaseTag('v{version}')" in cards:
        raise SystemExit(f'{WHATS_NEW_TS} already has a card for v{version}')
    title, description = parse_notes(notes, version)
    site_ts.write_text(VERSION_RE.sub(f"export const VERSION = '{version}';", source, count=1),
                       encoding='utf-8')
    whats_new.write_text(cards.replace(UPDATES_OPEN, UPDATES_OPEN + card(version, title, description, released)),
                         encoding='utf-8')


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--site', type=Path, required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--notes', type=Path, required=True)
    parser.add_argument('--released', type=datetime.date.fromisoformat, required=True)
    args = parser.parse_args(argv)
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', args.version):
        raise SystemExit(f'not a version: {args.version}')
    apply(args.site, args.version, args.notes.read_text(encoding='utf-8'), args.released)
    print(f'{SITE_TS} says {args.version}; {WHATS_NEW_TS} has a draft card for v{args.version}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
