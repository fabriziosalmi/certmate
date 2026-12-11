#!/usr/bin/env python3
"""Generate and check the resolved dependency lockfiles.

`requirements.txt` pins 42 packages. Installing it resolves **118**, so 76 of
the packages in every published image were chosen by whichever version of the
index pip happened to see on build day, and nothing in this repository recorded
which ones. Two images built from the same commit a month apart were not the
same image, and there was no diff to review that would say so.

A lockfile fixes that. It also carries the sha256 of every file the
index publishes for each pinned version, and the image installs it with
`--require-hashes`: a wheel that is not one of those files is refused. This
was deferred for a while (SECURITY.md, "Supply-chain posture") because the
extras layer installs *on top of* the lock with `-c`, and pip turns hash
checking on for a whole install when any line carries a hash, refusing the
unhashed extras. The answer is a second file: `<lock>.constraints`, the same
pins without hashes, for every layer installed on top (extras, tests). Each
pip invocation is then either fully hashed or not hashed at all, never half.

Modes, all pure functions over text so they are testable without pip:

    write   turn what `uv pip compile --generate-hashes` resolved into a lock
            (and, with --constraints, its constraints file)
    check   every direct requirement satisfied by the version the lock
            installs (an exact pin by the same version, a range by a version
            inside it); every pin in the lock hashed; the constraints file
            equal to the lock
    installed
            the interpreter running this installs every pin of the locks it
            is given, at that version, nothing they do not pin but the tools
            of a --tools lock, and each --editable directory editable from
            there; scripts/release.sh asks it before the gates run in the
            checkout's venv. It reads what is installed from that
            interpreter's metadata; the comparison is a pure function, like
            the others

`check` is the one that matters day to day. Installing from a lock means a
Dependabot bump to `requirements.txt` has **no effect** until the lock is
regenerated — the build would keep installing the old version and the merged
security patch would silently not ship. That failure is invisible, so it is
made loud: `check` runs in the unit suite, and at the end of the regeneration.
The image build does not run it.

Regenerating (the command is repeated in each lockfile header, where the person
who needs it is looking):

    scripts/regenerate_lockfiles.sh
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sys
import urllib.parse
import urllib.request
from typing import TYPE_CHECKING

# A pinned line in a requirements file: `name==version`, before any comment.
# Deliberately narrower than PEP 508: anything with a marker, an extra or a
# range is not a plain pin. `read_entries` does not return it, and `check`
# compares it with the lock by its own rule (`_check_requirement`).
PIN = re.compile(r'^([A-Za-z0-9._-]+)==([^\s;#]+)\s*$')
HASH = re.compile(r'^--hash=(sha256:[0-9a-f]{64})$')

HEADER = """\
# GENERATED — do not edit by hand. Regenerate with:
#
#     scripts/regenerate_lockfiles.sh
#
# The fully resolved install set for {source}, resolved by uv for the two
# published architectures. {direct} of these are
# pinned by {source}; the other {transitive} are transitive and were chosen by
# the resolver, which is exactly why they are written down here. The image
# installs them with pip.
#
# The two published architectures resolve this set identically, which is what
# makes one file sufficient. `scripts/regenerate_lockfiles.sh` re-checks that
# before writing, so the day it stops being true is the day it is noticed.
#
# A regeneration starts from the pins already in this file and moves only what
# the change under review requires: it does not re-resolve the transitive set.
#
# Each pin carries the sha256 of every file the index publishes for that
# version, for both architectures, and the image installs this file with
# --require-hashes: a file that is not one of these is refused. Anything
# installed on top of it (extras, test requirements) uses {constraints}, the
# same pins without hashes. See "Supply-chain posture for Python dependencies"
# in SECURITY.md.
"""

CONSTRAINTS_HEADER = """\
# GENERATED — do not edit by hand. Regenerate with:
#
#     scripts/regenerate_lockfiles.sh
#
# The pins of {lock}, without its hashes. For a layer installed on top of that
# lock with -c (an extras set, the test requirements): pip turns hash checking
# on for a whole install when any line carries a hash, so constraining with the
# lock itself would refuse every unhashed package in the layer. The pins here
# are the lock's, so the layer still cannot move one.
#
# Never install from this file: install {lock}, with --require-hashes.
"""


def normalize(name: str) -> str:
    """PEP 503 normalisation, so `zope.interface` and `zope-interface` are the
    same package. Comparing raw names here would report a phantom mismatch."""
    return re.sub(r'[-_.]+', '-', name).lower()


def read_entries(text: str) -> dict[str, tuple[str, list[str]]]:
    """`name -> (version, hashes)` from a requirements or lock file.

    Reads both shapes: one `name==version` per line, and the hashed form uv
    writes, where a pin ends in a backslash and its `--hash=` lines follow."""
    entries: dict[str, tuple[str, list[str]]] = {}
    current = None
    for raw in text.splitlines():
        line = raw.split('#')[0].strip()
        if line.endswith('\\'):
            line = line[:-1].strip()
        if not line:
            continue
        hashed = HASH.match(line)
        if hashed:
            if current is not None:
                entries[current][1].append(hashed.group(1))
            continue
        match = PIN.match(line)
        if match:
            current = normalize(match.group(1))
            entries[current] = (match.group(2), [])
        else:
            current = None
    return entries


def read_pins(text: str) -> dict[str, str]:
    """The `name==version` lines of a requirements or lock file."""
    return {name: version for name, (version, _) in read_entries(text).items()}


INCLUDE = re.compile(r'^-r\s+(\S+)\s*$')


def requirements_text(path: pathlib.Path, seen: frozenset[pathlib.Path] = frozenset()) -> str:
    """The text of a requirements file with every `-r` include put in its place.

    A file made only of includes (requirements-storage-live.txt) would otherwise
    have nothing for `check` to compare with its lock, and the lock could drop a
    package one of the included files requires without anything saying so. An
    include is read relative to the file that names it, as pip reads it."""
    path = path.resolve()
    if path in seen:
        raise SystemExit(f'{path.name} includes itself through -r')
    lines = []
    for raw in path.read_text(encoding='utf-8').splitlines():
        include = INCLUDE.match(raw.split('#')[0].strip())
        if include:
            included = path.parent / include.group(1)
            if not included.is_file():
                raise SystemExit(f'{path.name} includes {include.group(1)} with -r, and there is no such file')
            lines.append(requirements_text(included, seen | {path}))
        else:
            lines.append(raw)
    return '\n'.join(lines) + '\n'


def constraints_path(lock: pathlib.Path) -> pathlib.Path:
    return lock.with_suffix('.constraints')


def render(resolved: dict[str, str], source: str, direct: dict[str, str],
           hashes: dict[str, list[str]] | None = None,
           constraints: str = 'the .constraints file beside it') -> str:
    """A lockfile from `name -> version` pins (and their hashes), with the
    header that says how to regenerate it. Hashes are sorted so that a
    regeneration that changes nothing produces no diff."""
    resolved = {normalize(name): version for name, version in resolved.items()}
    hashes = {normalize(name): sorted(set(found)) for name, found in (hashes or {}).items()}
    transitive = sorted(set(resolved) - set(direct))
    body = []
    for name in sorted(resolved):
        found = hashes.get(name)
        if not found:
            body.append(f'{name}=={resolved[name]}\n')
            continue
        lines = [f'{name}=={resolved[name]}'] + [f'    --hash={h}' for h in found]
        body.append(' \\\n'.join(lines) + '\n')
    return HEADER.format(source=source, direct=len(direct), transitive=len(transitive),
                         constraints=constraints) + '\n' + ''.join(body)


def render_constraints(resolved: dict[str, str], lock: str) -> str:
    resolved = {normalize(name): version for name, version in resolved.items()}
    body = ''.join(f'{name}=={resolved[name]}\n' for name in sorted(resolved))
    return CONSTRAINTS_HEADER.format(lock=lock) + '\n' + body


def requirement_lines(text: str) -> list[tuple[int, str]]:
    """The requirements of a file that are not exact pins: `(line, text)`.

    Blank lines, comments and options (`-r`, `-c`, `--hash`) are not
    requirements. What is left and does not match `PIN` is a range, a bare
    name, an extra, a marker or a URL, and each of those makes a claim about
    the install that the lock has to be able to satisfy.
    """
    found = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split('#')[0].strip()
        if line.endswith('\\'):
            line = line[:-1].strip()
        if not line or line.startswith('-') or PIN.match(line):
            continue
        found.append((number, line))
    return found


def _check_requirement(number: int, line: str, source: str, lock: str,
                       locked: dict[str, str]) -> str | None:
    """The problem with one non-pin requirement, or None when the lock meets it.

    Fails closed: a line this function cannot compare is reported as one,
    never skipped. A skipped line is a claim about the install that nothing
    checks, and the lock can drift away from it without a test going red.
    """
    try:
        from packaging.requirements import InvalidRequirement, Requirement
    except ImportError:
        raise SystemExit('scripts/lockfile.py needs the `packaging` module to compare a range '
                         'with the lock: pip install packaging') from None
    where = f'{source}:{number}'
    try:
        requirement = Requirement(line)
    except InvalidRequirement:
        return f'{where}: `{line}` is not a requirement this check can read, so the lock is not compared with it'
    if requirement.marker is not None or requirement.url is not None:
        return (f'{where}: `{line}` has a marker or a URL, which this check cannot compare with '
                f'{lock}; write it as a plain pin or a plain range')
    version = locked.get(normalize(requirement.name))
    if version is None:
        return f'{where}: `{line}` is required and absent from {lock}, so the image would not install it'
    if not requirement.specifier.contains(version, prereleases=True):
        return (f'{where}: `{line}` is required, but the image installs {requirement.name}=={version} '
                f'from {lock}: regenerate the lock, or the requirement is not met')
    return None


def check(requirements: pathlib.Path, lock: pathlib.Path) -> list[str]:
    """Every direct requirement met by the version the lock installs.

    An exact pin must be in the lock at the same version. Any other
    requirement (a range, a floor, an exclusion) must be met by the locked
    version. Returns the problems, so the caller decides how loudly to fail.
    An empty list means the lock still speaks for that requirements file.
    """
    text = requirements_text(requirements)
    direct = read_pins(text)
    locked = read_pins(lock.read_text(encoding='utf-8'))

    problems = []
    for name, version in sorted(direct.items()):
        if name not in locked:
            problems.append(
                f'{name}=={version} is pinned in {requirements.name} and '
                f'absent from {lock.name}, so the image would not install it')
        elif locked[name] != version:
            problems.append(
                f'{name} is pinned to {version} in {requirements.name} but '
                f'the image installs {locked[name]} from {lock.name} — '
                f'regenerate the lock, or the bump does not ship')
    for number, line in requirement_lines(text):
        problem = _check_requirement(number, line, requirements.name, lock.name, locked)
        if problem:
            problems.append(problem)
    return problems


def check_hashes(lock: pathlib.Path) -> list[str]:
    """Every pin in the lock carries at least one hash.

    One unhashed line makes `--require-hashes` refuse the whole file at build
    time; this says so at review time instead, with the package's name."""
    return [f'{name}=={version} in {lock.name} has no --hash, so the image '
            f'cannot install the lock with --require-hashes — regenerate it'
            for name, (version, found) in sorted(read_entries(lock.read_text('utf-8')).items())
            if not found]


def check_constraints(lock: pathlib.Path, constraints: pathlib.Path) -> list[str]:
    """The constraints file holds exactly the lock's pins.

    It is generated from the lock; a hand edit or a regeneration that wrote one
    and not the other would let a layer installed on top move a pin the lock
    holds, which is what the constraint exists to prevent."""
    if not constraints.exists():
        return [f'{constraints.name} is missing: the layers installed on top of '
                f'{lock.name} have nothing to be constrained by — regenerate']
    locked = read_pins(lock.read_text('utf-8'))
    pinned = read_pins(constraints.read_text('utf-8'))
    if locked == pinned:
        return []
    differ = sorted(set(locked.items()) ^ set(pinned.items()))
    return [f'{constraints.name} does not hold the pins of {lock.name} '
            f'(first differences: {differ[:3]}) — regenerate']


# --- installed: the venv the gates run in ---------------------------------
#
# scripts/release.sh runs its gates with the checkout's venv, and nothing in it
# installs into that venv. On 2026-12-10 the first `prepare` of v2.64.1 ran on
# cryptography 50.0.2, pyOpenSSL 26.4.0, SQLAlchemy 2.1.8, Authlib 1.9.5 and
# msal 1.39.0, while the locks it was releasing pinned 51.0.1, 26.5.1, 2.1.10,
# 1.9.11 and 1.40.0. It was noticed because three tests failed. A stale package
# that breaks no test lets every gate pass on a set the image does not install.

# Only the type checker reads these two. Outside TYPE_CHECKING they would be evaluated
# when the module loads, and `X | None` fails there on Python 3.9: `make lock` runs
# this file with the python3 on PATH, which can be macOS's own 3.9. Annotations are not
# evaluated (`from __future__ import annotations`), so they can name them.
if TYPE_CHECKING:
    # What an installed distribution is: its version, and the directory an editable
    # install reads its code from (None for any other install).
    Installed = dict[str, tuple[str, pathlib.Path | None]]
    # What a lock pins: name -> (version, the lock that pins it).
    Pinned = dict[str, tuple[str, str]]


def same_version(installed: str, pinned: str) -> bool:
    """Whether two version strings name one release, by PEP 440 when `packaging`
    is there: a wheel may declare 2024.01.0 where the lock writes 2024.1.0."""
    if installed == pinned:
        return True
    try:
        from packaging.version import InvalidVersion, Version
    except ImportError:
        return False
    try:
        return Version(installed) == Version(pinned)
    except InvalidVersion:
        return False


def lock_pins(locks: list[pathlib.Path]) -> tuple[Pinned, list[str]]:
    """`name -> (version, lock)` over several locks, and where two of them disagree.

    One venv holds one version of a package, so two locks that pin it
    differently cannot both be met: that is reported, never settled by order."""
    pinned: Pinned = {}
    conflicts = []
    for lock in locks:
        for name, version in read_pins(lock.read_text(encoding='utf-8')).items():
            held = pinned.setdefault(name, (version, lock.name))
            if held[0] != version:
                conflicts.append(f'{held[1]} pins {name} {held[0]} and {lock.name} pins it {version}: '
                                 f'one venv cannot install both')
    return pinned, conflicts


def editable_path(direct_url: str | None) -> pathlib.Path | None:
    """The directory an editable install reads its code from, from the text of its
    direct_url.json (PEP 610), or None when the install is not editable."""
    try:
        record = json.loads(direct_url or '{}')
    except ValueError:
        return None
    if not isinstance(record, dict) or not isinstance(record.get('dir_info'), dict):
        return None
    url = urllib.parse.urlparse(str(record.get('url', '')))
    if not record['dir_info'].get('editable') or url.scheme != 'file':
        return None
    return pathlib.Path(urllib.request.url2pathname(url.path)).resolve()


def installed_distributions() -> tuple[Installed, list[str]]:
    """What the interpreter running this has installed, and the records it cannot
    tell apart: one name installed twice, or a record with no name.

    The same record seen twice, through a directory that is twice on sys.path
    (under two spellings too, such as lib and its lib64 link), is one install.
    Two records of one name are two installs, and which of them an import finds
    depends on the order of sys.path."""
    from importlib import metadata
    found: Installed = {}
    seen: dict[str, tuple[str, str]] = {}
    problems = []
    for dist in metadata.distributions():
        raw = dist.metadata.get('Name')
        if not raw:
            problems.append(f'a distribution in {dist.locate_file("")} has no name in its metadata')
            continue
        name = normalize(raw)
        record = (dist.version, str(pathlib.Path(str(dist.locate_file(''))).resolve()))
        if seen.setdefault(name, record) != record:
            problems.append(f'{name} is installed twice: {seen[name][0]} in {seen[name][1]} '
                            f'and {record[0]} in {record[1]}')
            continue
        found[name] = (dist.version, editable_path(dist.read_text('direct_url.json')))
    return found, problems


def _pinned_difference(name: str, version: str, lock: str,
                       installed: tuple[str, pathlib.Path | None] | None) -> tuple[str, str] | None:
    if installed is None:
        return 'missing', f'{name} is not installed; {lock} pins {version}'
    if not same_version(installed[0], version):
        return 'version', f'{name} {installed[0]} is installed; {lock} pins {version}'
    if installed[1] is not None:
        return 'stray', f'{name} {version} is installed editable from {installed[1]}; {lock} pins the release'
    return None


def installed_differences(installed: Installed, pinned: Pinned, tools: Pinned,
                          editables: dict[str, pathlib.Path]) -> list[tuple[str, str, str]]:
    """Each way the installed set differs from the locks, as `(kind, name, message)`.

    pinned    every one installed at that version, and not editable
    tools     each one absent, or installed at that version (pip and wheel: a
              venv uv made has neither, and no gate runs them); a name that
              `pinned` also holds is judged by `pinned` (packaging: the test
              lock pins it above the tools' lock, and is installed after it)
    editables the checkout's directories, each installed editable from there

    Anything else installed is a difference too: a package no lock pins is
    importable by every test and loaded by pytest if it is a plugin, and the
    image does not have it. The kinds say how to align: `missing` and `version`
    by installing the locks, `tool` by installing the tools' lock, `stray` by
    uninstalling it, `editable` by installing the directory editable."""
    found = []
    for name, (version, lock) in sorted(pinned.items()):
        difference = _pinned_difference(name, version, lock, installed.get(name))
        if difference:
            found.append((difference[0], name, difference[1]))
    from_the_checkout = set()
    for shown, directory in editables.items():
        names = {name for name, (_, path) in installed.items() if path == directory}
        if not names:
            found.append(('editable', shown, f'nothing is installed editable from {shown}'))
        from_the_checkout |= names
    for name, (version, path) in sorted(installed.items()):
        if name in pinned or name in from_the_checkout:
            continue
        if name in tools and path is None:
            if not same_version(version, tools[name][0]):
                found.append(('tool', name, f'{name} {version} is installed; {tools[name][1]} pins {tools[name][0]}'))
            continue
        where = f' editable from {path}' if path else ''
        found.append(('stray', name, f'{name} {version} is installed{where}, and no lock pins it'))
    return found


def align_commands(differences: list[tuple[str, str, str]], python: str, locks: list[str],
                   tools: list[str], editables: list[str]) -> list[str]:
    """The commands that make the venv match, in the order they must run: the
    tools' lock before the locks, because it pins packaging below the test lock."""
    kinds = {kind for kind, _, _ in differences}
    strays = sorted(name for kind, name, _ in differences if kind == 'stray')
    commands = []
    if strays:
        commands.append(f'uv pip uninstall --python {python} ' + ' '.join(strays))
    if 'tool' in kinds:
        commands.append(f'uv pip install --python {python} --require-hashes '
                        + ' '.join(f'-r {lock}' for lock in tools))
    if kinds & {'tool', 'missing', 'version', 'stray'}:
        commands.append(f'uv pip install --python {python} --require-hashes '
                        + ' '.join(f'-r {lock}' for lock in locks))
    if 'editable' in kinds:
        commands.append(f'uv pip install --python {python} --no-deps --no-build-isolation '
                        + ' '.join(f'-e {directory}' for directory in editables))
    return commands


def _installed(locks: list[str], tools: list[str], editables: list[str]) -> int:
    pinned, conflicts = lock_pins([pathlib.Path(lock) for lock in locks])
    tool_pins, tool_conflicts = lock_pins([pathlib.Path(lock) for lock in tools])
    installed, unreadable = installed_distributions()
    differences = installed_differences(
        installed, pinned, tool_pins, {directory: pathlib.Path(directory).resolve() for directory in editables})
    python = os.path.relpath(sys.executable)
    python = sys.executable if python.startswith('..') else python
    problems = conflicts + tool_conflicts + unreadable + [message for _, _, message in differences]
    if not problems:
        print(f'{python} installs what {", ".join(locks)} pin, and nothing else')
        return 0
    print(f'{python} does not install what {", ".join(locks)} pin:', file=sys.stderr)
    for problem in problems:
        print(f'  {problem}', file=sys.stderr)
    commands = align_commands(differences, python, locks, tools, editables)
    if commands and not (conflicts or tool_conflicts or unreadable):
        print('To align it:', file=sys.stderr)
        for command in commands:
            print(f'  {command}', file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='mode', required=True)

    writer = sub.add_parser('write')
    writer.add_argument('requirements')
    writer.add_argument('resolved', help='what `uv pip compile --generate-hashes` wrote')
    writer.add_argument('lock')
    writer.add_argument('--constraints', action='store_true',
                        help='also write <lock>.constraints, for layers installed on top')

    checker = sub.add_parser('check')
    checker.add_argument('pairs', nargs='+',
                         help='requirements.txt:requirements.lock pairs; a lock with a '
                              '.constraints file beside it is checked against it')

    installed = sub.add_parser('installed')
    installed.add_argument('locks', nargs='+',
                           help='locks whose every pin the interpreter running this installs, at that version')
    installed.add_argument('--tools', action='append', default=[],
                           help='a lock of tools that may be absent, and are at its version when installed')
    installed.add_argument('--editable', action='append', default=[],
                           help="a directory of the checkout that is installed editable from there")

    args = parser.parse_args(argv)

    if args.mode == 'installed':
        return _installed(args.locks, args.tools, args.editable)

    if args.mode == 'write':
        requirements = pathlib.Path(args.requirements)
        lock = pathlib.Path(args.lock)
        entries = read_entries(pathlib.Path(args.resolved).read_text('utf-8'))
        resolved = {name: version for name, (version, _) in entries.items()}
        direct = read_pins(requirements_text(requirements))
        missing = sorted(set(direct) - set(resolved))
        if missing:
            print(f'::error::the resolution is missing pinned packages: {missing}', file=sys.stderr)
            return 1
        unhashed = sorted(name for name, (_, found) in entries.items() if not found)
        if unhashed:
            print(f'::error::the resolution has no hashes for {unhashed[:5]}: '
                  f'run uv pip compile with --generate-hashes', file=sys.stderr)
            return 1
        hashes = {name: found for name, (_, found) in entries.items()}
        lock.write_text(render(resolved, requirements.name, direct, hashes,
                               constraints=constraints_path(lock).name if args.constraints
                               else 'nothing: nothing is installed on top of it'),
                        encoding='utf-8')
        print(f'wrote {lock}')
        if args.constraints:
            constraints_path(lock).write_text(render_constraints(resolved, lock.name), encoding='utf-8')
            print(f'wrote {constraints_path(lock)}')
        return 0

    failed = False
    for pair in args.pairs:
        requirements, _, lock = pair.partition(':')
        lock_path = pathlib.Path(lock)
        problems = check(pathlib.Path(requirements), lock_path) + check_hashes(lock_path)
        if constraints_path(lock_path).exists():
            problems += check_constraints(lock_path, constraints_path(lock_path))
        for problem in problems:
            print(f'::error::{problem}', file=sys.stderr)
        failed = failed or bool(problems)
        if not problems:
            print(f'{lock} agrees with {requirements}')
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
