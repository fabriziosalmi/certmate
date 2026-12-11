#!/usr/bin/env python3
"""Advisories a dependency publishes only in its own GitHub repository.

`scripts/check_resolved_advisories.py` asks OSV about the packages installed in
the image, and Dependabot reads GitHub's advisory database. Neither sees an
advisory that a project publishes in its own repository and that has not
reached the database. Three were found in v2.64.0 by reading changelogs
(#1668): SQLAlchemy GHSA-r8f3-r58r-x62g and Authlib GHSA-j9px-qhmf-w8c3 and
GHSA-2c3j-qwxw-7hg9. Measured on 2026-12-10, the database and OSV answered 404
for each, and the repositories listed them. Read by this module on 2026-12-11,
v2.64.0 had shipped with 21 open and v2.64.1 with 15, each published before
its release.

This module reads `GET /repos/{owner}/{repo}/security-advisories` for the
repository each installed package names in its metadata, and returns the
records that affect the installed version, in the shape `query_osv` returns,
so the two sources collapse by alias.

A record's fields are typed by hand in each project, and measured on
2026-12-11 they say the same thing in many ways: a range of `>= 0.13, <= 1.9.11`
with 1.9.11 as the patched version (Authlib, whose text says 1.9.0 to 1.9.10),
ranges left open above the fix (`>= 44.0.0`, patched 50.0.0: pyca), a list of
versions written as a range (`1.6.5, 1.6.6`), two branches in one field
(`<= 1.7.0,<=1.6.11`, patched `1.6.12,1.7.1`), `>=49.0.0` or `3.3.2+` as a
patched version, `pypi`, `python` or nothing as the ecosystem, a package
published in another project's repository (cloudflare-python publishes one
about certifi), a misspelt package (`pyssn1` in pyasn1's repository). So a
record is read this way, and fails closed where it cannot be read:

1. An entry counts when its ecosystem is pip, pypi, python or empty. It is
   about the package it names when that package ships, whichever repository
   published it; otherwise, named or not, about every package that names the
   repository. A record with no entry is about those packages, and affects
   them.
2. The installed version is not affected when it is at or above every patched
   version: the patched version wins over a range left open above it, or
   ending on the patched version itself. Except when every patched version is
   below the range's lowest bound (a fix for an older line), or when the range
   names, with an upper bound above the patched version, versions up to past
   the installed one: then the range is believed.
3. Nor when a patched version on the installed version's major.minor line is
   at or below it: `1.6.12,1.7.1` fixes 1.6.13 and not 1.7.0.
4. Otherwise the range decides, read in its widest sense: `;` separates
   alternatives, bounds on the same side are alternatives, a lower and an
   upper bound make an interval, bare versions are a list. A range that cannot
   be read counts as affected.

What this does not see: a package whose metadata names the wrong repository
(the repository is the package's own claim), and a record whose patched list
leaves out a line that is still affected while its range cannot be read.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import TYPE_CHECKING

from packaging.version import InvalidVersion, Version

if TYPE_CHECKING:
    from collections.abc import Callable

    Row = tuple[str, str, str, frozenset[str]]
    Getter = Callable[[str], object]

GITHUB_API = "https://api.github.com/repos/"
TIMEOUT_SECONDS = 60
# GITHUB_TOKEN allows 1,000 requests an hour per repository (GitHub's REST
# documentation) and a run makes about 104, one per repository. The image
# workflow started 17 runs in its busiest hour (2026-11-18), so the limit can be
# spent. When GitHub says when to ask again, the check waits, at most this long
# and this many times a request: a busy hour makes a slow check, not a red one.
MAX_WAIT_SECONDS = 65 * 60
WAITS = 3
PAGE = 100
# Authlib has 33 advisories, pyca/cryptography 19 (2026-12-11). Twenty pages is
# 2,000: past that, an answer that never ends is refused, not followed.
MAX_PAGES = 20

GITHUB_REPOSITORY = re.compile(
    r"https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", re.I)
# Paths of github.com that are not repositories. Ten packages in the v2.64.1
# image name github.com/sponsors/<someone> next to their repository.
NOT_A_REPOSITORY = {"sponsors", "orgs", "apps", "marketplace", "features",
                    "topics", "settings", "users", "enterprises", "about"}

# A package whose metadata names no GitHub repository, and the repository that
# publishes its advisories. protobuf names only developers.google.com.
REPOSITORY = {"protobuf": "protocolbuffers/protobuf"}

# A package whose metadata names no GitHub repository, and where it lives
# instead. Its repository advisories, if it has any, are not read here; OSV
# still is. A package that is in neither table fails the check, so a new one
# is a decision, not a silence.
ELSEWHERE = {
    "aniso8601": "Codeberg (codeberg.org/nielsenb-jf/aniso8601), which has no advisory API",
    "beautifulsoup4": "crummy.com and Launchpad, which have no advisory API",
    "requests-file": "Codeberg (codeberg.org/dashea/requests-file), which has no advisory API",
}

GHSA_ID = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$")
CVE_ID = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
PIP_ECOSYSTEMS = {"pip", "pypi", "python", ""}
BOUND = re.compile(r"^(<=|>=|==|=|<|>)?\s*[vV]?([0-9][^\s,]*)$")


def normalize(name: str) -> str:
    """PEP 503, so `PyYAML` and `pyyaml`, `zope.interface` and `zope-interface` match."""
    return re.sub(r"[-_.]+", "-", name).lower()


# --- which repository ------------------------------------------------------

def named_repositories(urls: list[str]) -> list[str]:
    """The `owner/repo` of every GitHub repository among a package's URLs, in order."""
    found: list[str] = []
    for url in urls:
        for owner, repo in GITHUB_REPOSITORY.findall(url or ""):
            repo = re.sub(r"\.git$", "", repo)
            if owner.lower() in NOT_A_REPOSITORY or {owner, repo} & {".", ".."}:
                continue
            slug = f"{owner}/{repo}".lower()
            if slug not in found:
                found.append(slug)
    return found


def repositories(distributions: list[dict]) -> tuple[dict[str, set[str]], dict[str, str], list[str]]:
    """`repository -> package names`, the packages read elsewhere with why, and the problems.

    A package that names more than one repository is read in each of them
    (rpds-py names crate-py/rpds and orium/rpds): an entry in another ecosystem
    is not applied to it, so reading one too many costs a request."""
    by_repository: dict[str, set[str]] = {}
    elsewhere: dict[str, str] = {}
    problems = []
    for distribution in distributions:
        name = normalize(distribution["name"])
        named = named_repositories(distribution.get("urls") or [])
        if name in ELSEWHERE and (named or name in REPOSITORY):
            problems.append(f"{name} names {named or REPOSITORY[name]} now: remove it from ELSEWHERE")
            continue
        if name in REPOSITORY and named:
            problems.append(f"{name} names {named} now: remove it from REPOSITORY")
            continue
        if name in REPOSITORY:
            named = [REPOSITORY[name]]
        if name in ELSEWHERE:
            elsewhere[name] = ELSEWHERE[name]
            continue
        if not named:
            problems.append(f"{name} names no GitHub repository: name the one that publishes its "
                            f"advisories in REPOSITORY, or say where it lives in ELSEWHERE")
            continue
        for slug in named:
            by_repository.setdefault(slug, set()).add(name)
    return by_repository, elsewhere, problems


# --- reading a record --------------------------------------------------------

def _version(text: str) -> Version | None:
    text = text.strip()
    text = re.sub(r"^(>=|==|=)\s*", "", text)
    text = re.sub(r"^[vV]", "", text).rstrip("+").strip()
    try:
        return Version(text)
    except InvalidVersion:
        return None


def patched_versions(text: str | None) -> list[Version] | None:
    """The versions a record says are fixed; [] for none, None when one cannot be read."""
    versions = []
    for piece in (text or "").split(","):
        if not piece.strip():
            continue
        version = _version(piece)
        if version is None:
            return None
        versions.append(version)
    return versions


def _group(text: str) -> tuple[list, list, list] | None:
    """`(lower, upper, exact)` of one `,`-separated group of bounds, or None."""
    lower, upper, exact = [], [], []
    for piece in (piece.strip() for piece in text.split(",")):
        if not piece:
            continue
        match = BOUND.match(piece)
        if not match:
            return None
        try:
            version = Version(match.group(2))
        except InvalidVersion:
            return None
        operator = match.group(1) or "=="
        if operator in ("<", "<="):
            upper.append((operator, version))
        elif operator in (">", ">="):
            lower.append((operator, version))
        else:
            exact.append(version)
    return (lower, upper, exact) if lower or upper or exact else None


def vulnerable_range(text: str | None) -> list[tuple[list, list, list]] | None:
    """The groups of a range, `;`-separated, each `(lower, upper, exact)`; None when one
    cannot be read. lower and upper hold `(operator, Version)`, exact holds Versions."""
    groups = []
    for part in (text or "").split(";"):
        group = _group(part)
        if group is None:
            return None
        groups.append(group)
    return groups


def _satisfies(version: Version, operator: str, bound: Version) -> bool:
    return {"<": version < bound, "<=": version <= bound,
            ">": version > bound, ">=": version >= bound}[operator]


def _in_group(version: Version, group: tuple[list, list, list]) -> bool:
    lower, upper, exact = group
    if version in exact:
        return True
    if not (lower or upper):
        return False
    return ((not lower or any(_satisfies(version, op, bound) for op, bound in lower))
            and (not upper or any(_satisfies(version, op, bound) for op, bound in upper)))


def in_range(version: Version, groups: list[tuple[list, list, list]]) -> bool:
    return any(_in_group(version, group) for group in groups)


def _patched_line_is_older(groups: list[tuple[list, list, list]], top: Version) -> bool:
    """Every group starts above the highest patched version: the fix is for an older line."""
    return all(group[0] and top < min(bound for _, bound in group[0]) for group in groups)


def _range_names_versions_above(groups: list[tuple[list, list, list]], top: Version, version: Version) -> bool:
    """A group that holds the version ends above the highest patched version: the range says
    in so many words that versions past the fix are affected, and that is believed."""
    return any(_in_group(version, group) and any(bound > top for _, bound in group[1]) for group in groups)


def _package(vulnerability: dict) -> tuple[str, str]:
    """`(ecosystem, normalized name)` of an entry, each '' when it says nothing."""
    package = vulnerability.get("package")
    if not isinstance(package, dict):
        return "", ""
    return (str(package.get("ecosystem") or "").strip().lower(),
            normalize(str(package.get("name") or "").strip()))


def subjects(vulnerability: dict, own: set[str], shipped: set[str]) -> list[str]:
    """The shipped packages an entry is about: the one it names, wherever the record was
    published; otherwise every package that names the record's repository (`own`), since
    a name nothing ships may be a misspelling of one that does."""
    _, named = _package(vulnerability)
    return [named] if named in shipped else sorted(own)


def verdict(vulnerability: dict, installed: str) -> tuple[bool, str] | None:
    """Whether a record's vulnerability entry affects the installed version, and why;
    None when the entry is about another ecosystem."""
    if _package(vulnerability)[0] not in PIP_ECOSYSTEMS:
        return None
    version = _version(installed)
    if version is None:
        return True, f"the installed version {installed!r} cannot be read"
    written = vulnerability.get("vulnerable_version_range")
    patched = patched_versions(vulnerability.get("patched_versions"))
    groups = vulnerable_range(written)
    if patched:
        top = max(patched)
        if version >= top and (groups is None or not (
                _patched_line_is_older(groups, top) or _range_names_versions_above(groups, top, version))):
            return False, f"{installed} is at or above every patched version ({', '.join(map(str, patched))})"
        if version < top and any(p.release[:2] == version.release[:2] and p <= version for p in patched):
            return False, f"{installed} is at or above the patched version on its line"
    if groups is None:
        return True, f"its range {written!r} cannot be read, and no patched version covers {installed}"
    if in_range(version, groups):
        return True, f"{installed} is in {written!r} (patched: {vulnerability.get('patched_versions')!r})"
    return False, f"{installed} is outside {written!r}"


# --- reading a repository ----------------------------------------------------

def _get(url: str) -> object:
    if not url.startswith(GITHUB_API):
        raise SystemExit(f"refusing to read {url!r}: not under {GITHUB_API}")
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
               "User-Agent": "certmate-resolved-advisory-check"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)  # noqa: S310 - under GITHUB_API, checked above
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310 - the same request
        return json.loads(response.read().decode("utf-8"))


def _wait_for(error: urllib.error.HTTPError, now: Callable[[], float]) -> float | None:
    """Seconds GitHub asks to wait before the next request, or None when it does not:
    `retry-after` for a secondary limit, the reset time for a spent primary one."""
    headers = error.headers or {}
    if error.code not in (403, 429):
        return None
    retry_after = str(headers.get("retry-after") or "").strip()
    if retry_after.isdigit():
        return float(retry_after)
    reset = str(headers.get("x-ratelimit-reset") or "").strip()
    if headers.get("x-ratelimit-remaining") == "0" and reset.isdigit():
        return max(0.0, int(reset) - now()) + 1
    return None


def _ask(slug: str, url: str, get: Getter, sleep: Callable[[float], None], now: Callable[[], float]) -> object:
    """GitHub's answer for one page, waiting when GitHub says to and never past MAX_WAIT_SECONDS."""
    for waited in range(WAITS + 1):
        try:
            return get(url)
        except urllib.error.HTTPError as error:
            wait = _wait_for(error, now)
            if wait is None or wait > MAX_WAIT_SECONDS or waited == WAITS:
                spent = " The rate limit is spent." if (error.headers or {}).get("x-ratelimit-remaining") == "0" else ""
                raise SystemExit(f"{slug}: GitHub answered {error.code} for its advisories ({error.reason}).{spent} "
                                 f"A shipped package names this repository; failing rather than reporting "
                                 f"advisories nobody read") from None
            print(f"{slug}: GitHub answered {error.code} and asks to wait; asking again in {int(wait)} s",
                  flush=True)
            sleep(wait)
        except (OSError, ValueError) as error:
            raise SystemExit(f"{slug}: no readable answer from GitHub ({error}); failing rather than "
                             f"reporting a clean scan nobody performed") from None
    raise AssertionError("unreachable: the last wait raises")


def published_advisories(slug: str, get: Getter = _get, sleep: Callable[[float], None] = time.sleep,
                         now: Callable[[], float] = time.time) -> list[dict]:
    """Every published advisory of a repository, all pages."""
    owner, repo = (urllib.parse.quote(part, safe="") for part in slug.split("/"))
    found: list[dict] = []
    for page in range(1, MAX_PAGES + 1):
        url = f"{GITHUB_API}{owner}/{repo}/security-advisories?state=published&per_page={PAGE}&page={page}"
        answer = _ask(slug, url, get, sleep, now)
        if not isinstance(answer, list) or not all(isinstance(item, dict) for item in answer):
            raise SystemExit(f"{slug}: GitHub's answer is not a list of advisories")
        found.extend(answer)
        if len(answer) < PAGE:
            return found
    raise SystemExit(f"{slug}: more than {MAX_PAGES * PAGE} advisories; refusing to read on")


def _ids(advisory: dict, slug: str) -> frozenset[str]:
    ghsa = advisory.get("ghsa_id")
    cve = advisory.get("cve_id")
    if not isinstance(ghsa, str) or not GHSA_ID.match(ghsa):
        raise SystemExit(f"{slug}: an advisory id this check will not report: {ghsa!r}")
    if cve is not None and (not isinstance(cve, str) or not CVE_ID.match(cve)):
        raise SystemExit(f"{slug}: {ghsa} carries a CVE id this check will not report: {cve!r}")
    return frozenset({ghsa, cve} - {None})


def affected(advisory: dict, slug: str, own: set[str], versions: dict[str, str]) -> dict[str, str]:
    """`package -> why` for every shipped package a record affects."""
    entries = advisory.get("vulnerabilities")
    if not entries:
        return dict.fromkeys(own, "the record names no package and no version")
    if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
        raise SystemExit(f"{slug}: {advisory['ghsa_id']} lists its vulnerabilities in a shape "
                         f"this check cannot read")
    found: dict[str, str] = {}
    for entry in entries:
        for name in subjects(entry, own, set(versions)):
            result = verdict(entry, versions[name])
            if result and result[0]:
                found.setdefault(name, result[1])
    return found


def query_repositories(distributions: list[dict], get: Getter = _get) -> tuple[list[Row], dict]:
    """The records that affect an installed version, as `(name, version, ghsa, ids)` rows,
    and what was read: repositories, records, the packages read elsewhere, and why each
    row is there."""
    by_repository, elsewhere, problems = repositories(distributions)
    if problems:
        raise SystemExit("the repository of a shipped package is not settled:\n  " + "\n  ".join(problems))
    versions = {normalize(d["name"]): d["version"] for d in distributions}
    rows: list[Row] = []
    why: list[str] = []
    records = 0
    for slug in sorted(by_repository):
        for advisory in published_advisories(slug, get):
            if advisory.get("state") not in (None, "published") or advisory.get("withdrawn_at"):
                continue
            records += 1
            ids = _ids(advisory, slug)
            for name, reason in sorted(affected(advisory, slug, by_repository[slug], versions).items()):
                rows.append((name, versions[name], advisory["ghsa_id"], ids))
                why.append(f"{advisory['ghsa_id']} ({slug}) affects {name}: {reason}")
    return rows, {"repositories": len(by_repository), "records": records, "elsewhere": elsewhere,
                  "affected": why}
