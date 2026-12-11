"""Single-source-of-truth guard: every user-facing copy of the version number
must agree with modules.__version__. A drift here means a release bumped one
and forgot the others.

The rule these tests encode: a version string that has to be *remembered* is a
version string that goes stale. Everything listed here is bumped by
scripts/release.sh, and these tests are what turn a forgotten bump into a red
CI run instead of a release that quietly misinforms people about what they are
running."""
import json
import pathlib
import re

import pytest

from modules import __version__


pytestmark = [pytest.mark.unit]

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

# Globbed, not enumerated: a translation added later is covered the day it
# lands, without anyone remembering to extend this list. Both v2.24.0 and
# v2.24.1 shipped with these pages stale (#483, and again in #487) precisely
# because they were only ever fixed by hand.
# README.md, not index.md. `docs/index.md` had the version stamp only because
# of its filename: it was the client-certificate launch write-up, never an
# index. The index is README.md — which is what GitHub renders when you browse
# to `docs/`, and is now what scripts/release.sh stamps.
DOCS_LANDING_PAGES = sorted(REPO_ROOT.glob("docs/README.md")) + sorted(
    REPO_ROOT.glob("docs/*/README.md")
)

# Matches the localised "current version" line in any language:
#   **Current Version**: 2.24.1
#   **Version actuelle** : 2.24.1
#   **Versione corrente**: 2.24.1
DOCS_VERSION_LINE = re.compile(
    r"^\*\*[^*]+\*\*\s*:?[ \t]*([0-9]+\.[0-9]+\.[0-9]+)[ \t]*$", re.M
)


def test_package_json_matches_module_version():
    pkg = json.loads((REPO_ROOT / "package.json").read_text(encoding="utf-8"))
    assert pkg["version"] == __version__, (
        f"package.json version {pkg['version']!r} != modules.__version__ "
        f"{__version__!r} - bump both (or neither) in the same release commit."
    )


def test_package_lock_matches_module_version():
    """npm rewrites these two fields from package.json on any install.

    Left stale they are a permanent source of noisy lockfile diffs, and they
    misreport which release the frontend bundle belongs to. This drifted to
    two releases behind (2.23.0 while package.json said 2.24.2) before anyone
    noticed — the same failure as the docs landing pages: a copy of the
    version that the release script did not own.
    """
    lock = json.loads((REPO_ROOT / "package-lock.json").read_text(encoding="utf-8"))
    found = {
        "version": lock.get("version"),
        'packages[""].version': lock.get("packages", {}).get("", {}).get("version"),
    }
    for where, value in found.items():
        assert value == __version__, (
            f"package-lock.json {where} is {value!r} but modules.__version__ is "
            f"{__version__!r}. scripts/release.sh bumps this file."
        )


def test_dockerhub_readme_health_example_matches_module_version():
    """The example an operator compares their own /health output against.

    It is bumped by scripts/release.sh, not by hand — this test is what makes
    a forgotten bump fail rather than quietly misinform someone about which
    version they are running.
    """
    text = (REPO_ROOT / "README.dockerhub.md").read_text(encoding="utf-8")
    versions = re.findall(r'"version": "([0-9]+\.[0-9]+\.[0-9]+)"', text)
    assert versions, "no version example found in README.dockerhub.md"
    for found in versions:
        assert found == __version__, (
            f"README.dockerhub.md shows version {found!r} but "
            f"modules.__version__ is {__version__!r}."
        )


def test_there_are_docs_landing_pages_to_check():
    """Guard the guard: an empty glob would make the test below vacuously pass."""
    assert len(DOCS_LANDING_PAGES) >= 5, (
        f"expected a docs/README.md per language, found {len(DOCS_LANDING_PAGES)} "
        f"- has the layout moved again?"
    )


@pytest.mark.parametrize(
    "path", DOCS_LANDING_PAGES, ids=lambda p: str(p.relative_to(REPO_ROOT))
)
def test_docs_landing_page_version_matches_module_version(path):
    """The "Current Version" line on every docs landing page, in every language."""
    found = DOCS_VERSION_LINE.findall(path.read_text(encoding="utf-8"))
    rel = path.relative_to(REPO_ROOT)
    assert found, (
        f"{rel} has no '**Current Version**: X.Y.Z' line. If the line was "
        f"renamed or removed, update DOCS_VERSION_LINE - do not delete this "
        f"test, or the page can drift unnoticed."
    )
    for version in found:
        assert version == __version__, (
            f"{rel} advertises version {version!r} but modules.__version__ is "
            f"{__version__!r}. scripts/release.sh bumps this file; if you are "
            f"seeing this outside a release, it was edited by hand."
        )


def test_release_notes_document_the_current_version():
    """No version may ship without a section describing it.

    scripts/release.sh refuses to prepare a release whose notes are missing,
    but that check only runs on the machine cutting the release. This makes the
    same rule hold in CI, for any path that reaches main.
    """
    notes = REPO_ROOT / "docs" / "releases" / f"v{__version__}.md"
    assert notes.exists(), (
        f"docs/releases/v{__version__}.md does not exist. Every released "
        f"version owns a file there; scripts/release.sh reads it as the GitHub "
        f"release body, and RELEASE_NOTES.md is generated from that directory "
        f"by scripts/build_release_index.py."
    )
    # The title after the version is part of the contract, not tidiness. It is
    # what the index shows and what the release is called, and a heading with
    # nothing after the number produces a release named after a number.
    first = notes.read_text(encoding="utf-8").lstrip().split("\n", 1)[0]
    assert re.match(rf"^## v{re.escape(__version__)} \S", first), (
        f"docs/releases/v{__version__}.md must start with "
        f"'## v{__version__} <title>'; it starts with {first!r}."
    )


def test_release_script_ignores_client_tags_when_finding_the_last_release():
    """The real-cert gate must be measured from the last RELEASE, not any tag.

    The clients publish from their own `clients-v*` tags, so one of those is
    routinely the newest tag on main. A bare `git describe --tags` resolves to
    it, the sensitive-path diff is then computed from the wrong point, and a
    release that DID touch the issuance pipeline is reported as "no
    issuance-pipeline change" — which lets --skip-real-cert bypass a gate the
    script itself calls MANDATORY.

    Caught while cutting v2.25.0: the diff from `clients-v0.1.3` was
    RELEASE_NOTES.md alone, while the diff from `v2.24.2` contained
    modules/api/resources.py.
    """
    script = (REPO_ROOT / "scripts" / "release.sh").read_text(encoding="utf-8")
    describe_lines = [
        line for line in script.splitlines()
        if "describe --tags" in line and not line.strip().startswith("#")
    ]
    assert describe_lines, "release.sh no longer resolves a last tag - has it moved?"
    for line in describe_lines:
        assert "--match 'v*'" in line, (
            "release.sh resolves the last tag without --match 'v*', so a "
            "clients-v* tag can be mistaken for the last release and disarm "
            f"the mandatory real-cert gate: {line.strip()}"
        )


def test_security_policy_names_the_current_minor_line():
    """SECURITY.md is what a researcher reads before reporting.

    It said `2.25.x`... no: it said `2.21.x` while 2.25.0 was the release,
    four minor lines stale. Someone reading that concludes the version they
    are running is out of scope, or that nobody is home. It names the MINOR
    line, so it only moves on a x.y.0 — but it moves without being remembered.
    """
    major, minor, _ = __version__.split(".")
    text = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")

    supported = set(re.findall(r"`(\d+\.\d+)\.x`", text))
    assert supported == {f"{major}.{minor}"}, (
        f"SECURITY.md declares support for {sorted(supported)} but the current "
        f"release is {__version__}. scripts/release.sh bumps this file."
    )
    retired = set(re.findall(r"`< (\d+\.\d+)`", text))
    assert retired == {f"{major}.{minor}"}, (
        f"SECURITY.md retires everything below {sorted(retired)}, which does "
        f"not match the supported line {major}.{minor}.x"
    )


def test_the_citation_names_the_current_release():
    """CITATION.cff is what GitHub's "Cite this repository" link reads. A
    citation that names the previous release points a reader at code that is
    not the code they ran. scripts/release.sh bumps it."""
    import datetime

    import yaml

    cff = yaml.safe_load((REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8"))
    assert cff["version"] == __version__, (
        f"CITATION.cff cites version {cff['version']!r} but modules.__version__ "
        f"is {__version__!r}. scripts/release.sh bumps this file."
    )
    released = datetime.date.fromisoformat(str(cff["date-released"]))
    assert released <= datetime.datetime.now(datetime.UTC).date(), (
        f"CITATION.cff says {__version__} was released on {released}, a day "
        "that has not come yet."
    )
    licence = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8").splitlines()[0]
    assert (cff["license"], licence) == ("MIT", "MIT License"), (cff["license"], licence)


def test_the_release_moves_the_citation_and_commits_it(tmp_path):
    """Run the bump block of scripts/release.sh, as `prepare` runs it, on a copy
    of the files it edits, and read what it did to CITATION.cff: the version and
    the release day move, and no other line does."""
    import datetime
    import subprocess
    import sys

    script = (REPO_ROOT / "scripts" / "release.sh").read_text(encoding="utf-8")
    block = re.search(r'"\$PY" - "\$version" <<\'PY\'\n(.*?)\nPY\n', script, re.S)
    assert block, "scripts/release.sh no longer has its version bump block"
    edited = ["modules/__init__.py", "package.json", "package-lock.json",
              "README.dockerhub.md", "SECURITY.md", "deploy/docker-compose.yml",
              "charts/certmate/Chart.yaml", "CITATION.cff",
              *(str(page.relative_to(REPO_ROOT)) for page in DOCS_LANDING_PAGES)]
    for name in edited:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes((REPO_ROOT / name).read_bytes())

    done = subprocess.run([sys.executable, "-", "9.8.7"], input=block.group(1),
                          cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr

    today = datetime.datetime.now(datetime.UTC).date().isoformat()
    before = (REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8").splitlines()
    expected = ['version: "9.8.7"' if line.startswith("version:")
                else f'date-released: "{today}"' if line.startswith("date-released:")
                else line for line in before]
    assert (tmp_path / "CITATION.cff").read_text(encoding="utf-8").splitlines() == expected

    git_add = next(line for line in script.splitlines()
                   if line.strip().startswith("git add ") and "modules/__init__.py" in line)
    assert "CITATION.cff" in git_add.split(), "the release commit leaves CITATION.cff out"


# The clients version independently of the app (their own `clients-v*` tags and
# their own PyPI packages), so they are NOT compared to modules.__version__ —
# only to themselves.
CLIENT_PACKAGES = [
    ("certmate-cli", "certmate_cli"),
    ("certmate-sdk", "certmate"),
]

PYPROJECT_VERSION = re.compile(r'^version\s*=\s*"([^"]+)"', re.M)
DUNDER_VERSION = re.compile(r'^__version__\s*=\s*"([^"]+)"', re.M)


@pytest.mark.parametrize("dist,module", CLIENT_PACKAGES)
def test_client_dunder_version_matches_its_pyproject(dist, module):
    """A published wheel must report the version it was published as.

    This is the same drift class the rest of this file guards, in the one
    place it was not being guarded: both clients went to PyPI as 0.1.3 while
    their `__version__` still said 0.1.2, so every bug report quoting
    `certmate.__version__` named the wrong release. The build reads the
    version from pyproject.toml, so nothing failed — it just lied.
    """
    root = REPO_ROOT / "clients" / dist
    declared = PYPROJECT_VERSION.search(
        (root / "pyproject.toml").read_text(encoding="utf-8"))
    dunder = DUNDER_VERSION.search(
        (root / module / "__init__.py").read_text(encoding="utf-8"))
    assert declared, f"{dist}: no version in pyproject.toml"
    assert dunder, f"{dist}: no __version__ in {module}/__init__.py"
    assert declared.group(1) == dunder.group(1), (
        f"{dist}: pyproject.toml says {declared.group(1)!r} but "
        f"{module}/__init__.py says {dunder.group(1)!r} — bump both in the "
        f"same commit, they are what the wheel and the runtime each report."
    )


SDK_FLOOR = re.compile(r'"certmate-sdk>=([^"]+)"')


def test_the_cli_requires_the_sdk_it_is_written_against():
    """The CLI's SDK floor must not be older than the SDK in this tree.

    They release as a pair: publish-clients.yml refuses a tag unless both
    packages carry that exact version. The CLI is written against the SDK
    beside it, so a floor below that version lets pip resolve an SDK without
    the methods the CLI calls, and the failure is an AttributeError at
    runtime, in a released wheel, on someone else's machine.

    The pyproject comment already said "the SDK floor tracks the CLI release".
    Nothing enforced it, and it had drifted: the floor sat at 0.1.3 while both
    packages were 0.1.4, and 0.1.5 added Certificate.has_expired(), which the
    CLI now calls on every `cert ls`.
    """
    cli = (REPO_ROOT / "clients" / "certmate-cli" / "pyproject.toml").read_text(encoding="utf-8")
    sdk = (REPO_ROOT / "clients" / "certmate-sdk" / "pyproject.toml").read_text(encoding="utf-8")
    floor = SDK_FLOOR.search(cli)
    sdk_version = PYPROJECT_VERSION.search(sdk)
    assert floor, "certmate-cli no longer declares a certmate-sdk floor at all"
    assert sdk_version, "certmate-sdk has no version in pyproject.toml"

    def parts(text):
        return tuple(int(piece) for piece in text.split("."))

    assert parts(floor.group(1)) >= parts(sdk_version.group(1)), (
        f"certmate-cli requires certmate-sdk>={floor.group(1)} while the SDK "
        f"in this tree is {sdk_version.group(1)}. pip is free to install the "
        f"older one, which does not have what the CLI calls."
    )


def test_both_clients_ship_the_same_version():
    """The CLI depends on the SDK and they are released from one `clients-v*`
    tag, so a split version means the tag names only half of what it built."""
    versions = {}
    for dist, _ in CLIENT_PACKAGES:
        pyproject = REPO_ROOT / "clients" / dist / "pyproject.toml"
        found = PYPROJECT_VERSION.search(pyproject.read_text(encoding="utf-8"))
        # Asserted rather than dereferenced: a client moving to
        # `dynamic = ["version"]` should fail with a sentence explaining what
        # happened, not an AttributeError on `.group`.
        assert found, (
            f"{dist}/pyproject.toml has no inline `version = \"...\"` line. If "
            f"it moved to a dynamic version, this guard needs to read the "
            f"version the same way the build does."
        )
        versions[dist] = found.group(1)
    assert len(set(versions.values())) == 1, (
        f"clients disagree on their version: {versions} — they publish from a "
        f"single clients-v* tag, so one tag cannot name two versions."
    )
