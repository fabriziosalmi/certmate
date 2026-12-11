"""`scripts/release.sh prepare` refuses a venv that does not install what the locks pin.

The gates run with the checkout's `.venv`, and nothing in `prepare` installs into it.
On 2026-12-10 the first `prepare` of v2.64.1 ran on cryptography 50.0.2, pyOpenSSL
26.4.0, SQLAlchemy 2.1.8, Authlib 1.9.5 and msal 1.39.0, while the locks it was
releasing pinned 51.0.1, 26.5.1, 2.1.10, 1.9.11 and 1.40.0. Three failed tests showed
it. A stale package that fails no test would have let every gate pass on a set of
packages the image does not install.

`scripts/lockfile.py installed` compares the interpreter running it with the locks,
and `prepare` asks it before anything else. These tests hold the comparison, the
command line around it, its place in `prepare`, and the list of locks it names, which
must stay the list `make install-dev` installs.
"""
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

import pytest

pytestmark = [pytest.mark.unit]

REPO = pathlib.Path(__file__).resolve().parent.parent
RELEASE_SH = REPO / "scripts" / "release.sh"
LOCKFILE_PY = REPO / "scripts" / "lockfile.py"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lockfile = _load("lockfile")

SDK = pathlib.Path("/checkout/clients/certmate-sdk")
CLI = pathlib.Path("/checkout/clients/certmate-cli")
EDITABLES = {"clients/certmate-sdk": SDK, "clients/certmate-cli": CLI}
PINNED = {
    "cryptography": ("51.0.1", "requirements.lock"),
    "packaging": ("26.4", "requirements-test.lock"),
    "stevedore": ("5.10.0", "requirements-lint.lock"),
}
TOOLS = {
    "packaging": ("26.3", "requirements-build.lock"),
    "pip": ("26.3", "requirements-build.lock"),
    "wheel": ("0.48.0", "requirements-build.lock"),
}


def _venv(**changes):
    """An installed set that matches PINNED, TOOLS (without wheel) and EDITABLES, then the changes.
    A change of None uninstalls the package."""
    installed = {name: (version, None) for name, (version, _) in PINNED.items()}
    installed["pip"] = ("26.3", None)
    installed["certmate-sdk"] = ("0.1.7", SDK)
    installed["certmate-cli"] = ("0.1.7", CLI)
    for name, value in changes.items():
        name = name.replace("_", "-")
        if value is None:
            installed.pop(name)
        else:
            installed[name] = value
    return installed


def _differences(installed):
    return lockfile.installed_differences(installed, PINNED, TOOLS, EDITABLES)


# --- the comparison -----------------------------------------------------------------

def test_a_venv_that_installs_the_locks_has_no_difference():
    assert _differences(_venv()) == []


def test_the_cryptography_the_first_v2_64_1_prepare_ran_on_is_named():
    assert _differences(_venv(cryptography=("50.0.2", None))) == [
        ("version", "cryptography", "cryptography 50.0.2 is installed; requirements.lock pins 51.0.1")]


def test_one_release_written_two_ways_is_one_version_and_a_local_build_is_another():
    # A wheel may declare 2024.01.0 where the lock writes the normalised 2024.1.0.
    pinned = {"tzdata": ("2024.1.0", "requirements.lock")}

    assert lockfile.installed_differences({"tzdata": ("2024.01.0", None)}, pinned, {}, {}) == []
    assert lockfile.installed_differences({"tzdata": ("2024.1.0+cpu", None)}, pinned, {}, {}) == [
        ("version", "tzdata", "tzdata 2024.1.0+cpu is installed; requirements.lock pins 2024.1.0")]


def test_a_pinned_package_that_is_not_installed_is_named():
    assert _differences(_venv(stevedore=None)) == [
        ("missing", "stevedore", "stevedore is not installed; requirements-lint.lock pins 5.10.0")]


def test_a_package_no_lock_pins_is_named():
    # pyee: Playwright 1.65.3 no longer requires it, and the checkout's venv still held it.
    # A pytest plugin left the same way would be loaded into every test run.
    assert _differences(_venv(pyee=("14.0.0", None))) == [
        ("stray", "pyee", "pyee 14.0.0 is installed, and no lock pins it")]


def test_a_tool_may_be_absent_and_is_at_its_version_when_installed():
    assert _differences(_venv(pip=None)) == []
    assert _differences(_venv(wheel=("0.48.0", None))) == []
    assert _differences(_venv(pip=("24.0", None))) == [
        ("tool", "pip", "pip 24.0 is installed; requirements-build.lock pins 26.3")]


def test_a_tool_a_lock_also_pins_is_judged_by_the_lock():
    # The tools' lock pins packaging 26.3 and the test lock 26.4, installed after it.
    assert _differences(_venv()) == []
    assert _differences(_venv(packaging=("26.3", None))) == [
        ("version", "packaging", "packaging 26.3 is installed; requirements-test.lock pins 26.4")]


def test_a_client_must_be_installed_editable_from_the_checkout():
    elsewhere = pathlib.Path("/another/checkout/clients/certmate-cli")

    assert _differences(_venv(certmate_cli=("0.1.7", None))) == [
        ("editable", "clients/certmate-cli", "nothing is installed editable from clients/certmate-cli"),
        ("stray", "certmate-cli", "certmate-cli 0.1.7 is installed, and no lock pins it")]
    assert _differences(_venv(certmate_cli=("0.1.7", elsewhere))) == [
        ("editable", "clients/certmate-cli", "nothing is installed editable from clients/certmate-cli"),
        ("stray", "certmate-cli", f"certmate-cli 0.1.7 is installed editable from {elsewhere}, "
                                  "and no lock pins it")]


def test_a_pinned_package_installed_editable_is_not_the_release_the_lock_pins():
    source = pathlib.Path("/src/cryptography")

    assert _differences(_venv(cryptography=("51.0.1", source))) == [
        ("stray", "cryptography", f"cryptography 51.0.1 is installed editable from {source}; "
                                  "requirements.lock pins the release")]


def test_two_locks_that_pin_one_package_differently_cannot_both_be_met(tmp_path):
    (tmp_path / "a.lock").write_text("zope.interface==8.0\nidna==3.10\n")
    (tmp_path / "b.lock").write_text("zope-interface==8.1\nidna==3.10\n")

    pinned, conflicts = lockfile.lock_pins([tmp_path / "a.lock", tmp_path / "b.lock"])

    assert pinned == {"zope-interface": ("8.0", "a.lock"), "idna": ("3.10", "a.lock")}
    assert conflicts == ["a.lock pins zope-interface 8.0 and b.lock pins it 8.1: one venv cannot install both"]


class _Record:
    """An installed distribution as importlib.metadata gives it, reduced to what is read."""

    def __init__(self, name, version, where, direct_url=None):
        self.metadata = {"Name": name} if name else {}
        self.version = version
        self._where = pathlib.Path(where)
        self._direct_url = direct_url

    def locate_file(self, path):
        return self._where / path

    def read_text(self, filename):
        return self._direct_url if filename == "direct_url.json" else None


def test_one_name_installed_twice_is_named_and_one_record_seen_twice_is_one(monkeypatch):
    import importlib.metadata
    records = [
        _Record("PyYAML", "6.0.4", "/site"),
        _Record("pyyaml", "6.0.4", "/site"),      # the same record, its directory twice on sys.path
        _Record("pyee", "13.0.0", "/site"),
        _Record("pyee", "14.0.0", "/other"),      # a second install of one name
        _Record(None, "1.0", "/site"),
        _Record("certmate-sdk", "0.1.7", "/site",
                '{"url": "file:///work/clients/certmate-sdk", "dir_info": {"editable": true}}'),
    ]
    monkeypatch.setattr(importlib.metadata, "distributions", lambda: records)

    found, problems = lockfile.installed_distributions()

    assert found == {"pyyaml": ("6.0.4", None), "pyee": ("13.0.0", None),
                     "certmate-sdk": ("0.1.7", pathlib.Path("/work/clients/certmate-sdk").resolve())}
    assert problems == ["pyee is installed twice: 13.0.0 in /site and 14.0.0 in /other",
                        "a distribution in /site has no name in its metadata"]


def test_one_directory_reached_under_two_names_is_one_install(monkeypatch, tmp_path):
    # A venv with platlibdir lib64 has lib64 as a link to lib, and both on sys.path.
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib64").symlink_to(tmp_path / "lib")
    import importlib.metadata
    monkeypatch.setattr(importlib.metadata, "distributions", lambda: [
        _Record("idna", "3.10", tmp_path / "lib"), _Record("idna", "3.10", tmp_path / "lib64")])

    assert lockfile.installed_distributions() == ({"idna": ("3.10", None)}, [])


def test_the_module_loads_on_a_python_without_pep_604_unions():
    """`make lock` runs scripts/lockfile.py with the python3 on PATH, which can be macOS's
    own 3.9. Annotations are not evaluated there (`from __future__ import annotations`), but a
    `X | None` outside a function or an annotation is, when the module loads, and fails."""
    import ast

    def union(node):
        return isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr)

    def only_for_the_type_checker(node):
        return isinstance(node, ast.If) and isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING"

    tree = ast.parse(LOCKFILE_PY.read_text(encoding="utf-8"))
    loaded = [node for node in tree.body if not isinstance(
        node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.AnnAssign))
        and not only_for_the_type_checker(node)]
    lines = set()
    for node in loaded:
        for found in ast.walk(node):
            # Inside a generic's subscript (Dict[str, X | Y]), or with None on one side.
            if isinstance(found, ast.Subscript):
                lines |= {op.lineno for op in ast.walk(found.slice) if union(op)}
            elif union(found) and any(isinstance(side, ast.Constant) and side.value is None
                                      for side in (found.left, found.right)):
                lines.add(found.lineno)

    assert not lines, f"a `|` between types is evaluated when scripts/lockfile.py loads: lines {sorted(lines)}"


@pytest.mark.parametrize("direct_url,expected", [
    ('{"url": "file:///work/clients/certmate-sdk", "dir_info": {"editable": true}}',
     pathlib.Path("/work/clients/certmate-sdk")),
    ('{"url": "file:///work/a%20b", "dir_info": {"editable": true}}', pathlib.Path("/work/a b")),
    ('{"url": "file:///work/clients/certmate-sdk", "dir_info": {}}', None),
    ('{"url": "https://example.com/x.tar.gz", "dir_info": {"editable": true}}', None),
    ('{"url": "file:///wheels/x.whl", "archive_info": {}}', None),
    ("not json", None),
    ("[]", None),
    (None, None),
])
def test_an_editable_install_is_read_from_its_direct_url(direct_url, expected):
    found = lockfile.editable_path(direct_url)

    assert found == (expected.resolve() if expected else None)


def test_the_commands_that_align_it_run_in_the_order_they_need():
    differences = [("stray", "pyee", ""), ("tool", "pip", ""), ("version", "cryptography", ""),
                   ("editable", "clients/certmate-cli", "")]

    commands = lockfile.align_commands(differences, ".venv/bin/python", ["a.lock", "b.lock"],
                                       ["tools.lock"], ["clients/x", "clients/y"])

    assert commands == [
        "uv pip uninstall --python .venv/bin/python pyee",
        "uv pip install --python .venv/bin/python --require-hashes -r tools.lock",
        "uv pip install --python .venv/bin/python --require-hashes -r a.lock -r b.lock",
        "uv pip install --python .venv/bin/python --no-deps --no-build-isolation -e clients/x -e clients/y",
    ]
    assert lockfile.align_commands([("version", "cryptography", "")], "py", ["a.lock"], ["t.lock"],
                                   ["clients/x"]) == ["uv pip install --python py --require-hashes -r a.lock"]


# --- the command line, on the interpreter running these tests ---------------------------

_WHAT_IS_INSTALLED = """
import importlib.metadata, json, urllib.parse, urllib.request
pins, editables = [], set()
for dist in importlib.metadata.distributions():
    record = json.loads(dist.read_text('direct_url.json') or '{}')
    info = record.get('dir_info') if isinstance(record, dict) else None
    if isinstance(info, dict) and info.get('editable'):
        editables.add(urllib.request.url2pathname(urllib.parse.urlparse(record['url']).path))
    else:
        pins.append(f"{dist.metadata['Name']}=={dist.version}")
print(json.dumps({'pins': sorted(set(pins)), 'editables': sorted(editables)}))
"""


def _what_is_installed(cwd):
    out = subprocess.run([sys.executable, "-c", _WHAT_IS_INSTALLED], cwd=cwd,
                         capture_output=True, text=True, timeout=120, check=True)
    return json.loads(out.stdout)


def _run_installed(cwd, lock, editables):
    command = [sys.executable, str(LOCKFILE_PY), "installed", str(lock)]
    for directory in editables:
        command += ["--editable", directory]
    return subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=120)


def test_a_lock_of_what_is_installed_passes_and_one_version_off_fails(tmp_path):
    installed = _what_is_installed(tmp_path)
    pytest_pin = next(pin for pin in installed["pins"] if pin.lower().startswith("pytest=="))
    lock = tmp_path / "everything.lock"

    lock.write_text("\n".join(installed["pins"]) + "\n")
    passed = _run_installed(tmp_path, lock, installed["editables"])

    assert passed.returncode == 0, passed.stderr
    assert "and nothing else" in passed.stdout

    lock.write_text("\n".join(pin if pin != pytest_pin else "pytest==0.0.0"
                              for pin in installed["pins"]) + "\n")
    failed = _run_installed(tmp_path, lock, installed["editables"])

    assert failed.returncode == 1
    assert f"pytest {pytest_pin.split('==')[1]} is installed; everything.lock pins 0.0.0" in failed.stderr
    assert f"--require-hashes -r {lock}" in failed.stderr


# --- its place in prepare ---------------------------------------------------------------

def _checkout(tmp_path, venv=True):
    """A scratch checkout with release.sh and lockfile.py, a requirements.lock that pins pytest
    at a version nobody has, and a .venv whose python is the one running these tests. git, gh
    and docker are stand-ins that write down that they were called and fail."""
    root = tmp_path / "checkout"
    (root / "scripts").mkdir(parents=True)
    shutil.copy(RELEASE_SH, root / "scripts" / "release.sh")
    shutil.copy(LOCKFILE_PY, root / "scripts" / "lockfile.py")
    (root / "modules").mkdir()
    (root / "modules" / "__init__.py").write_text("__version__ = '1.0.0'\n")
    (root / "requirements.lock").write_text("pytest==0.0.0\n")
    for name in ("requirements-test.lock", "requirements-lint.lock", "requirements-build.lock"):
        (root / name).write_text("")
    for client in ("certmate-sdk", "certmate-cli"):
        (root / "clients" / client).mkdir(parents=True)
    if venv:
        (root / ".venv" / "bin").mkdir(parents=True)
        python = root / ".venv" / "bin" / "python"
        python.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        python.chmod(0o755)
    stand_ins = tmp_path / "stand-ins"
    stand_ins.mkdir()
    calls = tmp_path / "calls.txt"
    for tool in ("git", "gh", "docker"):
        (stand_ins / tool).write_text(f'#!/bin/sh\necho "{tool} $*" >> "{calls}"\nexit 1\n')
        (stand_ins / tool).chmod(0o755)
    return root, stand_ins, calls


def _prepare(root, stand_ins):
    return subprocess.run(
        ["bash", "-c", f'source "{root}/scripts/release.sh"; cmd_prepare 9.9.9 --dry-run'],
        capture_output=True, text=True, timeout=120,
        env={"PATH": f"{stand_ins}{os.pathsep}{os.environ['PATH']}", "HOME": str(root)})


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_prepare_stops_on_a_venv_the_locks_do_not_describe_before_anything_else(tmp_path):
    root, stand_ins, calls = _checkout(tmp_path)

    out = _prepare(root, stand_ins)

    assert out.returncode == 1, out.stdout + out.stderr
    assert "the gates would run on packages the release does not install" in out.stderr
    assert re.search(r"pytest \S+ is installed; requirements\.lock pins 0\.0\.0", out.stderr), out.stderr
    assert not calls.exists(), (
        "prepare reached git, gh or docker before refusing the venv:\n" + calls.read_text())
    assert "[GATE]" not in out.stdout


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_prepare_without_a_venv_says_how_to_make_one(tmp_path):
    root, stand_ins, calls = _checkout(tmp_path, venv=False)

    out = _prepare(root, stand_ins)

    assert out.returncode == 1, out.stdout + out.stderr
    assert "no .venv/bin/python" in out.stderr and "make setup" in out.stderr
    assert not calls.exists(), calls.read_text()


def test_prepare_names_the_locks_make_install_dev_installs():
    """The list in release.sh and the recipe that builds the venv must not drift apart: a lock
    added to install-dev and not here would be installed and never compared."""
    makefile = (REPO / "Makefile").read_text(encoding="utf-8")
    recipe = re.search(r"^install-dev:.*\n((?:\t.*\n)+)", makefile, re.M)
    assert recipe, "the Makefile has no install-dev recipe"
    installs = set(re.findall(r"-r (\S+)", recipe.group(1)))
    clients = {os.path.normpath(path) for path in re.findall(r"-e (\S+)", recipe.group(1))}

    script = RELEASE_SH.read_text(encoding="utf-8")
    body = re.search(r"^venv_differs_from_the_locks\(\) \{.*?\n((?:.*\n)+?)\}", script, re.M)
    assert body, "release.sh no longer defines venv_differs_from_the_locks"
    call = " ".join(body.group(1).replace("\\\n", " ").split())
    assert call.startswith('"$PY" scripts/lockfile.py installed '), call
    words = call.split()[3:]
    tools = {words[i + 1] for i, word in enumerate(words) if word == "--tools"}
    editables = {os.path.normpath(words[i + 1]) for i, word in enumerate(words) if word == "--editable"}
    locks = {word for i, word in enumerate(words)
             if not word.startswith("--") and (i == 0 or words[i - 1] not in ("--tools", "--editable"))}

    assert locks | tools == installs
    assert tools == {"requirements-build.lock"}
    assert editables == clients
