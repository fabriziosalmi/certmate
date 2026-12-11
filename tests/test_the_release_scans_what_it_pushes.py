"""`release.sh` runs gitleaks on every commit it is about to push.

prepare pushes a release branch whose commit carries the notes a person wrote
by hand, and publish pushes a branch to the website. Nothing scanned either:
the v2.64.2 release branch was scanned only after the script had pushed it.
`no_secret_in` scans a range of commits before each of those pushes.

gitleaks says "no leaks found", with status 0, for a range that holds no
commit, a misspelt one included: it has then scanned 0 bytes (measured with
gitleaks 8.30.1). So the range is resolved with git first and must hold a
commit. The tests that need the real gitleaks skip without it; `prepare`
refuses to start without it, so they always run in the release's own suite.
"""
import os
import pathlib
import secrets
import shutil
import stat
import string
import subprocess

import pytest

pytestmark = [pytest.mark.unit]

ROOT = pathlib.Path(__file__).resolve().parent.parent
RELEASE_SH = ROOT / 'scripts' / 'release.sh'

needs_gitleaks = pytest.mark.skipif(shutil.which('gitleaks') is None,
                                    reason='gitleaks is not installed')


def _token():
    """A GitHub token's shape, made here so that no token is in this file."""
    alphabet = string.ascii_letters + string.digits
    return 'gh' + 'p_' + ''.join(secrets.choice(alphabet) for _ in range(36))


@pytest.fixture
def pushed_world(tmp_path):
    """A repository whose origin has main, and a branch with one commit on top."""
    if shutil.which('bash') is None or shutil.which('git') is None:
        pytest.skip('needs bash and git')
    env = dict(os.environ, GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@example.invalid',
               GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@example.invalid')
    origin = tmp_path / 'origin.git'
    repo = tmp_path / 'repo'
    subprocess.run(['git', 'init', '-q', '--bare', '-b', 'main', str(origin)],
                   check=True, env=env, timeout=60)
    subprocess.run(['git', 'clone', '-q', str(origin), str(repo)],
                   check=True, env=env, timeout=60, capture_output=True)

    def git(*args):
        subprocess.run(['git', *args], cwd=repo, check=True, env=env, timeout=60,
                       capture_output=True)

    (repo / 'README.md').write_text('base\n', encoding='utf-8')
    git('add', '-A')
    git('commit', '-q', '-m', 'base')
    git('push', '-q', 'origin', 'HEAD:main')
    git('fetch', '-q', 'origin')
    git('checkout', '-q', '-b', 'release-v1.0.1')

    def commit(name, text):
        (repo / name).write_text(text, encoding='utf-8')
        git('add', name)
        git('commit', '-q', '-m', f'add {name}')

    return repo, commit, env


def _scan(repo, range_, env, path=None):
    """no_secret_in as prepare calls it: inside `|| ...`, where set -e is off."""
    script = (f'source "{RELEASE_SH}"; '
              f'if no_secret_in "{repo}" "{range_}"; then echo "exit=0"; else echo "exit=1"; fi')
    if path is not None:
        env = dict(env, PATH=path)
    return subprocess.run(['bash', '-c', script], env=env, capture_output=True, text=True,
                          timeout=120)


def _fake_gitleaks(directory, status):
    directory.mkdir(exist_ok=True)
    fake = directory / 'gitleaks'
    fake.write_text(f'#!/bin/sh\nexit {status}\n', encoding='utf-8')
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    return f'{directory}{os.pathsep}{os.environ["PATH"]}'


@needs_gitleaks
def test_a_clean_commit_passes(pushed_world):
    repo, commit, env = pushed_world
    commit('notes.md', '## v1.0.1 (a release)\n\nNothing secret here.\n')

    result = _scan(repo, 'origin/main..HEAD', env)

    assert result.stdout.strip().endswith('exit=0'), result.stdout + result.stderr
    assert 'gitleaks on 1 commit(s): origin/main..HEAD' in result.stdout


@needs_gitleaks
def test_a_token_in_a_commit_stops_it_and_is_never_printed(pushed_world):
    repo, commit, env = pushed_world
    token = _token()
    commit('notes.md', f'## v1.0.1 (a release)\n\nexport GITHUB_TOKEN={token}\n')

    result = _scan(repo, 'origin/main..HEAD', env)

    assert result.stdout.strip().endswith('exit=1'), result.stdout + result.stderr
    assert 'github-pat' in result.stderr and 'notes.md' in result.stderr
    assert token not in result.stdout + result.stderr


@needs_gitleaks
def test_the_token_is_found_in_any_commit_of_the_range(pushed_world):
    repo, commit, env = pushed_world
    commit('notes.md', f'token {_token()}\n')
    commit('other.md', 'a later commit that is clean\n')

    result = _scan(repo, 'origin/main..HEAD', env)

    assert result.stdout.strip().endswith('exit=1'), result.stdout + result.stderr
    assert 'gitleaks on 2 commit(s)' in result.stdout


@pytest.mark.parametrize('range_, says', [
    ('nosuch/main..HEAD', 'does not resolve'),
    ('HEAD..HEAD', 'holds no commit'),
])
def test_a_range_with_no_commit_is_refused_even_by_a_gitleaks_that_passes(
        pushed_world, tmp_path, range_, says):
    """The real gitleaks answers status 0 for both ranges, having scanned 0 bytes."""
    repo, commit, env = pushed_world
    commit('notes.md', 'clean\n')

    result = _scan(repo, range_, env, path=_fake_gitleaks(tmp_path / 'bin', 0))

    assert result.stdout.strip().endswith('exit=1'), result.stdout + result.stderr
    assert says in result.stderr


def test_a_finding_from_gitleaks_stops_it(pushed_world, tmp_path):
    repo, commit, env = pushed_world
    commit('notes.md', 'clean\n')

    result = _scan(repo, 'origin/main..HEAD', env, path=_fake_gitleaks(tmp_path / 'bin', 1))

    assert result.stdout.strip().endswith('exit=1'), result.stdout + result.stderr


def test_without_gitleaks_nothing_passes(pushed_world):
    repo, commit, env = pushed_world
    commit('notes.md', 'clean\n')
    bare_path = '/usr/bin:/bin'
    if shutil.which('gitleaks', path=bare_path) or not shutil.which('git', path=bare_path):
        pytest.skip('needs a PATH with git and without gitleaks')

    result = _scan(repo, 'origin/main..HEAD', env, path=bare_path)

    assert result.stdout.strip().endswith('exit=1'), result.stdout + result.stderr
    assert 'gitleaks is not installed' in result.stderr


# --- where release.sh calls it ----------------------------------------------------

def _body(name):
    src = RELEASE_SH.read_text(encoding='utf-8')
    return src.split(f'{name}() {{', 1)[1].split('\n}\n', 1)[0]


def test_prepare_checks_for_gitleaks_before_the_first_gate():
    body = _body('cmd_prepare')
    check = body.index('command -v gitleaks >/dev/null 2>&1 \\\n    || die')
    assert check < body.index('gate "flake8')


def test_prepare_scans_the_release_branch_before_it_pushes_it():
    body = _body('cmd_prepare')
    scan = body.index('no_secret_in "$ROOT" "origin/main..HEAD" \\\n    || die')
    assert body.index('git commit -q -m "$body"') < scan < body.index('git push -u origin "$branch"')
    assert body.count('git push') == 1


def test_the_website_branch_is_scanned_before_it_is_pushed():
    body = _body('site_pr_steps')
    scan = body.index('no_secret_in "$site" "origin/main..HEAD" || return 1')
    assert body.index('git -C "$site" commit') < scan < body.index('git -C "$site" push')
    assert body.count(' push ') == 1


def test_publish_pushes_no_commit_only_the_tag():
    """The tag names the release commit, already on main; a commit pushed here
    would need its own scan."""
    pushes = [line.strip() for line in _body('cmd_publish').splitlines()
              if 'git push' in line and not line.strip().startswith('#')]
    assert pushes == ['git push origin "v$version" --quiet']
