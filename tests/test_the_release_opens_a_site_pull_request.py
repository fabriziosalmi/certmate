"""`release.sh publish` ends by opening a draft pull request on the website.

certmate.org states the current version (src/data/site.ts) and lists releases
as cards (src/data/whats-new.ts). Nothing in the release moved either: after
v2.61.1 and v2.62.0 the site still announced v2.61.0 until its own daily check
opened an issue. scripts/site_release.py writes the version and a card drafted
from the release notes into a checkout of the website, and `site_pr` in
release.sh runs it on a fresh clone and opens a draft pull request. These tests
run both against a stand-in website: a local git repository, and a fake `gh`
on the PATH that clones it and records the pull request it is asked to open.
"""
import datetime
import importlib.util
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys

import pytest

from tests.test_the_release_scans_what_it_pushes import _token, needs_gitleaks

pytestmark = [pytest.mark.unit]

ROOT = pathlib.Path(__file__).resolve().parent.parent
RELEASE_SH = ROOT / 'scripts' / 'release.sh'
SCRIPT = ROOT / 'scripts' / 'site_release.py'

SITE_TS = """/** Latest published CertMate release. Bump on every release. */
export const VERSION = '2.61.0';

export const PROVIDER_COUNT = 29;
"""

WHATS_NEW_TS = """import { releaseTag } from '~/data/site';

export const updates: UpdateCard[] = [
  {
    badge: 'feature',
    badgeLabel: 'v2.61.0',
    icon: 'fa6-solid:file-signature',
    title: 'v2.61.0 - an earlier release',
    description:
      'Its text.',
    date: 'December 2026',
    released: '2026-12-05',
    href: releaseTag('v2.61.0'),
  },
];
"""

NOTES = ("## v2.62.0 (the crypto report names each certificate whose chain has a P-256 CA key, "
         "which Chrome blocks from 2027-03-15)\n" + """
From 2027-03-15 00:00 UTC, Chrome 164 and later block it. This release lets CertMate's report answer which.
The API contract goes from **2.82** to **2.83**; see [the docs](docs/api.md) and `chrome_p256_ca` (#1613).

- **A list item** that is not part of the card (#1613).
""")


def _module():
    spec = importlib.util.spec_from_file_location('site_release', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


site_release = _module()


def _site(path):
    (path / 'src' / 'data').mkdir(parents=True)
    (path / 'src' / 'data' / 'site.ts').write_text(SITE_TS, encoding='utf-8')
    (path / 'src' / 'data' / 'whats-new.ts').write_text(WHATS_NEW_TS, encoding='utf-8')
    return path


def test_the_version_moves_and_a_draft_card_comes_first(tmp_path):
    site = _site(tmp_path)

    site_release.apply(site, '2.62.0', NOTES, datetime.date(2026, 12, 7))

    assert "export const VERSION = '2.62.0';" in (site / 'src/data/site.ts').read_text()
    cards = (site / 'src/data/whats-new.ts').read_text()
    new, old = cards.index("releaseTag('v2.62.0')"), cards.index("releaseTag('v2.61.0')")
    assert new < old
    assert ("    title: 'v2.62.0 - the crypto report names each certificate whose chain has a P-256 CA key, "
            "which Chrome blocks from 2027-03-15',") in cards
    assert ("      'From 2027-03-15 00:00 UTC, Chrome 164 and later block it. This release lets CertMate\\'s "
            "report answer which. The API contract goes from 2.82 to 2.83; see the docs and chrome_p256_ca.',"
            ) in cards
    assert "badge: 'feature'" in cards.split("releaseTag('v2.61.0')")[0]
    assert "    date: 'December 2026',\n    released: '2026-12-07'," in cards
    assert 'A list item' not in cards


def test_a_patch_release_is_a_fix_card(tmp_path):
    site = _site(tmp_path)
    notes = NOTES.replace('v2.62.0', 'v2.61.1')

    site_release.apply(site, '2.61.1', notes, datetime.date(2026, 12, 6))

    first = (site / 'src/data/whats-new.ts').read_text().split('  },')[0]
    assert "badge: 'fix'" in first and "badgeLabel: 'v2.61.1'" in first


@pytest.mark.parametrize('version, notes, message', [
    ('2.61.0', NOTES.replace('v2.62.0', 'v2.61.0'), 'already says 2.61.0'),
    ('2.62.0', NOTES.replace('v2.62.0', 'v2.63.0'), 'do not begin with "## v2.62.0"'),
    ('2.62.0', '## v2.62.0 (x)\n\n- only a list\n', 'no paragraph of prose'),
])
def test_what_it_cannot_do_it_refuses_and_writes_nothing(tmp_path, version, notes, message):
    site = _site(tmp_path)

    with pytest.raises(SystemExit, match=re.escape(message)):
        site_release.apply(site, version, notes, datetime.date(2026, 12, 7))

    assert (site / 'src/data/site.ts').read_text() == SITE_TS
    assert (site / 'src/data/whats-new.ts').read_text() == WHATS_NEW_TS


def test_a_release_that_already_has_a_card_is_refused(tmp_path):
    site = _site(tmp_path)
    (site / 'src/data/whats-new.ts').write_text(WHATS_NEW_TS.replace("'v2.61.0')", "'v2.62.0')"))

    with pytest.raises(SystemExit, match=re.escape('already has a card for v2.62.0')):
        site_release.apply(site, '2.62.0', NOTES, datetime.date(2026, 12, 7))
    assert (site / 'src/data/site.ts').read_text() == SITE_TS


def test_a_quote_and_a_backslash_cannot_end_the_string():
    assert site_release.ts_string("it's a \\ path") == "'it\\'s a \\\\ path'"


# --- release.sh: site_pr against a stand-in website ------------------------------

def _executable(path, text):
    path.write_text(text, encoding='utf-8')
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


@pytest.fixture
def publish_world(tmp_path):
    """A website repository, an application checkout with the notes, and a fake gh."""
    if shutil.which('bash') is None or shutil.which('git') is None:
        pytest.skip('needs bash and git')
    git_env = dict(os.environ, GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@example.invalid',
                   GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@example.invalid')
    work = _site(tmp_path / 'site-work')
    for args in (['init', '-q', '-b', 'main'], ['add', '-A'], ['commit', '-q', '-m', 'site']):
        subprocess.run(['git', *args], cwd=work, check=True, env=git_env, timeout=60)
    remote = tmp_path / 'site.git'
    subprocess.run(['git', 'clone', '-q', '--bare', str(work), str(remote)], check=True, timeout=60)

    # The application checkout is a repository of its own, with an origin and
    # a release branch left over from `prepare`, as the real one had: the first
    # version of site_pr, with the clone failing, pushed that branch to the
    # application's origin. app.git is watched for exactly that.
    app = tmp_path / 'app'
    (app / 'docs' / 'releases').mkdir(parents=True)
    (app / 'docs' / 'releases' / 'v2.62.0.md').write_text(NOTES, encoding='utf-8')
    (app / 'scripts').mkdir()
    shutil.copy(SCRIPT, app / 'scripts' / 'site_release.py')
    app_remote = tmp_path / 'app.git'
    subprocess.run(['git', 'init', '-q', '--bare', str(app_remote)], check=True, timeout=60)
    for args in (['init', '-q', '-b', 'main'], ['add', '-A'], ['commit', '-q', '-m', 'app'],
                 ['remote', 'add', 'origin', str(app_remote)], ['branch', 'release-v2.62.0']):
        subprocess.run(['git', *args], cwd=app, check=True, env=git_env, timeout=60)

    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    calls = tmp_path / 'gh-calls.txt'
    gitleaks_calls = tmp_path / 'gitleaks-calls.txt'

    def run(clone_works=True, gitleaks='passes', notes=None):
        if notes is not None:
            (app / 'docs' / 'releases' / 'v2.62.0.md').write_text(notes, encoding='utf-8')
        # site_pr scans the website branch with gitleaks before pushing it, and
        # CI's runners have no gitleaks: a stand-in records what it is asked to
        # scan and passes or finds. 'real' leaves the installed one on the PATH.
        fake = bin_dir / 'gitleaks'
        if fake.exists():
            fake.unlink()
        if gitleaks != 'real':
            _executable(fake, (
                '#!/bin/sh\n'
                f'echo "$@" >> "{gitleaks_calls}"\n'
                + ('exit 0\n' if gitleaks == 'passes' else 'exit 1\n')))
        _executable(bin_dir / 'gh', (
            '#!/bin/sh\n'
            f'echo "$@" >> "{calls}"\n'
            'if [ "$1 $2" = "repo clone" ]; then\n'
            + ('' if clone_works else '  exit 1\n')
            + f'  exec git clone -q "{remote}" "$4"\n'
            'fi\n'
            'exit 0\n'))
        env = dict(git_env, PATH=f'{bin_dir}{os.pathsep}{os.environ["PATH"]}')
        # release.sh cds to its own repository when sourced; go back to the
        # stand-in application, where a git command that ignores -C would land.
        script = (f'source "{RELEASE_SH}"; cd "{app}"; ROOT="{app}"; PY="{sys.executable}"; '
                  'site_pr 2.62.0; echo "exit=$?"')
        return subprocess.run(['bash', '-c', script], cwd=app, env=env,
                              capture_output=True, text=True, timeout=120)

    run.gitleaks_calls = gitleaks_calls
    return run, remote, calls, app_remote, app


def _pushed(remote, path):
    out = subprocess.run(['git', 'show', f'release-v2.62.0:{path}'], cwd=remote,
                         capture_output=True, text=True, timeout=60)
    return out.stdout if out.returncode == 0 else None


def test_publish_pushes_the_site_change_and_opens_a_draft(publish_world):
    run, remote, calls, app_remote, _app = publish_world

    result = run()

    assert result.stdout.strip().endswith('exit=0'), result.stdout + result.stderr
    assert "export const VERSION = '2.62.0';" in _pushed(remote, 'src/data/site.ts')
    assert "releaseTag('v2.62.0')" in _pushed(remote, 'src/data/whats-new.ts')
    [pr] = [line for line in calls.read_text().splitlines() if line.startswith('pr create')]
    assert '--draft' in pr and '--head release-v2.62.0' in pr and '--base main' in pr
    assert 'draft pull request opened' in result.stdout
    pushed = subprocess.run(['git', 'branch', '--list'], cwd=app_remote,
                            capture_output=True, text=True, timeout=60).stdout
    assert pushed.strip() == '', f'pushed to the application repository: {pushed}'


def test_a_website_that_cannot_be_reached_warns_and_does_not_fail_the_release(publish_world):
    run, remote, calls, app_remote, app = publish_world

    result = run(clone_works=False)

    assert result.stdout.strip().endswith('exit=0'), result.stdout + result.stderr
    assert 'WARNING: the website pull request was not opened' in result.stderr
    assert f'{app}/scripts/site_release.py --site . --version 2.62.0' in result.stderr
    assert f'--notes {app}/docs/releases/v2.62.0.md' in result.stderr
    assert _pushed(remote, 'src/data/site.ts') is None
    assert not any(line.startswith('pr create') for line in calls.read_text().splitlines())
    pushed = subprocess.run(['git', 'branch', '--list'], cwd=app_remote,
                            capture_output=True, text=True, timeout=60).stdout
    assert pushed.strip() == '', f'pushed to the application repository: {pushed}'


def test_publish_opens_it_after_the_release_and_never_before():
    body = RELEASE_SH.read_text(encoding='utf-8').split('cmd_publish() {', 1)[1].split('\n}\n', 1)[0]
    assert body.index('gh release create') < body.index('site_pr "$version"')


# --- gitleaks before the website push ------------------------------------------------

def test_the_website_branch_is_scanned_before_the_push(publish_world):
    run, remote, _calls, _app_remote, _app = publish_world

    result = run()

    assert result.stdout.strip().endswith('exit=0'), result.stdout + result.stderr
    [scan] = run.gitleaks_calls.read_text().splitlines()
    assert scan.startswith('git ') and '/site --log-opts=origin/main..HEAD' in scan
    assert '--redact' in scan
    assert _pushed(remote, 'src/data/site.ts') is not None


def test_a_finding_keeps_the_branch_off_the_website(publish_world):
    run, remote, calls, app_remote, _app = publish_world

    result = run(gitleaks='finds')

    assert result.stdout.strip().endswith('exit=0'), result.stdout + result.stderr
    assert 'WARNING: the website pull request was not opened' in result.stderr
    assert _pushed(remote, 'src/data/site.ts') is None
    assert not any(line.startswith('pr create') for line in calls.read_text().splitlines())
    pushed = subprocess.run(['git', 'branch', '--list'], cwd=app_remote,
                            capture_output=True, text=True, timeout=60).stdout
    assert pushed.strip() == '', f'pushed to the application repository: {pushed}'


@needs_gitleaks
def test_a_token_in_the_notes_never_reaches_the_website(publish_world):
    """The card is drafted from the notes' first paragraph, so a token pasted
    there would be committed to the website."""
    run, remote, calls, _app_remote, _app = publish_world
    token = _token()
    notes = NOTES.replace('This release lets', f'GITHUB_TOKEN={token} This release lets')
    assert notes != NOTES

    result = run(gitleaks='real', notes=notes)

    assert result.stdout.strip().endswith('exit=0'), result.stdout + result.stderr
    assert 'github-pat' in result.stderr
    assert token not in result.stdout + result.stderr
    assert _pushed(remote, 'src/data/whats-new.ts') is None
    assert not any(line.startswith('pr create') for line in calls.read_text().splitlines())
