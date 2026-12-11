"""security-scan reads the advisories a dependency publishes only in its own repository.

v2.64.0 shipped with SQLAlchemy GHSA-r8f3-r58r-x62g and Authlib GHSA-j9px-qhmf-w8c3
and GHSA-2c3j-qwxw-7hg9 open (#1668). Each was published in the project's GitHub
repository, and on 2026-12-10 GitHub's advisory database and OSV both answered 404
for it, so `scripts/check_resolved_advisories.py`, which asked OSV, passed.
`scripts/repository_advisories.py` now reads the repository each shipped package
names. On 2026-12-11 it read 104 repositories and 252 published records for the
v2.64.1 image, and found 15 that cover a shipped version, none of them in the
database or OSV.

Those records are typed by hand, and the entries below are copied from them as
published, so a test fails the day the reading of a real record changes. Where no
real record shows a rule, the record is made up and says so.
"""
import importlib.util
import io
import json
import subprocess
import sys
import urllib.error
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit]

REPO = Path(__file__).resolve().parent.parent


def _load(name):
    spec = importlib.util.spec_from_file_location(name, REPO / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ra = _load('repository_advisories')
check = _load('check_resolved_advisories')
describe = _load('describe_installed_distributions')


def entry(range_, patched, name='x', ecosystem='pip'):
    return {'package': {'ecosystem': ecosystem, 'name': name},
            'vulnerable_version_range': range_, 'patched_versions': patched}


def affects(range_, patched, installed, ecosystem='pip'):
    result = ra.verdict(entry(range_, patched, ecosystem=ecosystem), installed)
    assert result is not None, 'the entry was not read as a pip entry'
    return result[0]


# --- the verdict, on records as published --------------------------------------

@pytest.mark.parametrize('installed, expected', [
    ('1.9.11', False),   # the range ends on the patched version: the patch wins
    ('1.9.10', True),
    ('1.9.6', True),     # what v2.64.0 shipped
])
def test_authlib_2c3j_ends_its_range_on_the_fix(installed, expected):
    """GHSA-2c3j-qwxw-7hg9 says `>= 0.13, <= 1.9.11`, patched 1.9.11, and its text
    says 1.9.0 to 1.9.10. Read as written, the version that fixes it is affected."""
    assert affects('>= 0.13, <= 1.9.11', '1.9.11', installed) is expected


@pytest.mark.parametrize('installed, expected', [('1.9.11', False), ('1.9.6', True), ('1.6.0', False)])
def test_authlib_j9px(installed, expected):
    assert affects('>= 1.7.0, < 1.9.11', '1.9.11', installed) is expected


@pytest.mark.parametrize('range_, patched, installed, expected', [
    ('>= 1.9.0, < 1.9.6', '1.9.6', '1.9.6', False),     # GHSA-cg3f-7pqx-v33v
    ('>= 1.9.0, < 1.9.6', '1.9.6', '1.9.5', True),
    ('>= 1.3.1, <= 1.9.4', '1.9.5', '1.9.6', False),    # GHSA-f7j6-p4qx-gq99
    ('>= 1.3.1, <= 1.9.4', '1.9.5', '1.9.4', True),
])
def test_authlib_records_v2_64_0_did_not_carry(range_, patched, installed, expected):
    assert affects(range_, patched, installed) is expected


@pytest.mark.parametrize('installed, expected', [
    ('51.0.1', False),   # what v2.64.1 ships
    ('50.0.0', False),
    ('49.0.0', True),
    ('43.0.0', False),
])
def test_a_range_left_open_above_its_fix_does_not_outlive_the_fix(installed, expected):
    """pyca GHSA-g6cj-pr64-35w5: `>= 44.0.0`, patched 50.0.0. Eleven pyca records are
    written this way; read as ranges alone, every cryptography ever released after
    them would be affected."""
    assert affects('>= 44.0.0', '50.0.0', installed) is expected


@pytest.mark.parametrize('range_, patched, ecosystem, installed, expected', [
    ('>= 3.1', '>=41.0.6', '', '51.0.1', False),        # GHSA-jfhm-5ghh-2f97, no ecosystem
    ('>= 3.1', '>=41.0.6', '', '41.0.5', True),
    ('>3.1', '3.3.2+', 'pypi', '3.3.2', False),         # GHSA-rhm9-p9w5-fwm7
    ('>3.1', '3.3.2+', 'pypi', '3.3.1', True),
])
def test_patched_versions_written_as_bounds(range_, patched, ecosystem, installed, expected):
    assert affects(range_, patched, installed, ecosystem=ecosystem) is expected


@pytest.mark.parametrize('installed, expected', [
    ('1.6.11', True),
    ('1.6.12', False),
    ('1.6.13', False),   # above the fix on its own line
    ('1.7.0', True),     # below the fix on its line, above 1.6.12
    ('1.7.1', False),
    ('1.9.11', False),
])
def test_two_branches_in_one_record(installed, expected):
    """Authlib GHSA-r95x-qfjj-fjj2: `<= 1.7.0,<=1.6.11`, patched `1.6.12,1.7.1`. Two
    upper bounds are two branches, so either one admits a version."""
    assert affects('<= 1.7.0,<=1.6.11', '1.6.12,1.7.1', installed) is expected


@pytest.mark.parametrize('installed, expected', [('2.2.4', True), ('2.2.5', False), ('2.3.0', True), ('3.1.3', False)])
def test_a_backported_fix_covers_its_line_only(installed, expected):
    """Flask GHSA-m2qf-hxjv-5gpq: `<2.3.1`, patched `2.2.5, 2.3.2`."""
    assert affects('<2.3.1', '2.2.5, 2.3.2', installed) is expected


@pytest.mark.parametrize('installed, expected', [('2.0.58', True), ('2.0.59', False), ('2.1.8', True), ('2.1.10', False)])
def test_sqlalchemy_r8f3_is_read_entry_by_entry(installed, expected):
    """GHSA-r8f3-r58r-x62g carries one entry per branch. 2.1.8 is above the 2.0 entry's
    fix and inside the 2.1 entry's range: one affected entry makes the record count."""
    record = {'ghsa_id': 'GHSA-r8f3-r58r-x62g', 'vulnerabilities': [
        entry('< 2.0.59', '2.0.59', name='sqlalchemy'),
        entry('>= 2.1.0b1, < 2.1.10', '2.1.10', name='sqlalchemy')]}
    found = ra.affected(record, 'sqlalchemy/sqlalchemy', {'sqlalchemy'}, {'sqlalchemy': installed})
    assert ('sqlalchemy' in found) is expected


@pytest.mark.parametrize('range_, patched, installed, expected', [
    ('>=3.0.0, <=3.11.x', '', '3.11.3', True),           # APScheduler GHSA-2r6w-vc63-g3hx, no fix
    ('0.15.0 and earlier', '0.16.0', '0.15.0', True),     # h11 GHSA-vqfr-h8mv-ghfj
    ('0.15.0 and earlier', '0.16.0', '0.16.0', False),    # the patched version still decides
    ('< v1.6.6 and current HEAD v1.6.6-104-g68e6ab3f ', '1.6.10, 1.7.1', '1.9.11', False),  # Authlib w8p2
    ('< v1.6.6 and current HEAD v1.6.6-104-g68e6ab3f ', '1.6.10, 1.7.1', '1.7.0', True),
])
def test_a_range_that_cannot_be_read_counts_as_affected(range_, patched, installed, expected):
    assert affects(range_, patched, installed) is expected


@pytest.mark.parametrize('installed, expected', [('4.4.0', False), ('4.15.1', True), ('4.16.0', True), ('4.16.1', False)])
def test_a_record_with_no_fix_is_read_from_its_range(installed, expected):
    """AnyIO GHSA-g36m-r6gw-cj73: `>= 4.5.0, <= 4.16.0`, patched null, and 4.16.0 was
    the latest release on 2026-12-11."""
    assert affects('>= 4.5.0, <= 4.16.0', None, installed) is expected


@pytest.mark.parametrize('range_, installed, expected', [
    ('1.6.5, 1.6.6', '1.6.6', True),     # a list of versions written as a range
    ('1.6.5, 1.6.6', '1.6.7', False),
    ('0.31.2', '0.31.2', True),          # httplib2 GHSA-j5g9-f88f-gfj3
    ('0.31.2', '0.31.1', False),
    ('<=v1.6.5', '1.6.5', True),
])
def test_bare_versions_are_a_list(range_, installed, expected):
    assert affects(range_, '', installed) is expected


@pytest.mark.parametrize('installed, expected', [('1.3', True), ('1.5', False), ('2.1', True), ('2.2', False)])
def test_semicolons_separate_alternative_ranges(installed, expected):
    """Made up: no record read on 2026-12-11 uses `;`, and GitHub's own format does."""
    assert affects('>= 1.0, < 1.4; >= 2.0, < 2.2', '1.4, 2.2', installed) is expected


def test_a_fix_for_an_older_line_does_not_clear_a_newer_one():
    """Made up: the patched list names only a fix on the 1.x line, and the range is the
    2.x line. Being above every patched version says nothing here."""
    assert affects('>= 2.0', '1.4.3', '2.1') is True


def test_a_range_that_names_versions_past_the_fix_is_believed():
    """Made up: the patched list stops at 2.0 and the range says up to 3.0."""
    assert affects('>= 1.0, < 3.0', '2.0', '2.5') is True
    assert affects('>= 1.0, < 3.0', '2.0', '3.1') is False


def test_an_installed_version_that_cannot_be_read_counts_as_affected():
    assert affects('< 1.0', '1.0', 'not-a-version') is True


# --- which entries, which packages ---------------------------------------------

def test_an_entry_in_another_ecosystem_is_not_read():
    """protobuf GHSA-8gq9-2x98-w8hf carries a c++ entry next to its pip one."""
    assert ra.verdict(entry('<=3.21.5', '3.21.6', ecosystem='c++'), '3.0.0') is None


def test_a_record_about_a_package_another_repository_publishes():
    """cloudflare-python published GHSA-jwv5-vc83-8f3x about certifi, with `python` as
    the ecosystem. It is about certifi, which the image ships, and not about
    cloudflare."""
    record = {'ghsa_id': 'GHSA-jwv5-vc83-8f3x', 'vulnerabilities': [
        entry('<2026.10.18', '>=2026.10.19', name='certifi', ecosystem='python')]}
    shipped = {'cloudflare': '5.8.0', 'certifi': '2026.10.17'}
    assert set(ra.affected(record, 'cloudflare/cloudflare-python', {'cloudflare'}, shipped)) == {'certifi'}
    shipped['certifi'] = '2026.10.19'      # what v2.64.1 ships
    assert ra.affected(record, 'cloudflare/cloudflare-python', {'cloudflare'}, shipped) == {}


def test_a_misspelt_package_is_read_as_the_repository_s_own():
    """pyasn1 GHSA-m4p7-r5rc-7g4j names `pyssn1`. Read by name alone, it would affect
    nothing; v2.64.1 ships pyasn1 0.6.5, past its fix."""
    record = {'ghsa_id': 'GHSA-m4p7-r5rc-7g4j', 'vulnerabilities': [entry('<= 0.6.3', '0.6.4', name='pyssn1')]}
    assert set(ra.affected(record, 'pyasn1/pyasn1', {'pyasn1'}, {'pyasn1': '0.6.3'})) == {'pyasn1'}
    assert ra.affected(record, 'pyasn1/pyasn1', {'pyasn1'}, {'pyasn1': '0.6.5'}) == {}


def test_a_record_with_no_entry_affects_the_repository_s_packages():
    record = {'ghsa_id': 'GHSA-aaaa-bbbb-cccc', 'vulnerabilities': []}
    assert set(ra.affected(record, 'o/r', {'a', 'b'}, {'a': '1', 'b': '2'})) == {'a', 'b'}


def test_entries_in_a_shape_that_cannot_be_read_fail_the_check():
    record = {'ghsa_id': 'GHSA-aaaa-bbbb-cccc', 'vulnerabilities': {'package': 'x'}}
    with pytest.raises(SystemExit, match='cannot read'):
        ra.affected(record, 'o/r', {'a'}, {'a': '1'})


# --- which repository -----------------------------------------------------------

def test_the_repositories_a_package_names():
    urls = ['https://github.com/sponsors/someone', 'https://github.com/Owner/Repo.git',
            'https://github.com/owner/repo/issues', 'https://example.org/docs',
            'https://www.github.com/other/thing']
    assert ra.named_repositories(urls) == ['owner/repo', 'other/thing']


def _dist(name, urls, version='1.0'):
    return {'name': name, 'version': version, 'urls': urls}


def test_a_package_that_names_no_repository_fails_the_check():
    by_repository, elsewhere, problems = ra.repositories([_dist('mystery', ['https://example.org'])])
    assert by_repository == {} and elsewhere == {}
    assert problems and 'mystery' in problems[0]


def test_the_tables_are_used_and_kept_current():
    by_repository, elsewhere, problems = ra.repositories([
        _dist('protobuf', ['https://developers.google.com/protocol-buffers/']),
        _dist('aniso8601', ['https://codeberg.org/nielsenb-jf/aniso8601']),
        _dist('PyYAML', ['https://github.com/yaml/pyyaml'])])
    assert problems == []
    assert by_repository == {'protocolbuffers/protobuf': {'protobuf'}, 'yaml/pyyaml': {'pyyaml'}}
    assert set(elsewhere) == {'aniso8601'}


@pytest.mark.parametrize('name', ['protobuf', 'aniso8601'])
def test_a_table_entry_the_package_no_longer_needs_fails_the_check(name):
    _, _, problems = ra.repositories([_dist(name, ['https://github.com/someone/' + name])])
    assert problems and 'remove it from' in problems[0]


# --- reading a repository -------------------------------------------------------

def advisory(ghsa='GHSA-aaaa-bbbb-cccc', cve=None, **extra):
    return {'ghsa_id': ghsa, 'cve_id': cve, 'state': 'published', 'withdrawn_at': None,
            'vulnerabilities': [entry('< 2.0', '2.0', name='pkg')], **extra}


def test_every_page_is_read():
    urls = []

    def get(url):
        urls.append(url)
        return [advisory()] * (ra.PAGE if len(urls) == 1 else 3)
    assert len(ra.published_advisories('owner/repo', get)) == ra.PAGE + 3
    assert [u.rsplit('page=', 1)[1] for u in urls] == ['1', '2']
    assert all('state=published' in u for u in urls)


def test_an_answer_that_never_ends_is_refused():
    with pytest.raises(SystemExit, match='refusing to read on'):
        ra.published_advisories('owner/repo', lambda url: [advisory()] * ra.PAGE)


@pytest.mark.parametrize('error, match', [
    (urllib.error.HTTPError('u', 404, 'Not Found', {}, None), 'answered 404'),
    (urllib.error.HTTPError('u', 403, 'Forbidden', {'x-ratelimit-remaining': '0'}, None), 'rate limit is spent'),
    (urllib.error.URLError('no route'), 'no readable answer'),
    (TimeoutError('slow'), 'no readable answer'),
    (ValueError('not JSON'), 'no readable answer'),
])
def test_a_repository_that_cannot_be_read_fails_the_check(error, match):
    def get(url):
        raise error
    with pytest.raises(SystemExit, match=match):
        ra.published_advisories('owner/repo', get)


class Clock:
    """time.time and time.sleep for a test: sleeping moves the clock."""

    def __init__(self, start=1_800_000_000.0):
        self.now, self.slept = start, []

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


def _limited(answers):
    """A getter that raises or returns each of `answers` in turn."""
    answers = list(answers)

    def get(url):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer
    return get


def _spent(reset_in, clock, code=403):
    return urllib.error.HTTPError('u', code, 'rate limit exceeded', {
        'x-ratelimit-remaining': '0', 'x-ratelimit-reset': str(int(clock.now + reset_in))}, None)


def test_a_spent_rate_limit_is_waited_out(capsys):
    """GITHUB_TOKEN allows 1,000 requests an hour, and the busiest hour of the image
    workflow started 17 runs of about 104 requests."""
    clock = Clock()
    get = _limited([_spent(120, clock), [advisory()]])
    assert len(ra.published_advisories('o/r', get, sleep=clock.sleep, now=clock.time)) == 1
    assert clock.slept == [121]
    assert 'asking again in 121 s' in capsys.readouterr().out


def test_a_secondary_limit_waits_as_long_as_github_says():
    clock = Clock()
    busy = urllib.error.HTTPError('u', 429, 'Too Many Requests', {'retry-after': '30'}, None)
    get = _limited([busy, [advisory()]])
    assert len(ra.published_advisories('o/r', get, sleep=clock.sleep, now=clock.time)) == 1
    assert clock.slept == [30.0]


@pytest.mark.parametrize('error', [
    urllib.error.HTTPError('u', 403, 'Forbidden', {}, None),                                      # no limit named
    urllib.error.HTTPError('u', 403, 'Forbidden', {'x-ratelimit-remaining': '0'}, None),          # no reset time
    urllib.error.HTTPError('u', 403, 'Forbidden', {                                               # limit not spent
        'x-ratelimit-remaining': '412', 'x-ratelimit-reset': '1800000600'}, None),
    urllib.error.HTTPError('u', 404, 'Not Found', {'retry-after': '30'}, None),                   # not a limit
])
def test_a_refusal_that_names_no_wait_fails_at_once(error):
    clock = Clock()
    with pytest.raises(SystemExit, match='failing rather than'):
        ra.published_advisories('o/r', _limited([error]), sleep=clock.sleep, now=clock.time)
    assert clock.slept == []


def test_a_reset_time_already_past_waits_one_second():
    """GitHub's clock and the runner's are not the same clock: a reset a few seconds
    in the past is a short wait, not a negative one, which time.sleep refuses."""
    clock = Clock()
    get = _limited([_spent(-30, clock), [advisory()]])
    assert len(ra.published_advisories('o/r', get, sleep=clock.sleep, now=clock.time)) == 1
    assert clock.slept == [1.0]


def test_a_wait_longer_than_the_limit_fails_the_check():
    clock = Clock()
    with pytest.raises(SystemExit, match='rate limit is spent'):
        ra.published_advisories('o/r', _limited([_spent(ra.MAX_WAIT_SECONDS + 60, clock)]),
                                sleep=clock.sleep, now=clock.time)
    assert clock.slept == []


def test_a_limit_that_stays_spent_fails_after_the_last_wait():
    clock = Clock()
    answers = [_spent(10, clock) for _ in range(ra.WAITS + 1)]
    with pytest.raises(SystemExit, match='rate limit is spent'):
        ra.published_advisories('o/r', _limited(answers), sleep=clock.sleep, now=clock.time)
    assert len(clock.slept) == ra.WAITS


def test_an_answer_that_is_not_a_list_of_records_fails_the_check():
    with pytest.raises(SystemExit, match='not a list'):
        ra.published_advisories('owner/repo', lambda url: {'message': 'Moved'})


@pytest.mark.parametrize('ghsa, cve', [('GHSA-../../x', None), (None, None), ('GHSA-aaaa-bbbb-cccc', 'CVE-x')])
def test_an_id_this_check_would_report_is_checked_first(ghsa, cve):
    dists = [_dist('pkg', ['https://github.com/o/r'])]
    with pytest.raises(SystemExit, match='will not report'):
        ra.query_repositories(dists, lambda url: [advisory(ghsa, cve)])


def test_withdrawn_and_unpublished_records_are_not_counted():
    dists = [_dist('pkg', ['https://github.com/o/r'])]
    answer = [advisory('GHSA-aaaa-aaaa-aaaa', withdrawn_at='2026-01-01T00:00:00Z'),
              advisory('GHSA-bbbb-bbbb-bbbb', state='draft'),
              advisory('GHSA-cccc-cccc-cccc', 'CVE-2026-12345')]
    rows, read = ra.query_repositories(dists, lambda url: answer)
    assert rows == [('pkg', '1.0', 'GHSA-cccc-cccc-cccc', frozenset({'GHSA-cccc-cccc-cccc', 'CVE-2026-12345'}))]
    assert read['records'] == 1 and read['repositories'] == 1
    assert read['affected'] == ["GHSA-cccc-cccc-cccc (o/r) affects pkg: 1.0 is in '< 2.0' (patched: '2.0')"]


@pytest.mark.parametrize('token', ['t0ken-for-the-test', None])
def test_the_job_token_is_sent_when_there_is_one(monkeypatch, token):
    """About a hundred requests a run, and GitHub allows 60 an hour without a token."""
    sent = {}

    class Answer(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def urlopen(request, timeout):
        sent.update(request.header_items())
        return Answer(b'[]')
    if token:
        monkeypatch.setenv('GITHUB_TOKEN', token)
    else:
        monkeypatch.delenv('GITHUB_TOKEN', raising=False)
    monkeypatch.setattr(ra.urllib.request, 'urlopen', urlopen)
    assert ra._get('https://api.github.com/repos/o/r/security-advisories') == []
    assert sent.get('Authorization') == (f'Bearer {token}' if token else None)


@pytest.mark.parametrize('url', ['file:///etc/passwd', 'https://api.github.com.example.org/repos/o/r',
                                 'http://api.github.com/repos/o/r'])
def test_nothing_but_the_github_api_is_opened(monkeypatch, url):
    monkeypatch.setattr(ra.urllib.request, 'urlopen', lambda *a, **k: pytest.fail('opened ' + url))
    with pytest.raises(SystemExit, match='refusing to read'):
        ra._get(url)


# --- the check that runs in security-scan ---------------------------------------

def _captures(tmp_path, freeze, dists):
    (tmp_path / 'freeze.txt').write_text(freeze)
    (tmp_path / 'dists.json').write_text(json.dumps(dists))
    return ['check', str(tmp_path / 'freeze.txt'), str(tmp_path / 'dists.json')]


def test_the_check_takes_both_captures():
    with pytest.raises(SystemExit, match='Usage'):
        check.main(['check', 'freeze.txt'])


def test_a_missing_distributions_file_is_a_failure(tmp_path):
    argv = _captures(tmp_path, 'pkg==1.0\n', [])
    with pytest.raises(SystemExit, match='lost its subject'):
        check.main([*argv[:2], str(tmp_path / 'absent.json')])


@pytest.mark.parametrize('dists', [{}, [{'name': 'pkg', 'version': '1.0'}],
                                   [{'name': '', 'version': '1.0', 'urls': []}],
                                   [{'name': 'pkg', 'version': '1.0', 'urls': [None]}]])
def test_a_distributions_file_in_another_shape_is_a_failure(tmp_path, dists):
    with pytest.raises(SystemExit, match='is not a list of'):
        check.main(_captures(tmp_path, 'pkg==1.0\n', dists))


def test_two_captures_that_disagree_are_a_failure(tmp_path):
    argv = _captures(tmp_path, 'pkg==1.0\nother==2.0\n', [_dist('pkg', [], '1.1')])
    with pytest.raises(SystemExit, match='do not describe the same packages') as raised:
        check.main(argv)
    assert 'pkg==1.0 (freeze only)' in str(raised.value)
    assert 'pkg==1.1 (distributions only)' in str(raised.value)


def test_names_are_compared_as_pypi_compares_them():
    assert check.captures_disagree([('PyYAML', '6.0'), ('zope.interface', '7')],
                                   [_dist('pyyaml', [], '6.0'), _dist('zope-interface', [], '7')]) == []


def _run(monkeypatch, tmp_path, repository_rows, osv_rows=()):
    monkeypatch.setattr(check, 'query_osv', lambda packages: list(osv_rows))
    monkeypatch.setattr(check, 'query_repositories', lambda dists: (
        list(repository_rows), {'repositories': 1, 'records': len(repository_rows), 'elsewhere': {},
                                'affected': []}))
    return check.main(_captures(tmp_path, 'pkg==1.0\n', [_dist('pkg', ['https://github.com/o/r'])]))


def test_a_repository_advisory_nobody_wrote_down_fails_the_check(monkeypatch, tmp_path):
    rows = [('pkg', '1.0', 'GHSA-zzzz-zzzz-zzzz', frozenset({'GHSA-zzzz-zzzz-zzzz'}))]
    with pytest.raises(SystemExit, match='GHSA-zzzz-zzzz-zzzz'):
        _run(monkeypatch, tmp_path, rows)


def test_a_repository_advisory_in_security_md_passes(monkeypatch, tmp_path):
    documented = sorted(_load('check_advisories').documented_advisories())[0]
    assert _run(monkeypatch, tmp_path, [('pkg', '1.0', documented, frozenset({documented}))]) == 0


def test_the_same_flaw_from_osv_and_from_the_repository_counts_once(monkeypatch, tmp_path, capsys):
    osv = [('pkg', '1.0', 'PYSEC-2026-1', frozenset({'PYSEC-2026-1', 'CVE-2026-99999'}))]
    repository = [('pkg', '1.0', 'GHSA-zzzz-zzzz-zzzz', frozenset({'GHSA-zzzz-zzzz-zzzz', 'CVE-2026-99999'}))]
    with pytest.raises(SystemExit, match=r'\n1 advisory'):
        _run(monkeypatch, tmp_path, repository, osv)
    assert '1 OSV and 1 repository advisory record(s) -> 1 distinct' in capsys.readouterr().out


# --- what reads the image -------------------------------------------------------

def test_the_description_runs_from_stdin_as_security_scan_feeds_it():
    """The image holds no copy of the script, so CI pipes it into `python -`."""
    done = subprocess.run([sys.executable, '-I', '-'], input=(REPO / 'scripts' / 'describe_installed_distributions.py')
                          .read_text(), capture_output=True, text=True, check=True)
    found = json.loads(done.stdout)
    import importlib.metadata
    mine = {d['name'].lower(): d for d in found}
    assert mine['packaging']['version'] == importlib.metadata.version('packaging')
    assert any('github.com/pypa/packaging' in url for url in mine['packaging']['urls'])
    assert [d['name'].lower() for d in found] == sorted(d['name'].lower() for d in found)


def test_project_urls_are_read_after_their_label(monkeypatch):
    class Metadata(dict):
        def get_all(self, key):
            return ['Source, https://github.com/o/r', 'Funding, https://github.com/sponsors/o']

    class Distribution:
        version = '1.0'
        metadata = Metadata({'Name': 'pkg', 'Home-page': 'https://example.org'})
    monkeypatch.setattr(describe.importlib.metadata, 'distributions', lambda: [Distribution()])
    assert describe.describe() == [{'name': 'pkg', 'version': '1.0', 'urls': [
        'https://example.org', 'https://github.com/o/r', 'https://github.com/sponsors/o']}]


def test_security_scan_captures_both_from_the_image_and_reads_with_the_job_token():
    import yaml
    workflow = yaml.safe_load((REPO / '.github' / 'workflows' / 'docker-multiplatform.yml').read_text())
    steps = workflow['jobs']['security-scan']['steps']
    runs = [s.get('run') or '' for s in steps]
    capture = next(i for i, run in enumerate(runs) if 'scripts/describe_installed_distributions.py' in run)
    assert 'certmate:scan' in runs[capture] and '--network none' in runs[capture]
    assert '> resolved-distributions.json' in runs[capture]
    gate = next(i for i, run in enumerate(runs) if 'scripts/check_resolved_advisories.py' in run)
    assert 'resolved-requirements.txt resolved-distributions.json' in runs[gate]
    assert steps[gate].get('env', {}).get('GITHUB_TOKEN') == '${{ github.token }}'
    python = next(i for i, s in enumerate(steps) if 'actions/setup-python@' in (s.get('uses') or ''))
    install = next(i for i, run in enumerate(runs) if '--require-hashes -r requirements-build.lock' in run)
    assert capture < gate and python < install < gate
    assert runs[gate].startswith('python ')       # the set-up one, not the runner's python3
