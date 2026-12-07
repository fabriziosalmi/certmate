"""The fuzz job keeps what it finds out of the public log.

The repository is public, and so are its Actions logs and artifacts. An input that
breaks fuzz/name_scope.py's property is a vulnerability nobody has reported yet, so
fuzz/run_silently.sh sends everything the fuzzer prints to a temporary log, encrypts the
log and the input with age to the key in fuzz/crash-recipient.txt, and prints a sentence
that names nothing. These tests run the script with a fake fuzzer and a fake age on the
PATH, so they need neither Atheris nor age, and read the workflow for what it uploads.
"""
import os
import pathlib
import re
import shutil
import stat
import subprocess

import pytest
import yaml

pytestmark = [pytest.mark.unit]

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / '.github' / 'workflows' / 'fuzz.yml'
SECRET = 'https://other.example/x.team.example'


def _executable(path, text):
    path.write_text(text, encoding='utf-8')
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


@pytest.fixture
def run(tmp_path):
    """Run fuzz/run_silently.sh in a copy of fuzz/, with a fake fuzzer that exits *status*."""
    if shutil.which('bash') is None:
        pytest.skip('bash is not installed')
    shutil.copytree(ROOT / 'fuzz', tmp_path / 'fuzz')
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()

    def _run(status, age_works=True):
        _executable(bin_dir / 'python', (
            '#!/bin/sh\n'
            f'echo "AssertionError: \'{SECRET}\' passes the scope check"\n'
            f'echo "{SECRET}" > "$(echo "$@" | sed -n \'s/.*-artifact_prefix=\\([^ ]*\\).*/\\1/p\')crash-1"\n'
            'echo "Done 42 runs in 1 second(s)"\n'
            f'exit {status}\n'))
        # A fake age that "encrypts" by prefixing a marker, so the test can see what went in.
        _executable(bin_dir / 'age', (
            '#!/bin/sh\n'
            + ('' if age_works else 'exit 1\n')
            + 'while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done\n'
            'printf "AGE-ENCRYPTED\\n" > "$out"; cat >> "$out"\n'))
        env = dict(os.environ, PATH=f'{bin_dir}{os.pathsep}{os.environ["PATH"]}')
        out = tmp_path / 'finding.age'
        result = subprocess.run(['bash', 'fuzz/run_silently.sh', '5', 'fuzz/crash-recipient.txt', str(out)],
                                cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
        return result, out

    return _run


def test_a_clean_run_says_how_many_inputs_and_passes(run):
    result, out = run(0)
    assert result.returncode == 0
    assert result.stdout.strip() == 'fuzz: 42 inputs in 5s, nothing found'
    assert not out.exists()


def test_a_finding_fails_the_job_names_nothing_and_is_kept_encrypted(run):
    result, out = run(77)
    assert result.returncode == 1
    assert SECRET not in result.stdout + result.stderr
    assert 'scope check' not in result.stdout + result.stderr
    assert 'encrypted' in result.stdout
    data = out.read_bytes()
    assert data.startswith(b'AGE-ENCRYPTED\n')
    # What went to age is the log and the input, as a gzip archive.
    import gzip
    import io
    import tarfile
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data[len(b'AGE-ENCRYPTED\n'):]))) as archive:
        names = archive.getnames()
        log = archive.extractfile('fuzz.log').read().decode()
    assert 'fuzz.log' in names and any(n.startswith('found/crash-') for n in names)
    assert SECRET in log


def test_when_encryption_fails_nothing_is_printed_or_kept(run):
    result, out = run(77, age_works=False)
    assert result.returncode == 2
    assert SECRET not in result.stdout + result.stderr
    assert not out.exists() or out.read_bytes() == b''


def test_the_recipient_is_one_age_public_key():
    keys = [line for line in (ROOT / 'fuzz' / 'crash-recipient.txt').read_text(encoding='utf-8').splitlines()
            if line and not line.startswith('#')]
    assert len(keys) == 1 and re.fullmatch(r'age1[02-9ac-hj-np-z]{58}', keys[0]), keys


def _steps():
    return yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))['jobs']['name-scope']['steps']


def test_the_job_fuzzes_through_the_silent_script_only():
    runs = [step.get('run', '') for step in _steps()]
    fuzzing = [r for r in runs if 'fuzz/' in r]
    assert fuzzing == ['bash fuzz/run_silently.sh "$SECONDS_TO_RUN" fuzz/crash-recipient.txt '
                       '"$RUNNER_TEMP/fuzz-finding.age"']
    assert not any('name_scope.py' in r or 'cat ' in r for r in runs)


def test_the_only_artifact_is_the_encrypted_file():
    uploads = [step for step in _steps() if 'upload-artifact' in step.get('uses', '')]
    assert len(uploads) == 1
    assert uploads[0]['with']['path'].endswith('/fuzz-finding.age')


def test_the_workflow_reads_only_and_pins_its_actions():
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))
    assert workflow['permissions'] == {'contents': 'read'}
    for step in _steps():
        if 'uses' in step:
            assert re.search(r'@[0-9a-f]{40}$', step['uses']), step['uses']
