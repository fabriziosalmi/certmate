"""The property fuzz/name_scope.py fuzzes holds in the ordinary suite, and catches GHSA-rgmr.

fuzz/name_scope.py checks that a name the scope check accepts is issued as a name in
that scope (GHSA-rgmr-28xv-x42h, fixed in #1572). Atheris runs it outside this suite;
here the same check runs without Atheris on every input the fuzzer starts from, and on
the inputs that broke v2.60.0, the release before the fix, when the fuzzer was pointed at
it (each found within 8 seconds of starting).

The fix has two layers, and either alone keeps every one of those inputs in scope: a
create replaces a name with the one it is issued as (cert_service._as_issued), and the
scope check compares bare names only (auth._is_bare_name). With both taken out, the
code is as it was before #1572, and the check has to fail on every regression input.
"""
import importlib.util
import pathlib
import re

import pytest

from modules.core import auth, cert_service

pytestmark = [pytest.mark.unit]

ROOT = pathlib.Path(__file__).resolve().parent.parent
FUZZ = ROOT / 'fuzz'


def _harness():
    spec = importlib.util.spec_from_file_location('name_scope_fuzz', FUZZ / 'name_scope.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


harness = _harness()


def _inputs(directory):
    files = sorted((FUZZ / directory / 'name_scope').iterdir())
    return [pytest.param(path.read_bytes().decode('latin-1'), id=path.name) for path in files]


CORPUS = _inputs('corpus')
REGRESSIONS = _inputs('regressions')


def test_there_are_inputs_to_check():
    """CONTROL: a parametrisation over an empty directory is skipped, not failed."""
    assert len(CORPUS) >= 10 and len(REGRESSIONS) >= 5


@pytest.mark.parametrize('name', CORPUS + REGRESSIONS)
def test_every_input_is_issued_inside_the_scope_that_accepts_it(name):
    harness.check(name)


def _without_as_issued(monkeypatch):
    monkeypatch.setattr(cert_service, '_as_issued', lambda names: list(names))


def _without_bare_names(monkeypatch):
    monkeypatch.setattr(auth, '_is_bare_name', lambda name: True)


@pytest.mark.parametrize('name', REGRESSIONS)
def test_with_both_layers_out_the_check_fails_as_v2_60_0_did(monkeypatch, name):
    _without_as_issued(monkeypatch)
    _without_bare_names(monkeypatch)
    with pytest.raises(AssertionError, match='passes the scope check'):
        harness.check(name)


@pytest.mark.parametrize('remove', [_without_as_issued, _without_bare_names], ids=['as_issued', 'bare_names'])
@pytest.mark.parametrize('name', REGRESSIONS)
def test_either_layer_alone_keeps_the_name_in_scope(monkeypatch, remove, name):
    remove(monkeypatch)
    harness.check(name)


def test_the_oracle_is_not_the_function_under_test():
    """An issued name outside the scope is caught even when the scope check is fooled
    into agreeing with it: the oracle is written in the harness."""
    for scope, in_scope in harness.SCOPES:
        assert not in_scope('other.example'), scope
        assert not in_scope('*.deeper.team.example'), scope
    assert harness.SCOPES[0][1]('a.team.example')
    assert harness.SCOPES[1][1]('team.example')


def test_the_dictionary_is_quoted_tokens():
    lines = [line for line in (FUZZ / 'name_scope.dict').read_text(encoding='utf-8').splitlines() if line.strip()]
    assert lines and all(line.startswith('"') and line.endswith('"') for line in lines)


def test_a_scope_check_that_accepts_everything_is_caught(monkeypatch):
    """The oracle judges the issued name itself: were it to ask the scope check again,
    a check that accepted every name would agree with itself and nothing would fail."""
    monkeypatch.setattr(auth.AuthManager, 'domain_matches_scope', staticmethod(lambda domain, scope: True))
    with pytest.raises(AssertionError, match=re.escape("issued as 'other.example'")):
        harness.check('other.example')
