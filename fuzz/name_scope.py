"""Fuzz the rule behind GHSA-rgmr-28xv-x42h: a name in a key's scope is issued as a name in that scope.

A create or reissue takes each requested name, checks it against the API key's
scope (AuthManager.domain_matches_scope) and issues what validate_domain returns
for it. Before #1572 the two read one string as two names: validate_domain keeps
the host of a URL, so "https://other.example/x.team.example" ended like a name
in *.team.example, passed the check, and was issued as other.example.

The property: for every input, once the name has been through what a create does
to it (cert_service._as_issued), if the scope check accepts it then the name that
is issued is in the scope, judged by an oracle written here and not by the
function under test.

Run it with Atheris, which has wheels for Linux x86_64 only (docs/testing.md has the
Docker line for a Mac). The first directory is where new inputs are written, so copy the
corpus there rather than fuzzing into the repository:

    mkdir -p /tmp/corpus && cp fuzz/corpus/name_scope/* /tmp/corpus/
    python fuzz/name_scope.py /tmp/corpus fuzz/regressions/name_scope \
        -dict=fuzz/name_scope.dict -max_len=256 -len_control=0 -use_value_profile=1 \
        -max_total_time=600

-max_len and -len_control because the shortest failing input is longer than the
longest seed; -use_value_profile because the bug sits behind string comparisons. Pointed
at v2.60.0, the release before the fix, five runs with these flags each failed within 8
seconds; without the last two, one run in five did within 60. On the fixed code, three
runs of 120 seconds (16.9 million inputs) found nothing.

`check` needs no Atheris: tests/test_the_name_scope_fuzz_property.py runs it on
the corpus and on the inputs that broke it, in the ordinary suite.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# The scopes a key can have, each with the oracle for "this issued name is in it".
SCOPES = (
    (['*.team.example'], lambda name: name == '*.team.example'
        or (name.endswith('.team.example') and not name.startswith('*.'))),
    (['team.example'], lambda name: name == 'team.example'),
    (['*.team.example', 'team.example'], lambda name: name in ('team.example', '*.team.example')
        or (name.endswith('.team.example') and not name.startswith('*.'))),
)


def _modules():
    from modules.core import cert_service
    from modules.core.auth import AuthManager
    from modules.core.utils import validate_domain
    # Before #1572 there was no _as_issued: the name went to the check as it was sent.
    as_issued = getattr(cert_service, '_as_issued', lambda names: list(names))
    return as_issued, AuthManager.domain_matches_scope, validate_domain


def check(name, modules=None):
    """Raise AssertionError when *name* passes the scope check and is issued outside it."""
    as_issued, matches_scope, validate_domain = modules or _modules()
    checked = as_issued([name])[0]
    ok, issued = validate_domain(checked)
    if not ok:
        return  # issuance refuses it: nothing is issued
    for scope, in_scope in SCOPES:
        if matches_scope(checked, scope) and not in_scope(issued):
            raise AssertionError(f'{name!r} passes the scope check for {scope} and is issued as {issued!r}')


def main():
    import atheris

    with atheris.instrument_imports(include=['modules.core.auth', 'modules.core.utils',
                                             'modules.core.cert_service']):
        modules = _modules()

    def one_input(data):
        # latin-1 maps every byte to one character, so the dictionary's tokens and
        # the corpus files reach the check as they are written.
        check(data[:300].decode('latin-1'), modules)

    atheris.Setup(sys.argv, one_input)
    atheris.Fuzz()


if __name__ == '__main__':
    main()
