"""The crypto report names a certificate whose subject has no CN.

certbot asks for its names in the SAN only, so a certificate CertMate issued can have
an empty subject. Measured on 2026-12-07 on the e2e bench: subject_cn was null for the
certificates issued there, and the report page wrote "(no CN)" on each of their rows.
Each asset now carries a name: the subject CN, else the first DNS name, else the
domain CertMate manages it under. subject_cn itself still says what the subject holds.
"""
import csv
import io

import pytest

from modules.core.crypto_report import build_crypto_report, report_to_csv

pytestmark = [pytest.mark.unit]

P384 = {'type': 'ECDSA', 'size': 384, 'curve': 'secp384r1'}


def _record(**fields):
    return {'fingerprint': 'ab' * 32, 'key': P384, 'signature_algorithm': 'ecdsa-with-SHA384',
            'chain_cas': None, **fields}


@pytest.mark.parametrize('fields, name', [
    ({'subject_cn': 'cn.example', 'san_dns': ['san.example']}, 'cn.example'),
    ({'subject_cn': None, 'san_dns': ['san.example', 'www.san.example']}, 'san.example'),
    ({'subject_cn': None, 'san_dns': [], 'managed_domain': 'managed.example'}, 'managed.example'),
    ({'subject_cn': None, 'san_dns': []}, None),
])
def test_the_name_is_the_cn_else_the_first_dns_name_else_the_domain(fields, name):
    asset = build_crypto_report([_record(**fields)])['assets'][0]

    assert asset['name'] == name
    assert asset['subject_cn'] == fields['subject_cn']


def test_the_csv_carries_the_name_in_its_last_column():
    report = build_crypto_report([_record(subject_cn=None, san_dns=['p256-test.certmate.org'])])
    reader = csv.DictReader(io.StringIO(report_to_csv(report)))
    row = next(reader)

    assert reader.fieldnames[0] == 'subject_cn'
    assert reader.fieldnames[-1] == 'name'
    assert row['name'] == 'p256-test.certmate.org'
    assert row['subject_cn'] == ''
