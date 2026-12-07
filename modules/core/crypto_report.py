"""Cryptographic algorithm inventory & readiness report (#473).

Operators increasingly need to know which of their certificates and keys use
legacy cryptography (RSA, elliptic-curve) and how that maps against published
deprecation / crypto-agility timelines — the prerequisite for any migration
planning. CertMate already has the raw data once the inventory exists; this
module turns it into a report.

Framed strictly as **inventory / readiness**: it classifies and counts what is
deployed. It does NOT change issuance and says nothing about issuing
post-quantum certificates.

The classification is deliberately **data-driven** (see
:data:`KEY_RULES` / :data:`SIGNATURE_RULES` / :data:`DEPRECATION_NOTES`) so new
algorithms — SLH-DSA, composite / hybrid certificates — can be added by
extending a table, without touching the reporting logic.

Pure and offline: :func:`build_crypto_report` takes inventory records and
returns a JSON-safe report; :func:`report_to_csv` renders the per-asset table as
CSV. No Flask, no SQLite.
"""

import csv
import io

# Classification vocabulary (severity order, worst first).
CLASS_WEAK = 'weak'            # below any acceptable bar — act now
CLASS_ACCEPTABLE = 'acceptable'  # fine classically, but quantum-vulnerable
CLASS_MODERN = 'modern'       # modern classical (EdDSA)
CLASS_PQC = 'pqc'             # post-quantum (ML-DSA, #1587)
CLASS_UNKNOWN = 'unknown'

# Elliptic curves considered acceptable strength (P-256 and up; include the
# OpenSSL alias prime256v1 for secp256r1).
_EC_ACCEPTABLE = {'secp256r1', 'prime256v1', 'secp384r1', 'secp521r1'}

# Minimum acceptable RSA modulus size.
_RSA_MIN = 2048

# Post-quantum key algorithm names, as cert_probe names them: ML-DSA (FIPS 204, RFC 9881).
# A key here is CLASS_PQC; whether the certificate is quantum-safe also depends on what
# signed it (see _quantum_exposure). Extend as other algorithms land.
PQC_KEY_TYPES = {'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'}
_PQC_KEY_TYPES_UPPER = {name.upper() for name in PQC_KEY_TYPES}


def _classify_key(key_type, key_size, curve):
    """Return (classification, quantum_vulnerable, detail) for a public key."""
    ktype = (key_type or '').strip()
    upper = ktype.upper()

    if upper in _PQC_KEY_TYPES_UPPER:
        return CLASS_PQC, False, f'{ktype} (post-quantum)'
    if upper == 'RSA':
        if key_size and key_size < _RSA_MIN:
            return CLASS_WEAK, True, f'RSA {key_size}-bit is below {_RSA_MIN}-bit'
        return CLASS_ACCEPTABLE, True, f'RSA {key_size or "?"}-bit'
    if upper in ('ECDSA', 'EC', 'ECDH'):
        c = (curve or '').lower()
        if c and c not in _EC_ACCEPTABLE:
            return CLASS_WEAK, True, f'elliptic curve {curve} below P-256'
        return CLASS_ACCEPTABLE, True, f'elliptic curve {curve or "?"}'
    if upper in ('ED25519', 'ED448'):
        return CLASS_MODERN, True, ktype
    if upper == 'DSA':
        return CLASS_WEAK, True, 'DSA is deprecated'
    # Not False: an algorithm this table does not know is not thereby quantum-safe. False
    # read as "safe" and was counted that way, so an algorithm the probe cannot name looked
    # safe for the wrong reason. None is "not known", counted apart.
    return CLASS_UNKNOWN, None, ktype or 'unknown key algorithm'


# Signature-hash rules, matched as case-insensitive substrings of the
# certificate's signatureAlgorithm (e.g. "sha256WithRSAEncryption",
# "ecdsa-with-SHA384"). First match wins; order matters.
SIGNATURE_RULES = (
    # ML-DSA signs the message itself, with no separate hash: "ML-DSA-65" -> "mldsa65".
    ('mldsa', CLASS_PQC),
    ('md5', CLASS_WEAK),
    ('sha1', CLASS_WEAK),
    ('sha224', CLASS_ACCEPTABLE),
    ('sha256', CLASS_ACCEPTABLE),
    ('sha384', CLASS_ACCEPTABLE),
    ('sha512', CLASS_ACCEPTABLE),
    ('ed25519', CLASS_MODERN),
    ('ed448', CLASS_MODERN),
)

# Informational deprecation / migration notes, keyed by classification bucket.
DEPRECATION_NOTES = {
    CLASS_WEAK: 'Below current strength baselines — replace as soon as possible.',
    # The dates are NIST IR 8547 (Final, October 2026), Table 2. An EU date stood here that no
    # primary source in hand states; it goes back only with the text that does.
    CLASS_ACCEPTABLE: ('Classically strong but quantum-vulnerable: NIST IR 8547 deprecates '
                       'RSA and ECDSA after 2030 and disallows them after 2035. Inventory for '
                       'post-quantum migration.'),
    CLASS_MODERN: ('Modern classical algorithm, still quantum-vulnerable: NIST IR 8547 deprecates '
                   'EdDSA after 2030 and disallows it after 2035. Track for post-quantum migration.'),
    CLASS_PQC: 'Post-quantum algorithm.',
    CLASS_UNKNOWN: 'Algorithm not recognised; review manually.',
}

# Chrome's P-256 CA rule, announced by the Chrome Root Program on 2026-12-03: from this
# instant, Chrome 164 and later block a TLS server certificate whose chain to a root in
# the Chrome Root Store has a CA certificate (root, intermediate or cross-certificate)
# with an ECDSA P-256 key, whenever the certificate was issued. The leaf's own key does
# not count. A private CA's root is not in the Chrome Root Store, so it is not affected.
CHROME_P256_CA_CUTOFF = '2027-03-15T00:00:00Z'
_P256_NAMES = {'secp256r1', 'prime256v1'}
CHROME_P256_CA_NOTE = (
    'Chrome 164 and later block this certificate from 2027-03-15 00:00 UTC if its chain leads '
    'to a root in the Chrome Root Store: a CA certificate above it has an ECDSA P-256 key. '
    'Renewing from the same CA chain does not help; get one whose CA certificates have no '
    'P-256 key. A private CA is not affected.')
CHROME_P256_PRIVATE_NOTE = (
    'A CA certificate above it has an ECDSA P-256 key, but its chain does not lead to a '
    'public root (Mozilla\'s root store, which holds nearly the same roots as Chrome\'s): '
    'a private CA is not affected by Chrome\'s P-256 CA rule.')


def _chain_is_private(chain_cas):
    """Whether every CA certificate seen was checked and none is, or is signed by, a public root.

    A chain recorded before the check existed has no ``under_public_root``; it is not
    called private, so it is still counted as caught until it is seen again."""
    flags = [(entry or {}).get('under_public_root') for entry in chain_cas or []]
    return bool(flags) and all(flag is False for flag in flags)


def _display_name(record):
    """What to call a certificate: its subject CN, else its first DNS name, else its domain.

    A certificate certbot asked for has its names in the SAN only, with an empty
    subject, so the CN alone left most rows of a CertMate inventory unnamed."""
    sans = record.get('san_dns') or []
    return (record.get('subject_cn') or (sans[0] if sans else None)
            or record.get('managed_domain'))


def _p256_cas(chain_cas):
    """The names of the CA certificates with a P-256 key, or None when no chain was seen."""
    if not chain_cas:
        return None
    found = []
    for entry in chain_cas:
        key = (entry or {}).get('key') or {}
        if (key.get('curve') or '').lower() in _P256_NAMES:
            found.append(entry.get('subject_cn') or entry.get('fingerprint_sha256') or '?')
    return found


# Alias for external callers wanting to introspect/extend key rules.
KEY_RULES = {
    'rsa_min_bits': _RSA_MIN,
    'ec_acceptable_curves': sorted(_EC_ACCEPTABLE),
    'modern_key_types': ['Ed25519', 'Ed448'],
    'pqc_key_types': sorted(PQC_KEY_TYPES),
}


def _classify_signature(sig_algo):
    # Normalise separators so hyphenated/underscored renderings ("sha-256",
    # "ecdsa_with_sha384") still match the substring rules.
    text = (sig_algo or '').lower().replace('-', '').replace('_', '')
    for needle, cls in SIGNATURE_RULES:
        if needle in text:
            return cls
    return CLASS_UNKNOWN


_CLASSICAL = (CLASS_WEAK, CLASS_ACCEPTABLE, CLASS_MODERN)


def _quantum_exposure(key_class, key_vulnerable, key_detail, sig, sig_class):
    """(quantum_vulnerable, detail) of the certificate as a whole, key and signature.

    A certificate is quantum-safe only if both are: an ML-DSA key signed by an RSA or ECDSA CA
    can be forged by forging the CA's signature, and an RSA key signed by an ML-DSA CA can be
    impersonated by breaking the key. The detail says which part is classical.
    """
    if key_class != CLASS_PQC:
        if key_vulnerable and sig_class == CLASS_PQC:
            return True, f'{key_detail}; the signature ({sig}) is post-quantum, the key is classical'
        return key_vulnerable, key_detail
    if sig_class == CLASS_PQC:
        return False, f'{key_detail}, signed with {sig}'
    if sig_class in _CLASSICAL:
        return True, f'{key_detail}, but the signature ({sig}) is classical and quantum-vulnerable'
    # The signature is missing or not recognised: the key alone does not make the certificate safe.
    return None, f'{key_detail}; the signature ({sig or "not recorded"}) is not recognised'


def _key_label(key):
    ktype = key.get('type') or 'unknown'
    if key.get('curve'):
        return f'{ktype} {key["curve"]}'
    if key.get('size'):
        return f'{ktype} {key["size"]}'
    return ktype


def build_crypto_report(records, generated_at=None):
    """Build the algorithm inventory / readiness report from inventory records.

    Returns a JSON-safe dict: overall counts, breakdowns by key algorithm,
    signature algorithm and classification, the quantum-vulnerable total, and a
    per-asset list (each with its classification + deprecation note). Every
    certificate — managed and discovered alike — is counted.
    """
    report = {
        'generated_at': generated_at,
        'total': 0,
        'quantum_vulnerable': 0,
        # Certificates whose key algorithm the table does not know: neither vulnerable nor safe.
        'quantum_vulnerability_unknown': 0,
        'by_key_algorithm': {},
        'by_signature_algorithm': {},
        'by_classification': {
            CLASS_WEAK: 0, CLASS_ACCEPTABLE: 0, CLASS_MODERN: 0,
            CLASS_PQC: 0, CLASS_UNKNOWN: 0,
        },
        # Chrome's P-256 CA rule: certificates with a P-256 CA key in the chain last seen
        # above them that leads to a public root, those whose chain leads to a private
        # root (not affected), and those with no chain seen, which this cannot judge.
        'chrome_p256_ca_cutoff': CHROME_P256_CA_CUTOFF,
        'chrome_p256_ca': 0,
        'chrome_p256_ca_private': 0,
        'chrome_p256_ca_unknown': 0,
        'assets': [],
    }

    for record in records:
        key = record.get('key') or {}
        classification, quantum_vulnerable, detail = _classify_key(
            key.get('type'), key.get('size'), key.get('curve')
        )
        sig = record.get('signature_algorithm')
        # An asset's overall classification is the worse of key and signature —
        # but a MISSING signature must not drag a known-good key down to
        # "unknown"; only a present (and possibly weak/unrecognised) signature
        # participates.
        if sig:
            sig_class = _classify_signature(sig)
            # An UNKNOWN (present but unrecognised) signature must not dominate a
            # known-good key: only a concretely-classified signature (notably a
            # WEAK one like SHA-1) participates in the worst-of aggregation.
            if sig_class == CLASS_UNKNOWN:
                overall = classification
            else:
                overall = _worst(classification, sig_class)
        else:
            sig_class = None
            overall = classification

        quantum_vulnerable, detail = _quantum_exposure(
            classification, quantum_vulnerable, detail, sig, sig_class)
        key_label = _key_label(key)
        report['total'] += 1
        if quantum_vulnerable:
            report['quantum_vulnerable'] += 1
        elif quantum_vulnerable is None:
            report['quantum_vulnerability_unknown'] += 1
        report['by_key_algorithm'][key_label] = report['by_key_algorithm'].get(key_label, 0) + 1
        if sig:
            report['by_signature_algorithm'][sig] = report['by_signature_algorithm'].get(sig, 0) + 1
        report['by_classification'][overall] = report['by_classification'].get(overall, 0) + 1

        p256_cas = _p256_cas(record.get('chain_cas'))
        p256_private = bool(p256_cas) and _chain_is_private(record.get('chain_cas'))
        if p256_cas is None:
            report['chrome_p256_ca_unknown'] += 1
        elif p256_private:
            report['chrome_p256_ca_private'] += 1
        elif p256_cas:
            report['chrome_p256_ca'] += 1

        report['assets'].append({
            'fingerprint': record.get('fingerprint'),
            'subject_cn': record.get('subject_cn'),
            'name': _display_name(record),
            'key_algorithm': key.get('type'),
            'key_size': key.get('size'),
            'key_curve': key.get('curve'),
            'signature_algorithm': sig,
            'classification': overall,
            'key_classification': classification,
            'signature_classification': sig_class,
            'quantum_vulnerable': quantum_vulnerable,
            'detail': detail,
            'deprecation': DEPRECATION_NOTES.get(overall),
            'managed': bool(record.get('managed')),
            'source': record.get('source'),
            'not_after': record.get('not_after'),
            # None: no CA certificate was seen above it. [] : none of them is P-256.
            'p256_ca_in_chain': p256_cas,
            # True: the P-256 CA certificates lead to a private root, which the rule does not reach.
            'p256_ca_private': p256_private,
            'chrome_p256_ca_note': (CHROME_P256_PRIVATE_NOTE if p256_private
                                    else CHROME_P256_CA_NOTE if p256_cas else None),
        })

    return report


# Classification severity for "worst wins" (higher = worse).
_SEVERITY = {
    CLASS_PQC: 0, CLASS_MODERN: 1, CLASS_ACCEPTABLE: 2,
    CLASS_UNKNOWN: 3, CLASS_WEAK: 4,
}


def _worst(a, b):
    return a if _SEVERITY.get(a, 3) >= _SEVERITY.get(b, 3) else b


_CSV_COLUMNS = (
    'subject_cn', 'fingerprint', 'key_algorithm', 'key_size', 'key_curve',
    'signature_algorithm', 'classification', 'quantum_vulnerable', 'managed',
    'source', 'not_after', 'deprecation', 'p256_ca_in_chain',
    # Last, so a reader that takes the columns by position is not shifted.
    'name',
)


def _csv_safe(value):
    """Neutralise spreadsheet formula injection in a CSV cell.

    Inventory fields (subject CN, SAN-derived labels, signature algorithm) come
    from probed / CT-log certificates — i.e. attacker-influenced strings. A cell
    beginning with ``= + - @`` (or a tab/CR that some apps also treat as a
    formula lead) is executed by Excel/LibreOffice/Sheets on open, so prefix a
    single quote to force literal text. Applied only to string cells.
    """
    if isinstance(value, str) and value and value[0] in ('=', '+', '-', '@', '\t', '\r'):
        return "'" + value
    return value


def report_to_csv(report):
    """Render the report's per-asset table as a CSV string (formula-injection safe)."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_CSV_COLUMNS, extrasaction='ignore')
    writer.writeheader()
    for asset in report.get('assets', []):
        row = {k: _csv_safe(asset.get(k)) for k in _CSV_COLUMNS}
        if asset.get('quantum_vulnerable') is None:
            row['quantum_vulnerable'] = 'unknown'   # not the empty cell None would give
        p256 = asset.get('p256_ca_in_chain')
        # 'no chain seen' and 'none' are different answers; a list is joined into one cell.
        row['p256_ca_in_chain'] = ('no chain seen' if p256 is None
                                   else _csv_safe('; '.join(p256)) if p256 else 'none')
        if p256 and asset.get('p256_ca_private'):
            row['p256_ca_in_chain'] += ' (private CA, not affected)'
        writer.writerow(row)
    return buf.getvalue()
