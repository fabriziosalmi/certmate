"""Reading a field out of a JSON request body, without guessing what it meant.

`bool(value)` is not "parse a boolean": in Python every non-empty string is
true, so ``bool("false")`` is True. A client that sends a boolean as a string —
trivial in a shell, in an Ansible or Terraform template, or from an agent
filling a tool schema by hand — asked for one thing and got its opposite, with
a 200.

`resources_backup.py` found this once, for `include_secrets`, where the
opposite meant a backup carrying every private key in plaintext instead of the
masked archive the caller asked for. This is that rule, in one place, for every
boolean the API reads: a JSON boolean is accepted, its absence falls back to the
documented default, and anything else is refused rather than interpreted.
"""


def json_bool(data, field, default=None):
    """Read *field* from *data* as a JSON boolean.

    Returns ``(value, None)`` for a real boolean or an absent field (which
    yields *default*), and ``(None, message)`` for anything else — a string, a
    number, null — so the caller can answer 400 with the message.

    ``default=None`` means the field is required: absent is an error too.
    """
    if not isinstance(data, dict) or field not in data:
        if default is None:
            return None, f'{field} is required and must be a JSON boolean (true or false)'
        return default, None
    value = data[field]
    if isinstance(value, bool):
        return value, None
    return None, (
        f'{field} must be a JSON boolean (true or false), not '
        f'{_describe(value)}. It is read as written: a string is not a boolean, '
        'so "false" would otherwise mean true.'
    )


def _describe(value):
    if value is None:
        return 'null'
    if isinstance(value, str):
        return f'the string {value!r}'
    return f'{type(value).__name__} {value!r}'


def json_list(data, field):
    """*field* of *data* as a list. Absent, null and empty are an empty list; a value that is not
    a list raises ValueError, which a route answers as a 400.

    `for raw in (config.get('endpoints') or [])` iterates whatever it is given, so a number was a
    500 (TypeError) and a string was read one character at a time ("empty host in endpoint ':'").
    """
    value = data.get(field)
    if not value:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError(f'{field} must be a list, not {_describe(value)}')
    return list(value)


def json_number(data, field, default, cast=float):
    """*field* of *data* as a number, with *default* when it is absent.

    null, a string that is not a number and anything else *cast* refuses raise ValueError with a
    message that names the field; `int(None)` was a 500, and `int('many')` a 400 that said
    "invalid literal for int() with base 10".
    """
    value = data.get(field, default)
    try:
        if value is None:
            raise TypeError
        return cast(value)
    except (TypeError, ValueError):
        raise ValueError(f'{field} must be a number, not {_describe(value)}') from None


def json_booleans(**fields):
    """Decorator: refuse a request whose boolean fields are not booleans.

    ``@json_booleans(force=False)`` validates ``force`` before the view runs
    and leaves the parsed value in ``request.json_booleans['force']``; an
    absent field takes the default given here. A view therefore reads a value
    that is already a boolean, and does not grow a branch for the refusal —
    which matters, because the closures these views live in carry a complexity
    budget that only comes down.

    Returns ``({'error': ..., 'code': 'INVALID_REQUEST'}, 400)``, which Flask
    and flask-restx both serialise the same way.
    """
    from functools import wraps

    from flask import request

    def decorator(view):
        @wraps(view)
        def guarded(*args, **kwargs):
            data = request.get_json(silent=True)
            parsed = {}
            for name, default in fields.items():
                value, err = json_bool(data, name, default=default)
                if err:
                    return {'error': err, 'code': 'INVALID_REQUEST'}, 400
                parsed[name] = value
            request.json_booleans = parsed
            return view(*args, **kwargs)
        return guarded
    return decorator


NOT_A_JSON_OBJECT = 'Request body must be a JSON object sent as application/json'


def json_object_body(view):
    """Decorator: refuse a request whose body is not a JSON object sent as application/json.

    A view that read its body with ``api.payload`` inside its error handler
    turned a body sent without a JSON content type, or malformed JSON, into a
    500 (#1577). This answers ``({'error': ..., 'code': 'INVALID_REQUEST'}, 400)``
    before the view runs, so the view reads ``request.get_json(silent=True)``,
    which is then a dict, without a branch of its own: the closures these views
    live in carry a complexity budget that only comes down.
    """
    from functools import wraps

    from flask import request

    @wraps(view)
    def guarded(*args, **kwargs):
        if not isinstance(request.get_json(silent=True), dict):
            return {'error': NOT_A_JSON_OBJECT, 'code': 'INVALID_REQUEST'}, 400
        return view(*args, **kwargs)
    return guarded


def json_body_keys(*keys):
    """Decorator: refuse a write whose body is not a JSON object, or names a key the view does not read.

    A view that reads the keys it knows and ignores the rest answers 200 to a
    body that used another name for one of them, and saves what it read: a DNS
    account created with ``credentials`` instead of ``config`` was saved with
    no credentials (#1577). ``@json_body_keys('name', 'config')`` answers
    ``({'error': ..., 'code': 'INVALID_REQUEST', 'unknown': [...]}, 400)``
    before the view runs, naming every key outside *keys*, and the
    ``json_object_body`` refusal for a body that is not a JSON object sent as
    application/json. It looks at POST, PUT and PATCH only, so a route that
    also answers GET keeps it.
    """
    from functools import wraps

    from flask import request

    known = frozenset(keys)

    def decorator(view):
        @wraps(view)
        def guarded(*args, **kwargs):
            if request.method not in ('POST', 'PUT', 'PATCH'):
                return view(*args, **kwargs)
            data = request.get_json(silent=True)
            if not isinstance(data, dict):
                return {'error': NOT_A_JSON_OBJECT, 'code': 'INVALID_REQUEST'}, 400
            unknown = unknown_keys(data, known)
            if unknown:
                return unknown_keys_answer(unknown, known), 400
            return view(*args, **kwargs)
        return guarded
    return decorator


def unknown_keys(data, known, stored=None):
    """The keys of *data* outside *known*, sorted.

    A key that holds what *stored* holds under the same name is left out: a
    client that read a resource and sends it back unchanged asks for nothing
    with it. That is the rule POST /api/settings applies to its no-op echoes,
    here for a block that may hold a key an older version accepted and nothing
    reads (#1577). Refusing it would leave a client that reads, edits and sends
    back with a 400 it cannot get out of, since a save never removes a key.
    """
    stored = stored if isinstance(stored, dict) else {}
    return sorted(key for key in data
                  if key not in known and (key not in stored or stored[key] != data[key]))


def unknown_keys_answer(unknown, known):
    """The 400 body for *unknown* keys: each named, in the message and in ``unknown``."""
    return {'error': f"Unknown keys in the request body: {', '.join(unknown)}. "
                     f"The keys read here are {', '.join(sorted(known))}.",
            'code': 'INVALID_REQUEST', 'unknown': list(unknown)}
