import atexit
import os
import secrets
import sys
import threading
import time
import traceback
from contextlib import contextmanager
from datetime import UTC
from pathlib import Path
from typing import Optional
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.jobstores.sqlalchemy import SQLAlchemyJobStore
from apscheduler.triggers.cron import CronTrigger
from flask import Flask, g, jsonify, request
from flask_cors import CORS
from flask_restx import Api, Namespace

from modules.core import (
    FileOperations, SettingsManager, AuthManager,
    CertificateManager, DNSManager, CacheManager, StorageManager,
    PrivateCAGenerator, CSRHandler, ClientCertificateManager,
    OCSPResponder, CRLManager, AuditLogger,
    RateLimitConfig, SimpleRateLimiter,
    get_certmate_logger
)
from modules.core.http_errors import error_code_for_status
from modules.core.metrics import metrics_collector
from modules.core.shell import ShellExecutor
from modules.core.notifier import Notifier
from modules.core.events import EventBus, with_certificate_host
from modules.core.digest import WeeklyDigest
from modules.core.acme_ca import acme_ca_key_algorithm_from_environment
from modules.core.acme_server import AcmeServer
from modules.core.deployer import DeployManager
from modules.core.ca_manager import CAManager
from modules.core.private_ca import client_ca_key_algorithm_from_environment, resolve_client_ca_subject
from modules.core.client_certificates import check_client_certificate_defaults
from modules.api import create_api_models, create_api_resources
from modules.api.client_certificates import create_client_certificate_resources
from modules.web import register_web_routes
from modules.web.acme_routes import register_acme_routes

logger = get_certmate_logger('factory')
request_logger = get_certmate_logger('request-watchdog')

# APScheduler jobs run in background threads where Flask's thread-local
# current_app proxy is unbound.  We keep a module-level reference so we
# can explicitly push an app context inside those jobs.
_flask_app = None


class AppContainer:
    """DI Container holding all managers and application state"""
    def __init__(self):
        self.app = None
        self.api = None
        self.scheduler = None
        # Snapshot of the scheduler's startup outcome. Consumed by /health so
        # operators can detect a silent setup failure without grepping logs.
        # Shape: {"state": "uninitialized" | "running" | "failed",
        #         "error": str | None, "timestamp": iso-utc-str | None}
        self.scheduler_status = {"state": "uninitialized", "error": None, "timestamp": None}
        self.managers = {}
        self.cert_dir = None
        self.data_dir = None
        self.backup_dir = None
        self.logs_dir = None
        self.request_watchdog = None
        # Set by stop_background_work so the atexit handler and app.py's
        # Ctrl-C path do not both stop everything twice.
        self.shutdown_complete = False


def _env_float(name: str, default: float, min_value: float = 0.0) -> float:
    raw = os.getenv(name, '').strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        logger.warning(f"Invalid {name} value '{raw}'; using default {default}")
        return default
    return max(value, min_value)


def _format_thread_stack(thread_id: int) -> str:
    frame = sys._current_frames().get(thread_id)
    if frame is None:
        return ''
    return ''.join(traceback.format_stack(frame))


def setup_health_port(app: Flask, container: AppContainer):
    """Count requests, and serve /health on HEALTH_PORT apart from the request threads (#1463).

    The count is always on, so /health on the request port can say when
    requests stop moving. The second server starts only when HEALTH_PORT is
    set, as the image, the compose files and the chart do: a bare-metal
    install gets no port it did not ask for. A port that cannot be bound is
    logged and the app runs without it, since /health on the request port
    still answers.
    """
    from .core.request_progress import RequestProgress
    progress = RequestProgress()
    app.wsgi_app = progress.wrap(app.wsgi_app)  # type: ignore[method-assign]  # the WSGI middleware pattern Flask documents
    container.managers['request_progress'] = progress

    port = os.getenv('HEALTH_PORT', '').strip()
    if not port:
        return
    try:
        port_number = int(port)
    except ValueError:
        logger.error(f"HEALTH_PORT is not a port number: {port!r}; /health is served on the request port only")
        return
    # Every interface by default, as gunicorn binds: the kubelet probes the
    # pod address, not the loopback. HEALTH_HOST narrows it.
    host = os.getenv('HEALTH_HOST', '').strip() or '0.0.0.0'  # noqa: S104  # nosec B104
    from .core.health_server import start_health_server
    from .web.misc_routes import REASON_WITHHELD, health_report

    def report():
        return health_report(container.managers, app, lambda reason: REASON_WITHHELD if reason else reason)

    try:
        container.managers['health_server'] = start_health_server(report, host, port_number)
    except OSError as e:
        logger.error(f"Could not serve /health on {host}:{port_number}: {e}; it is served on the request port only")
        return
    logger.info(f"/health is also served on {host}:{port_number}, apart from the request threads")


def setup_slow_request_logging(app: Flask, container: AppContainer):
    """Track long-running requests and log thread stacks when they linger."""
    enabled = os.getenv('CERTMATE_SLOW_REQUEST_LOGGING', 'true').lower() in ('1', 'true', 'yes', 'on')
    if not enabled:
        return

    slow_after = _env_float('CERTMATE_SLOW_REQUEST_THRESHOLD_SECONDS', 30.0, 0.1)
    scan_every = _env_float('CERTMATE_SLOW_REQUEST_SCAN_SECONDS', 10.0, 1.0)
    repeat_every = _env_float('CERTMATE_SLOW_REQUEST_REPEAT_SECONDS', slow_after, 0.1)

    active_requests: dict[int, dict[str, object]] = {}
    lock = threading.Lock()
    stop_event = threading.Event()

    @app.before_request
    def _track_request_start():
        thread = threading.current_thread()
        with lock:
            active_requests[thread.ident or 0] = {
                'started_at': time.perf_counter(),
                'method': getattr(request, 'method', None),
                'path': getattr(request, 'path', None),
                'remote_addr': getattr(request, 'remote_addr', None),
                'request_id': request.headers.get('X-Request-Id'),
                'thread_name': thread.name,
                'last_reported_at': None,
            }

    @app.after_request
    def _log_slow_request(response):
        thread = threading.current_thread()
        started = None
        meta = None
        with lock:
            meta = active_requests.pop(thread.ident or 0, None)
        if meta:
            started = meta.get('started_at')
        if started is not None:
            duration_ms = (time.perf_counter() - float(started)) * 1000
            if duration_ms >= slow_after * 1000:
                request_logger.warning(
                    "Slow request completed",
                    method=meta.get('method'),
                    path=meta.get('path'),
                    remote_addr=meta.get('remote_addr'),
                    request_id=meta.get('request_id'),
                    thread_name=meta.get('thread_name'),
                    thread_id=thread.ident,
                    status_code=getattr(response, 'status_code', None),
                    duration_ms=round(duration_ms, 2),
                    threshold_seconds=slow_after,
                )
        return response

    @app.teardown_request
    def _clear_active_request(_exc):
        thread = threading.current_thread()
        with lock:
            active_requests.pop(thread.ident or 0, None)

    def _watchdog():
        while not stop_event.wait(scan_every):
            now = time.perf_counter()
            snapshots = []
            with lock:
                for thread_id, meta in active_requests.items():
                    started_at = float(meta.get('started_at', now))
                    age = now - started_at
                    last_reported = meta.get('last_reported_at')
                    if age < slow_after:
                        continue
                    if last_reported is not None and (now - float(last_reported)) < repeat_every:
                        continue
                    meta['last_reported_at'] = now
                    snapshots.append((thread_id, dict(meta), age))

            for thread_id, meta, age in snapshots:
                stack = _format_thread_stack(thread_id)
                request_logger.warning(
                    "Request still running",
                    method=meta.get('method'),
                    path=meta.get('path'),
                    remote_addr=meta.get('remote_addr'),
                    request_id=meta.get('request_id'),
                    thread_name=meta.get('thread_name'),
                    thread_id=thread_id,
                    duration_ms=round(age * 1000, 2),
                    threshold_seconds=slow_after,
                    stack=stack or None,
                )

    watcher = threading.Thread(
        target=_watchdog,
        name='certmate-request-watchdog',
        daemon=True,
    )
    watcher.start()
    container.request_watchdog = {
        'thread': watcher,
        'stop_event': stop_event,
    }


def _verify_dir_writable(directory: Path) -> Optional[str]:
    """Probe a directory for write access. Returns None on success, or a
    short reason string on failure. Used at boot (#121) so a Docker setup
    with non-writable host mounts fails fast with a clear message instead
    of silently corrupting state later in the wizard.
    """
    try:
        if not directory.exists():
            return f"does not exist (and could not be created)"
        if not directory.is_dir():
            return f"exists but is not a directory"
        probe = directory / f".certmate_writeprobe_{os.getpid()}"
        try:
            probe.write_text('ok', encoding='utf-8')
        finally:
            try:
                probe.unlink()
            except FileNotFoundError:
                pass
    except PermissionError:
        return "not writable by the container user (check host mount permissions)"
    except OSError as e:
        return f"OS error during write probe: {e}"
    return None


def _make_dir_arbitrary_uid_ready(directory: Path):
    """Create *directory* and make it usable under an arbitrary UID.

    Rootless podman (issue #380) and OpenShift run the container as a UID that
    is not 1000 and not in /etc/passwd, but is always a member of the root group
    (GID 0). A directory this process creates at runtime must therefore be
    group-writable and carry setgid so children inherit the group — otherwise a
    later boot (or the certbot subprocess) as a same-group UID cannot write here.

    Only touches directories we actually create this boot: a pre-existing mount
    point owned by another UID keeps whatever perms the host/volume gave it (we
    are not the owner, so the chmod is a harmless no-op that we ignore).
    """
    import stat as _stat
    try:
        directory.mkdir()
        _created = True
    except FileExistsError:
        _created = False
    except OSError as e:
        logger.error(f"Failed to create {directory}: {e}")
        return

    if not _created:
        return
    # Only relax group perms inside a container (the rootless-podman / OpenShift
    # arbitrary-UID case). On a bare-metal install we keep the umask default so a
    # freshly created ./data is not made group-writable unexpectedly.
    if not (Path('/.dockerenv').exists() or os.getenv('container')):
        return
    try:
        mode = directory.stat().st_mode
        # Add group rwx + setgid; leave owner/other bits and any secret files
        # (created 0600 in code) untouched.
        directory.chmod(mode | _stat.S_ISGID | _stat.S_IRWXG)
    except OSError:
        # Not the owner (mount owned elsewhere) — perms already come from the
        # host/volume; nothing we can or need to do.
        pass


def _data_dir_is_on_its_own_mount(data_dir: Path) -> bool:
    """True when *data_dir* lives on a mount other than the container root.

    A Docker volume, a bind mount and a Kubernetes PVC all appear as a mount
    point at or above the data directory; the container's writable layer does
    not. Walking up to '/' covers the case where the operator mounted a parent
    (e.g. /app) rather than /app/data itself, which would otherwise read as
    ephemeral and produce a false alarm.
    """
    try:
        current = Path(data_dir).resolve()
    except OSError:
        return False
    root = Path('/')
    while True:
        try:
            if current != root and os.path.ismount(current):
                return True
        except OSError:
            return False
        if current == root or current.parent == current:
            return False
        current = current.parent


# The four directories CertMate keeps its state in, with the environment
# variable that relocates each and the name it has under the install root.
STATE_DIRECTORIES = (
    ('cert_dir', 'CERTMATE_CERT_DIR', 'certificates'),
    ('data_dir', 'CERTMATE_DATA_DIR', 'data'),
    ('backup_dir', 'CERTMATE_BACKUP_DIR', 'backups'),
    ('logs_dir', 'CERTMATE_LOGS_DIR', 'logs'),
)


def resolve_state_directories(test_config=None) -> dict:
    """Where the four state directories are, in order of who decides.

    They were derived from `Path(__file__).parent.parent.parent` and nothing
    could move them. That is a sound default — it is what makes the image and
    the systemd unit work with no configuration — but it was also the only
    answer available, so a deployment that wanted certificates on one volume
    and backups on another had to bind-mount over the install tree, and this
    repository's own test suite redirects state by monkeypatching
    `modules.factory.__file__`, which is not a thing an application
    should require of anyone.

    `test_config` is honoured first because it was already in the signature
    and read nowhere: `create_app(test_config={...})` accepted a config that
    could not affect anything, which is worse than not accepting one.

    Relative values resolve against the current working directory, and every
    result is resolved, so what the container reports is always absolute.
    """
    base = Path(__file__).resolve().parent.parent
    config = test_config or {}
    resolved = {}
    for attribute, env_name, default_name in STATE_DIRECTORIES:
        override = config.get(env_name) or os.getenv(env_name, '').strip()
        resolved[attribute] = (Path(override) if override
                               else base / default_name).resolve()
    return resolved


def setup_directories(container: AppContainer, test_config=None):
    for attribute, value in resolve_state_directories(test_config).items():
        setattr(container, attribute, value)

    required = [
        ('certificates', container.cert_dir),
        ('data', container.data_dir),
        ('backups', container.backup_dir),
        ('logs', container.logs_dir),
    ]

    # Best-effort create. If the parent is read-only this raises;
    # we'd rather hit the writable probe below for a single clean error.
    for _, directory in required:
        _make_dir_arbitrary_uid_ready(directory)

    _make_dir_arbitrary_uid_ready(container.backup_dir / "unified")

    # Boot-time writeability check (#121). Surface a clear error so the
    # operator knows exactly which host mount is wrong instead of having
    # the setup wizard half-succeed.
    failures = []
    for label, directory in required:
        reason = _verify_dir_writable(directory)
        if reason is not None:
            failures.append(f"  - {label} ({directory}): {reason}")

    if failures:
        msg = (
            "Required directories are not writable by the CertMate process. "
            "Fix host-mount permissions and restart. The default image runs as "
            "UID/GID 1000:1000; under rootless podman / OpenShift it runs as an "
            "arbitrary UID in group 0, so the mounts must be group-0 writable "
            "(chown :0 and chmod g+rwX, or use a named volume / the ':U' mount "
            "option). See issue #380:\n" + "\n".join(failures)
        )
        logger.error(msg)
        raise RuntimeError(msg)

    # Clean up any orphan .tmp files left by a previous hard crash
    for _search_dir in (container.cert_dir, container.data_dir):
        try:
            if _search_dir.exists():
                for _tmp in _search_dir.rglob('*.tmp'):
                    try:
                        _tmp.unlink()
                        logger.debug(f"Cleaned up orphan temp file: {_tmp}")
                    except OSError:
                        pass
        except OSError as e:
            # The inner handler covers a single unlink; this one covers the
            # scan itself (an unreadable directory). Cleaning orphan temp
            # files is best-effort, but "best-effort" and "invisible" are
            # different things.
            # f-string, not %-args: this module's logger is a StructuredLogger
            # whose level methods are (msg, **kwargs), so the stdlib idiom
            # raises TypeError exactly when the code wanted to report a
            # problem — the same failure shape #671 is about.
            logger.debug(f"Could not sweep orphan temp files: {e}")

    # Docker volume persistence check (#130). Warn loudly if /app/data
    # appears to be ephemeral container storage rather than a persistent
    # volume. This catches the most common deployment mistake: forgetting
    # to mount ./data:/app/data in docker-compose.yml.
    _in_docker = Path('/.dockerenv').exists() or os.getenv('container') is not None
    if _in_docker:
        # Ask the filesystem which of the persistent directories are actually
        # on a mount, instead of inferring it from a marker file.
        #
        # The marker only ever proved "something wrote here before". A plain
        # `docker restart` keeps the container's writable layer, so the marker
        # survived and the check reported a verified volume on an instance with
        # NO volume mounted at all — the reassuring line appeared precisely
        # while the data was ephemeral, and stayed right until the container was
        # recreated and everything was gone. A mount point cannot be faked that
        # way: if any ancestor below '/' is a mount, the directory lives on a
        # volume or bind mount and survives recreation.
        #
        # Every directory is checked, and the warning names only the ones that
        # are actually ephemeral. Warning about certificates and the CA key on
        # the strength of /app/data alone would be false for the operator who
        # mounted /app/certificates and forgot /app/data — a message must not
        # claim more than the check established.
        _persistent_dirs = (
            ('/app/data (settings, admin account, private CA key)',
             container.data_dir),
            ('/app/certificates (issued certificates and their keys)',
             container.cert_dir),
            ('/app/backups (restore points)', container.backup_dir),
            ('/app/logs', container.logs_dir),
        )
        ephemeral = [label for label, directory in _persistent_dirs
                     if not _data_dir_is_on_its_own_mount(directory)]

        if not ephemeral:
            logger.info(
                "Persistent storage detected — every data directory is on a "
                "mounted volume and survives container recreation"
            )
            sentinel = container.data_dir / '.certmate_persistent'
            if not sentinel.exists():
                try:
                    sentinel.write_text('1')
                except OSError:
                    pass
        else:
            # f-string, not %-args: these loggers are StructuredLogger, whose
            # level methods take (msg, **kwargs). A positional %-arg raises
            # TypeError at the call site — which here would mean the warning
            # about a misconfigured deployment blew up instead of appearing.
            logger.warning(
                "PERSISTENCE CHECK: the following are on the container's "
                "writable layer, not a mounted volume. They survive `docker "
                "restart`, but everything they hold is LOST when the container "
                f"is recreated: {'; '.join(ephemeral)}. Mount a persistent "
                "volume for each (-v ./data:/app/data:rw with Docker, or a "
                "PVC in Kubernetes)."
            )


class SecretKeyUnreadableError(RuntimeError):
    """SECRET_KEY_FILE is set and cannot be used, so the process must stop.

    Reading it failed, or it is empty. Both are configuration errors — the
    operator named a file as the source of this key, usually a Docker or
    Kubernetes secret mount — and neither is an invitation to invent a
    different key.

    Inventing one used to be the behaviour, behind a WARNING, and it has two
    consequences the warning did not state. Every existing session cookie
    becomes invalid, so every logged-in user is signed out; and because the key
    is regenerated on each start, a restart loop signs them out again each
    time, with nothing in the message connecting the symptom to the unmounted
    secret. Worse, the operator believes sessions are signed with a key they
    control — perhaps one shared across replicas — and they are not.

    Refusing to start is what this repository already does for an unreadable
    settings.json (SettingsUnreadableError) and for an unreadable
    API_BEARER_TOKEN_FILE. app.py wraps create_app and exits 1, so the operator
    gets one clear line and a container that stops.
    """

    def __init__(self, path, cause):
        self.path = path
        self.cause = cause
        super().__init__(
            f"SECRET_KEY_FILE is set to {path} but cannot be used: {cause}. "
            f"Refusing to start. Generating a key instead would sign out every "
            f"logged-in user, would do it again on every restart, and would "
            f"leave sessions signed by a key you did not choose. Fix the mount "
            f"or the permissions, or unset SECRET_KEY_FILE to let CertMate "
            f"manage the key in its data directory."
        )


def _secret_key_from_env_or_generate(data_dir: Path) -> str:
    """Return a Flask secret key.

    Resolution order (mutually exclusive):
    1. SECRET_KEY_FILE — if set, read the key from that file. A read error or
       an empty file raises SecretKeyUnreadableError and the process stops:
       the operator named a file as the source, and failing to read it is a
       configuration error, not an invitation to invent a different key.
       SECRET_KEY is never consulted (to avoid encouraging both vars).
    2. SECRET_KEY — only checked when SECRET_KEY_FILE is absent. Insecure
       defaults ('', 'your-secret-key-here', 'change-me', 'secret') are
       treated as unset and fall through to step 3.
    3. Persisted generated key — reads data_dir/.secret_key if it exists so
       sessions survive restarts, otherwise generates secrets.token_hex(32)
       and attempts to persist it. A persistence failure is logged but does
       not block startup; sessions will not survive restarts in that case.
    """
    insecure_defaults = {'', 'your-secret-key-here', 'change-me', 'secret'}

    explicit_key_file = os.getenv('SECRET_KEY_FILE')
    if explicit_key_file:
        try:
            key = Path(explicit_key_file).read_text().strip()
        except Exception as e:
            raise SecretKeyUnreadableError(explicit_key_file, e) from e
        if not key:
            raise SecretKeyUnreadableError(explicit_key_file, 'the file is empty')
        return key

    env_key = os.getenv('SECRET_KEY', '')
    if env_key and env_key not in insecure_defaults:
        return env_key

    if env_key in insecure_defaults and env_key != '':
        logger.warning(f"SECRET_KEY is set to an insecure default; ignoring it.")

    implicit_key_file = data_dir / '.secret_key'
    if implicit_key_file.exists():
        return implicit_key_file.read_text().strip()

    key = secrets.token_hex(32)
    try:
        # Create the file 0600 race-free (O_CREAT|O_EXCL-less O_TRUNC with an
        # explicit mode) so the key is never briefly world-readable between a
        # write and a follow-up chmod — matches audit_signing / file_operations.
        fd = os.open(str(implicit_key_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, key.encode('utf-8'))
        finally:
            os.close(fd)
    except OSError as e:
        logger.warning(f"Could not persist SECRET_KEY to {implicit_key_file}: {e}. Sessions will not survive restarts.")
    return key

def configure_app(container: AppContainer, app, test_config=None):
    app.secret_key = _secret_key_from_env_or_generate(container.data_dir)
    app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024

    # Harden the Flask session cookie. It carries the OIDC PKCE transients
    # (state / nonce / code_verifier) and the post-login `next` URL. HttpOnly is
    # already Flask's default; SameSite=Lax (not Strict — the OIDC callback is a
    # cross-site top-level GET, and Strict would drop the cookie on return).
    # Mark it Secure only when an HTTPS deployment is signalled, so plain-HTTP
    # local/dev installs still receive the cookie (and OIDC login keeps working).
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
    app.config['SESSION_COOKIE_SECURE'] = (
        os.getenv('PREFERRED_URL_SCHEME', '').lower() == 'https'
        or os.getenv('CERTMATE_ENABLE_HSTS', '').lower() == 'true'
    )

    # HTTP-01 webroot: certbot writes challenge tokens here and the Flask route
    # in modules/web/routes.py serves them. Both sides resolve the path through
    # the same acme_webroot_dir() helper (overridable via ACME_CHALLENGES_DIR)
    # so they cannot drift; expose it on the app config for the route.
    from .core.dns_strategies import acme_webroot_dir
    app.config['ACME_CHALLENGES_DIR'] = str(acme_webroot_dir())
    challenge_dir = os.path.join(
        app.config['ACME_CHALLENGES_DIR'], '.well-known', 'acme-challenge')
    try:
        os.makedirs(challenge_dir, exist_ok=True)
    except OSError as e:
        # Non-fatal at boot; HTTP-01 issuance would fail later with a clear
        # error if the directory is genuinely unwritable.
        # f-string, not %-args: this logger is a StructuredLogger, whose
        # warning(msg, **kwargs) takes no positional args — the lazy-% form
        # raised TypeError here and took the boot down with a one-line
        # message and no traceback, exactly when the directory was not
        # writable (audit 2026-08-18; tests/test_structured_logger_call_shape.py).
        logger.warning(f"Could not create ACME challenge directory {challenge_dir}: {e}")

    if test_config:
        app.config.update(test_config)

    if os.getenv('BEHIND_PROXY', '').lower() in ('true', '1', 'yes'):
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

    cors_origins_env = os.getenv('CORS_ORIGINS', '').strip()
    if cors_origins_env:
        cors_origins = [o.strip() for o in cors_origins_env.split(',') if o.strip()]
    else:
        cors_origins = []  # empty list = deny all cross-origin requests (safe default)

    CORS(app,
         origins=cors_origins,
         methods=['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
         allow_headers=['Authorization', 'Content-Type'],
         supports_credentials=bool(cors_origins),
         max_age=3600)


_EVENT_TITLES = {
    'certificate_created': 'Certificate Created',
    'certificate_renewed': 'Certificate Renewed',
    'certificate_failed': 'Certificate Failed',
    'certificate_revoked': 'Certificate Revoked',
    'certificate_deployed': 'Certificate Deployed',
    'certificate_expiring': 'Certificate Expiring',
    'domain_expiring': 'Domain Registration Expiring',
    'deploy_hook_failed': 'Deploy Hook Failed',
    # Published by DeployManager and listed in the notifier's
    # _ALWAYS_NOTIFY_EVENTS, which exists so an operator cannot filter it away
    # by accident. Without a title here this function returned None and the
    # notifier was never reached, so the event nobody could silence was silent.
    'certificate_deploy_incomplete': 'Certificate Not Deployed',
}


def build_notification_message(event, data):
    """Render ``(title, message)`` for a bus event, or ``None`` when the event
    is not one operators are notified about.

    Module-level rather than inline in the listener so the rendering can be
    asserted without building the whole manager graph.

    Adoption (#640) publishes ``certificate_created`` rather than an event of
    its own. Three subscribers filter on the event NAME and each silently
    ignores what it does not recognise — this listener, ``DeployManager`` and
    ``CacheManager`` — so a dedicated name would have to be taught to all
    three, and missing one would restore exactly the silent deploy hooks the
    fix is for. The ``adopted`` marker in the payload carries the distinction
    instead, so the alert still says what actually happened while the operator
    keeps the single toggle they already have.
    """
    data = data or {}
    title = _EVENT_TITLES.get(event)
    if not title:
        return None
    if event == 'certificate_created' and data.get('adopted'):
        title = 'Certificate Adopted'
    domain = data.get('domain', 'unknown')
    message = f"{title}: {domain}"
    # Deploy-hook failures carry the hook name and the error; surface both
    # so the alert is actionable without opening the audit log.
    hook_name = data.get('hook_name')
    if hook_name:
        message += f" (hook: {hook_name})"
    # An expiry warning is only useful with the number in it.
    days_left = data.get('days_left')
    if event in ('certificate_expiring', 'domain_expiring') and days_left is not None:
        when = f" ({data['expires_at']})" if data.get('expires_at') else ''
        if data.get('expired'):
            message += f' — expired{when}'
        elif days_left == 0:
            message += f' — expires today{when}'
        else:
            message += f" — {days_left} day{'s' if days_left != 1 else ''} left{when}"
    err = data.get('error')
    if err:
        message += f" — {err}"
    return title, message


def initialize_managers(container: AppContainer, app):
    file_ops = FileOperations(
        cert_dir=container.cert_dir,
        data_dir=container.data_dir,
        backup_dir=container.backup_dir,
        logs_dir=container.logs_dir
    )

    settings_manager = SettingsManager(file_ops, container.data_dir / "settings.json")
    dns_manager = DNSManager(settings_manager)
    auth_manager = AuthManager(settings_manager)
    auth_manager.set_hmac_key(app.secret_key)
    # Name the cause when the supplied API Bearer Token does not verify
    # against the stored hash (a rotation, or a SECRET_KEY that changed under
    # a restore: the hash is HMAC'd with SECRET_KEY). Read-only warning; the
    # reconciliation below stores the supplied token and says whether it could.
    auth_manager.warn_if_bearer_token_hash_is_stale()
    # Let SettingsManager hash the legacy api_bearer_token on save using the
    # same HMAC scheme as scoped API keys.
    settings_manager.set_token_hasher(auth_manager.hash_api_token)
    # AFTER the hasher is installed, and only then: reconciliation writes the
    # token through a normal save, and that save is what hashes it. Called
    # earlier it would persist the plaintext (#401).
    auth_manager.reconcile_bearer_token_from_env()
    cache_manager = CacheManager(settings_manager)
    storage_manager = StorageManager(settings_manager, default_cert_dir=container.cert_dir)
    ca_manager = CAManager(settings_manager)

    ca_dir = container.data_dir / "certs" / "ca"
    # The client CA's subject, read ONCE when the CA is first created (#578).
    # PrivateCAGenerator.initialize() returns early when the CA exists, so
    # editing this later changes nothing: a settings edit silently replacing
    # the CA would stop every certificate it ever signed from verifying. The
    # deliberate path is POST /api/client-certs/ca/reset. Without a setting,
    # the CERTMATE_CLIENT_CA_* variables name it, so a fresh container can be
    # born with its own subject instead of booting once as CertMate CA.
    # Its key the same way: CERTMATE_CLIENT_CA_KEY_ALGORITHM, read only when it is created (#1421).
    private_ca = PrivateCAGenerator(
        ca_dir, subject=resolve_client_ca_subject(settings_manager.load_settings()),
        key_algorithm=client_ca_key_algorithm_from_environment())
    private_ca.initialize()
    # The ACME server's root is made on its first issuance, with this key (#1586);
    # read here so a wrong value stops the instance at boot, naming the variable.
    acme_ca_key_algorithm = acme_ca_key_algorithm_from_environment()

    client_certs_dir = container.data_dir / "certs" / "client"
    # At boot, not at the first issuance: a default no certificate can carry
    # should stop the instance here, naming the variable, rather than fail a
    # renewal at night.
    check_client_certificate_defaults()
    client_cert_manager = ClientCertificateManager(client_certs_dir, private_ca)
    ocsp_responder = OCSPResponder(private_ca, client_cert_manager)

    crl_dir = container.data_dir / "certs" / "crl"
    crl_manager = CRLManager(private_ca, client_cert_manager, crl_dir)

    shell_executor = ShellExecutor()

    certificate_manager = CertificateManager(
        cert_dir=container.cert_dir,
        settings_manager=settings_manager,
        dns_manager=dns_manager,
        storage_manager=storage_manager,
        ca_manager=ca_manager,
        shell_executor=shell_executor
    )

    audit_dir = container.logs_dir / "audit"
    # The tamper-evident hash chain lives under the persistent data tree
    # (not the ephemeral logs/ tree) so it is the durable, verifiable artifact.
    audit_chain_dir = container.data_dir / "audit"
    # Ed25519 signer for signed checkpoints + the signed export bundle (Phase 3).
    # The key persists under data/ like the Flask secret key; off-box via
    # AUDIT_SIGNING_KEY_FILE. Best-effort: if it can't be set up, the unsigned
    # hash chain still works.
    from .core.audit_signing import AuditSigner
    audit_signer = AuditSigner(container.data_dir)
    # SIEM audit sink (#474): stream every audit entry to a configured collector
    # (syslog/CEF/HTTP), sanitized + failure-isolated. Reads its config live.
    from .core.audit_sink import AuditSink
    audit_sink = AuditSink(settings_manager)
    audit_logger = AuditLogger(audit_dir, chain_dir=audit_chain_dir,
                               signer=audit_signer, audit_sink=audit_sink)
    # Let AuthManager emit RBAC + scope denials through the same audit
    # surface the rest of the app uses (2026-05-12 API auth audit, F-2).
    auth_manager.set_audit_logger(audit_logger)
    # Let unattended (scheduler-driven) renewals produce an attributed audit
    # record — the headline agentic-audit-trail case where no request actor
    # exists. Optional setter so standalone/test contexts stay decoupled.
    certificate_manager.set_audit_logger(audit_logger)
    client_cert_manager.set_audit_logger(audit_logger)

    # OIDC manager — additive identity source. Disabled by default; the
    # admin opts in via Settings → SSO. Lives alongside AuthManager so
    # the cookie session it mints is indistinguishable to the
    # @require_auth / @require_role decorators.
    from .core.oidc import OIDCManager
    oidc_manager = OIDCManager(settings_manager, auth_manager, audit_logger)

    rate_limit_config = RateLimitConfig(settings_manager=settings_manager)
    rate_limiter = SimpleRateLimiter(rate_limit_config)

    notifier = Notifier(settings_manager, data_dir=str(container.data_dir),
                        cert_dir=str(container.cert_dir))
    event_bus = EventBus()

    def _on_event(event, data):
        rendered = build_notification_message(event, data)
        if rendered is None:
            return
        title, message = rendered
        notifier.notify(event, title, message, details=data)

    event_bus.add_listener(_on_event)

    deploy_manager = DeployManager(
        settings_manager=settings_manager,
        shell_executor=shell_executor,
        audit_logger=audit_logger,
        event_bus=event_bus,
        cert_dir=container.cert_dir,
        data_dir=str(container.data_dir),
    )
    event_bus.add_listener(deploy_manager.on_certificate_event)
    # Invalidate a domain's cached deployment-status verdict the moment its
    # certificate is (re)issued or renewed, so the dashboard re-probes instead
    # of serving a stale "deployed & matching" result for up to cache_ttl while
    # the deploy hook may not have run yet (the LB can still serve the OLD
    # cert). One subscription covers the manual/API, async, web, and scheduled
    # renewal paths — they all publish certificate_created / certificate_renewed.
    event_bus.add_listener(cache_manager.on_certificate_event)
    # Let unattended (scheduler-driven) renewals publish 'certificate_renewed'
    # so deploy hooks fire for background renewals, not just manual/API ones
    # (#329). The manual path publishes via the IssuanceExecutor; the scheduler
    # calls certificate_manager.renew_certificate() directly.
    certificate_manager.set_event_bus(event_bus)
    app.config['EVENT_BUS'] = event_bus
    # DATA_DIR is the partition the DiagnosticsSnapshot endpoint queries
    # for disk_free / disk_total. Stored on the Flask app config so the
    # RESTX resource can resolve it via current_app without holding a
    # reference to the container.
    app.config['DATA_DIR'] = str(container.data_dir)

    from .core.cert_service import CertificateService
    cert_service = CertificateService(
        certificate_manager, settings_manager, auth_manager,
        audit_logger=audit_logger, event_bus=event_bus,
    )
    from .core.cert_jobs import IssuanceExecutor
    cert_executor = IssuanceExecutor(app)

    # Certificate inventory + discovery (#468/#469). The inventory is a SQLite
    # store under data_dir; the discovery manager probes the configured
    # monitored endpoints into it on a schedule.
    from .core.cert_inventory import CertInventory
    from .core.cert_discovery import CertDiscoveryManager
    from .core.ct_monitor import CTMonitorManager
    from .core.domain_health import DomainHealthManager
    from .core.domain_registration import DomainRegistrationManager
    from .core.expiry_watch import ExpiryWatch
    cert_inventory = CertInventory(container.data_dir)
    # Every event about a server certificate says where it is served (#854),
    # in the one payload the stream, the notifications and the listeners share.
    event_bus.set_enricher(with_certificate_host(certificate_manager.certificate_host))
    cert_discovery = CertDiscoveryManager(
        settings_manager, cert_inventory,
        held_sources=certificate_manager.held_certificate_sources,
        host_of=certificate_manager.certificate_host)
    ct_monitor = CTMonitorManager(settings_manager, cert_inventory,
                                  host_of=certificate_manager.certificate_host)
    # Registration expiry of every tracked domain (RDAP, WHOIS where a TLD has
    # no RDAP). Opt-in, like the rest of discovery.
    domain_registration = DomainRegistrationManager(
        settings_manager, cert_inventory, container.cert_dir)
    # The checks that are about the name rather than the certificate: SPF,
    # DMARC, MX, the blocklists and the HSTS header. Opt-in like the rest.
    domain_health = DomainHealthManager(
        settings_manager, cert_inventory, container.cert_dir)

    # Says that a certificate or a domain registration is about to expire,
    # once per threshold, through the same event bus every other alert uses.
    expiry_watch = ExpiryWatch(settings_manager, certificate_manager,
                               cert_inventory, event_bus)

    # The inventory counts the certificates CertMate holds, read from disk:
    # its `issued` source was never written, so it showed "Managed 0" unless
    # discovery probed them (decided 2026-11-17). Every created or renewed
    # certificate is recorded; the rest once at startup, below.
    from .core.inventory_held import HeldCertificatesInInventory
    held_in_inventory = HeldCertificatesInInventory(cert_inventory, certificate_manager)
    event_bus.add_listener(held_in_inventory.on_event)

    # Opt-in, and off until it is. docs/ca-providers.md offers the private CA
    # for air-gapped systems, so an instance nobody asked to reach the
    # internet must not reach it.
    from .core.update_check import UpdateCheck
    from modules import __version__ as _running_version
    update_check = UpdateCheck(settings_manager, _running_version)

    container.managers = {
        'file_ops': file_ops,
        'update_check': update_check,
        'settings': settings_manager,
        'auth': auth_manager,
        'certificates': certificate_manager,
        'cert_service': cert_service,
        'cert_executor': cert_executor,
        'client_certificates': client_cert_manager,
        'dns': dns_manager,
        'cache': cache_manager,
        'storage': storage_manager,
        'ca': ca_manager,
        'private_ca': private_ca,
        'csr': CSRHandler,
        'ocsp': ocsp_responder,
        'crl': crl_manager,
        'audit': audit_logger,
        'rate_limiter': rate_limiter,
        'shell_executor': shell_executor,
        'notifier': notifier,
        'events': event_bus,
        'digest': WeeklyDigest(
            certificate_manager, client_cert_manager,
            audit_logger, notifier, settings_manager
        ),
        'deployer': deploy_manager,
        'oidc': oidc_manager,
        'cert_inventory': cert_inventory,
        'cert_discovery': cert_discovery,
        'ct_monitor': ct_monitor,
        'domain_registration': domain_registration,
        'domain_health': domain_health,
        'expiry_watch': expiry_watch,
        'inventory_held': held_in_inventory,
        # The ACME server (#476). Off until acme_server.enabled; its routes
        # answer 404 until then, and its database is created on first use.
        'acme_server': AcmeServer(settings_manager, container.data_dir, ca_key_algorithm=acme_ca_key_algorithm),
    }


def _run_manager_job(manager_key: str, method_name: str):
    """Execute a manager method inside a Flask app context.

    APScheduler jobs run in background threads where the thread-local
    `current_app` proxy is unbound.  We keep a module-level reference to
    the app instance so we can push an explicit app context before
    touching any Flask-bound code.
    """
    if _flask_app is None:
        logger.warning(
            "Background job skipped: Flask app not yet initialised",
            manager_key=manager_key,
            method_name=method_name,
        )
        return
    from flask import current_app
    with _flask_app.app_context():
        managers = current_app.config.get('MANAGERS')
        manager = managers.get(manager_key) if managers else None
        if manager is None:
            logger.warning(
                "Background job skipped: manager not found",
                manager_key=manager_key,
            )
            return
        # Record that this job actually ran, on both the success and the
        # failure path. Without this the renewal sweep is unobservable: the
        # collector exposes certmate_background_job_last_run_timestamp but
        # nothing ever set it, so a scheduler that silently stopped looked
        # identical to one that was working, and the single alert an operator
        # most needs ("the sweep has not run in N days") could not be written.
        job_type = f"{manager_key}.{method_name}"
        started = time.time()
        try:
            getattr(manager, method_name)()
        except Exception:
            logger.exception(
                "Background job failed",
                manager_key=manager_key,
                method_name=method_name,
            )
        finally:
            try:
                metrics_collector.record_background_job(
                    job_type, time.time() - started)
            except Exception:
                # Telemetry must never be the reason a renewal run is lost.
                logger.debug("Failed to record background-job metrics",
                             job_type=job_type)


@contextmanager
def _renewal_process_lock(lock_name: str = '.renewal.lock'):
    """Best-effort, host-local cross-process lock for scheduled renewal.

    The APScheduler renewal jobs fire in EVERY process. CertMate ships as a
    single process (Dockerfile: gunicorn --workers 1), but if an operator
    raises the worker count or runs multiple containers sharing the SAME data
    dir, each process would run check_renewals concurrently — issuing duplicate
    ACME orders and burning the CA's duplicate-certificate rate limit. This
    flock lets exactly one holder proceed; the others skip this tick.

    ``lock_name`` names the lock file so INDEPENDENT jobs get INDEPENDENT locks
    (TLS renewal and client-cert renewal must never contend — a long TLS run
    would otherwise suppress the client-cert sweep and let mTLS certs expire
    unrenewed). It defaults to '.renewal.lock' for back-compat; callers pass a
    distinct name per job. Only multiple processes running the SAME job should
    ever contend on the SAME lock.

    Advisory + host-local: flock does NOT coordinate replicas on SEPARATE
    filesystems (e.g. k8s pods without a shared volume) — that needs external
    coordination; see the deployment docs. Yields True when the caller may run,
    False when another process already holds this lock. On ANY error acquiring
    the lock (no data dir, platform without fcntl, the lock file cannot even be
    opened) it yields True and never raises: single-process is the default and
    must never be blocked by the guard itself."""
    lock_file = None
    acquired = False
    try:
        data_dir = _flask_app.config.get('DATA_DIR') if _flask_app is not None else None
        if not data_dir:
            yield True
            return
        try:
            import fcntl
        except ImportError:
            yield True  # non-POSIX host; single-process assumption holds
            return
        try:
            lock_file = open(Path(data_dir) / lock_name, 'w')
        except OSError as e:
            # Cannot open the lock file at all (read-only FS, perms, ...). The
            # guard must never block the single-process default: proceed.
            logger.warning(
                "Renewal lock file could not be opened; proceeding without it",
                lock_name=lock_name, error=str(e),
            )
            yield True
            return
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            acquired = True
        except OSError:
            # LOCK_NB contended: another process already holds THIS lock. This
            # is the designed "another holder runs, we skip" signal, not a
            # failure — yield False so exactly one process renews.
            acquired = False
        yield acquired
    finally:
        if lock_file is not None:
            try:
                if acquired:
                    import fcntl
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            finally:
                lock_file.close()


def _certificate_renewal_job():
    """Picklable wrapper for certificate renewal check, guarded so only one
    process runs it when several share a data dir (see _renewal_process_lock).
    Uses its OWN lock so it never contends with the client-cert sweep."""
    with _renewal_process_lock('.renewal.lock') as may_run:
        if not may_run:
            logger.info("Scheduled certificate renewal skipped: another process "
                        "holds the renewal lock (multiple workers/containers on a "
                        "shared data dir); one process renews.")
            return
        _run_manager_job('certificates', 'check_renewals')


def _client_certificate_renewal_job():
    """Picklable wrapper for client certificate renewal check. Uses a SEPARATE
    lock from the TLS renewal job so a long TLS run can never suppress it and
    let mTLS certs expire unrenewed."""
    with _renewal_process_lock('.client-renewal.lock') as may_run:
        if not may_run:
            logger.info("Scheduled client-certificate renewal skipped: another "
                        "process holds the client-renewal lock.")
            return
        _run_manager_job('client_certificates', 'check_renewals')


def _weekly_digest_job():
    """Picklable wrapper for weekly digest"""
    _run_manager_job('digest', 'send')


def _certificate_discovery_job():
    """Picklable wrapper for the certificate discovery sweep (#469). Uses its
    own lock so multiple workers on a shared data dir don't redundantly probe
    external endpoints; the inventory upsert is idempotent regardless."""
    with _renewal_process_lock('.discovery.lock') as may_run:
        if not may_run:
            logger.info("Scheduled certificate discovery skipped: another "
                        "process holds the discovery lock.")
            return
        _run_manager_job('cert_discovery', 'run_discovery')


def _ct_monitor_job():
    """Picklable wrapper for the CT-log poll (#470). Own lock so multiple
    workers don't hammer crt.sh in parallel; ingestion is idempotent anyway."""
    with _renewal_process_lock('.ct-monitor.lock') as may_run:
        if not may_run:
            logger.info("Scheduled CT-log poll skipped: another process holds "
                        "the ct-monitor lock.")
            return
        _run_manager_job('ct_monitor', 'run_poll')


def _domain_registration_job():
    """Picklable wrapper for the daily registration-expiry check. Own lock so
    several workers on one data dir do not ask the same registries twice —
    registries rate-limit, and some answer a burst with a temporary ban."""
    with _renewal_process_lock('.domain-registration.lock') as may_run:
        if not may_run:
            logger.info("Scheduled domain registration check skipped: another "
                        "process holds the lock.")
            return
        _run_manager_job('domain_registration', 'run_check')


def _domain_health_job():
    """Picklable wrapper for the daily name-level checks. Own lock so several
    workers on one data dir do not each query the blocklists: the lists
    rate-limit, and a burst is what gets a resolver refused in the first
    place — the condition these checks report as `unknown`."""
    with _renewal_process_lock('.domain-health.lock') as may_run:
        if not may_run:
            logger.info("Scheduled domain health check skipped: another "
                        "process holds the lock.")
            return
        _run_manager_job('domain_health', 'run_check')


def _expiry_watch_job():
    """Picklable wrapper for the daily expiry warnings. Own lock so several
    workers on one data dir do not each announce the same expiry — the notice
    table would dedupe them, but the lock keeps the work to one process."""
    with _renewal_process_lock('.expiry-watch.lock') as may_run:
        if not may_run:
            logger.info("Scheduled expiry watch skipped: another process holds the lock.")
            return
        _run_manager_job('expiry_watch', 'run')


def _deploy_window_drain_job():
    """Run deploys held for a maintenance window (#632).

    Every minute, and deliberately so. A window is at least one minute long —
    `normalize_window` refuses start == end — so minute polling means no window
    can ever be missed entirely. At a coarser interval a short window would be
    stepped over and its deploy held until the next day, which is exactly the
    kind of silent, hours-late failure the feature exists to prevent.

    It costs nothing on an instance that configures no windows: the queue file
    does not exist, and `drain_pending` returns without reading anything else.
    No process lock, unlike the renewal jobs — running a queued deploy twice is
    the same shape as the manual Deploy Now button, whereas a lock held by a
    dead process would silently stop deploys altogether.
    """
    _run_manager_job('deployer', 'drain_pending')


def setup_scheduler(container: AppContainer):
    """Set up APScheduler for background tasks with persistent store."""
    assert _flask_app is not None, "setup_scheduler called before _flask_app was set"
    try:
        from sqlalchemy import create_engine, event as _sa_event
        _db_path = container.data_dir / 'scheduler_jobs.sqlite'
        _engine = create_engine(f'sqlite:///{_db_path}', connect_args={'check_same_thread': False})

        @_sa_event.listens_for(_engine, 'connect')
        def _set_wal_mode(dbapi_conn, _record):
            # `PRAGMA journal_mode=WAL` does NOT raise when the filesystem
            # doesn't support WAL (NFS, some network mounts, old FAT). SQLite
            # silently falls back to the previous journal mode, which still
            # works but has worse concurrency. Verify the mode took effect
            # and log a warning if not — otherwise the only signal would be
            # "scheduler feels slow" with no clue why.
            dbapi_conn.execute('PRAGMA journal_mode=WAL')
            try:
                cur = dbapi_conn.execute('PRAGMA journal_mode')
                row = cur.fetchone()
                effective = row[0] if row else None
                if effective and str(effective).lower() != 'wal':
                    logger.warning(
                        f"Scheduler SQLite store could not enter WAL mode; "
                        f"running in journal_mode={effective!r}. The filesystem "
                        f"may not support WAL (NFS, network mounts). Renewal "
                        f"correctness is unaffected; concurrency will be lower."
                    )
            except Exception as e:
                # Diagnostic only — don't break connection if PRAGMA readback fails.
                logger.debug(f"Could not verify SQLite journal_mode: {e}")
            dbapi_conn.execute('PRAGMA synchronous=NORMAL')

        jobstores = {
            'default': SQLAlchemyJobStore(engine=_engine)
        }
        # Job-default hardening for the renewal cron jobs:
        #  - misfire_grace_time: APScheduler's default is 1 second, so a fire
        #    that the scheduler can't service within 1s of its scheduled time
        #    (thread starvation, a prior run overrunning, brief unavailability)
        #    is silently DROPPED, not run late. A 6-hour grace lets a delayed
        #    02:00 renewal check still run instead of skipping the day.
        #  - coalesce: if several fires were missed while unavailable, run the
        #    check once on catch-up rather than back-to-back.
        #  - max_instances: never let two renewal runs overlap.
        job_defaults = {
            'coalesce': True,
            'misfire_grace_time': 21600,  # 6 hours
            'max_instances': 1,
        }
        scheduler = BackgroundScheduler(jobstores=jobstores, job_defaults=job_defaults)

        # Spread the renewal sweeps across a window instead of firing every
        # instance at exactly HH:00:00. Without this, every CertMate in the
        # world hits its ACME CA at the same wall-clock second, a synchronised
        # load spike the CA has to absorb; Let's Encrypt asks integrators to
        # renew at randomised times for precisely this reason. APScheduler's
        # cron `jitter` adds a random offset of up to an hour (never a negative
        # one) to each fire, so the 02:00 certificate sweep lands in
        # 02:00-03:00 and the 03:00 client-certificate sweep in 03:00-04:00.
        # It composes with the misfire grace above.
        #
        # In UTC (#1372). A jittered cron in a zone that repeats an hour when
        # the clocks go back never leaves that hour: APScheduler 3.11.3 loses
        # the fold when it adds the jitter (agronholm/apscheduler#1183). On
        # 25 October 2026 that stopped an instance in Europe/Zagreb for good.
        # UTC repeats and skips no hour. The jobs without jitter keep the
        # instance's own zone.
        renewal_jitter = 3600
        scheduler.add_job(
            func=_certificate_renewal_job,
            trigger=CronTrigger(hour=2, minute=0, jitter=renewal_jitter, timezone=UTC),
            id='certificate_renewal_check', replace_existing=True
        )
        scheduler.add_job(
            func=_client_certificate_renewal_job,
            trigger=CronTrigger(hour=3, minute=0, jitter=renewal_jitter, timezone=UTC),
            id='client_certificate_renewal_check', replace_existing=True
        )
        scheduler.add_job(
            func=_weekly_digest_job,
            trigger="cron", day_of_week='sun', hour=0, minute=0,
            id='weekly_digest', replace_existing=True
        )
        # Certificate discovery sweep (#469): probe monitored endpoints into the
        # inventory once a day, after the renewal jobs. It is a no-op unless the
        # operator enabled monitored_endpoints, so scheduling it unconditionally
        # is safe.
        scheduler.add_job(
            func=_certificate_discovery_job,
            trigger="cron", hour=4, minute=0,
            id='certificate_discovery', replace_existing=True
        )
        # CT-log poll (#470): once a day at 05:00. A no-op unless the operator
        # enabled ct_monitoring and configured domains.
        scheduler.add_job(
            func=_ct_monitor_job,
            trigger="cron", hour=5, minute=0,
            id='ct_log_monitor', replace_existing=True
        )
        # Domain registration expiry: once a day at 06:00, after discovery
        # and the CT poll have refreshed what the inventory knows. A no-op
        # unless the operator enabled it.
        scheduler.add_job(
            func=_domain_registration_job,
            trigger="cron", hour=6, minute=0,
            id='domain_registration_check', replace_existing=True
        )
        # Name-level checks: once a day at 06:30, between the registration
        # check and the expiry warnings. A no-op unless the operator enabled it.
        scheduler.add_job(
            func=_domain_health_job,
            trigger="cron", hour=6, minute=30,
            id='domain_health_check', replace_existing=True
        )
        # Expiry warnings: once a day at 07:00, after the renewal sweep has
        # had its chance (02:00) and after the registration check (06:00), so
        # what it announces is what is still true this morning.
        scheduler.add_job(
            func=_expiry_watch_job,
            trigger="cron", hour=7, minute=0,
            id='expiry_watch', replace_existing=True
        )
        # Deploy maintenance windows (#632). See the job's docstring for why
        # this is every minute. `coalesce` from job_defaults collapses a burst
        # of missed fires into one, and the 6-hour misfire grace would let a
        # long-delayed drain still run — both harmless here, because the drain
        # re-reads the window and does nothing when it is shut.
        scheduler.add_job(
            func=_deploy_window_drain_job,
            trigger="cron", minute='*',
            id='deploy_window_drain', replace_existing=True
        )
        # Started after every job is added (#1372): start() puts these in the
        # store, replacing the stored ones, before its thread reads it. Started
        # first, the thread read a job an earlier version had left stuck in a
        # repeated hour and spun on it, holding the lock add_job waits for, so
        # the application never came up, however often it was restarted.
        scheduler.start()
        container.scheduler = scheduler
        container.managers['scheduler'] = scheduler
        from .core.utils import utc_now_iso
        container.scheduler_status = {
            "state": "running", "error": None, "timestamp": utc_now_iso(),
        }
        container.managers['scheduler_status'] = container.scheduler_status
    except Exception as e:
        logger.critical(f"Scheduler setup failed — automatic certificate renewal will NOT run: {e}")
        import warnings
        warnings.warn(
            f"CertMate scheduler failed to start: {e}. "
            "Automatic certificate renewal is DISABLED.",
            RuntimeWarning, stacklevel=2,
        )
        # Record the failure so /health surfaces it. Without this the only
        # signal of a broken scheduler was a single ERROR line in the logs;
        # operators that don't tail logs would never know automatic renewal
        # had silently stopped working.
        from .core.utils import utc_now_iso
        container.scheduler_status = {
            "state": "failed", "error": str(e), "timestamp": utc_now_iso(),
        }
        container.managers['scheduler_status'] = container.scheduler_status


def setup_api(container: AppContainer, app):
    from modules import __version__
    # `version` here is the release, which is what an OpenAPI document
    # conventionally carries and what a reader expects to see. It is NOT the
    # contract version: that is API_CONTRACT_VERSION, sent on every response
    # as X-CertMate-API-Version and reported by /health, because the release
    # number moves on every patch whether or not the surface did.
    from .core.constants import API_CONTRACT_VERSION
    api = Api(app, version=__version__, title='CertMate API',
              description=(
                  'SSL Certificate API. The interface contract is version '
                  f'{API_CONTRACT_VERSION}, reported on every response as '
                  'X-CertMate-API-Version and by GET /health as '
                  'api_contract_version; it changes only when this surface '
                  'does, unlike the release number above.'),
              doc='/docs/', prefix='/api')

    # flask-restx answers its own aborts, and its answer was a third error
    # shape: `{"message": ...}` with neither `error` nor `code`, and — with
    # ERROR_404_HELP on, which is its default — a message that appends "you have
    # requested this URI ... but did you mean" followed by matching rules from
    # the route table. So one API replied in three shapes depending on which
    # layer refused, and the restx one also narrated the route table to an
    # unauthenticated caller.
    # RESTX_ERROR_404_HELP, not ERROR_404_HELP: the latter is flask-restful's
    # name, which flask-restx renamed. Setting the old one looks right, changes
    # nothing, and is how the route-table narration survived being turned off.
    app.config['RESTX_ERROR_404_HELP'] = False

    from werkzeug.exceptions import HTTPException as _HTTPException

    def _restx_error(error):
        """One envelope, whichever layer refused."""
        if isinstance(error, _HTTPException):
            status = error.code or 500
            return {
                'error': error.name,
                'message': error.description,
                'code': error_code_for_status(status, error.name),
                'status': status,
            }, status
        # Not an HTTPException: something escaped a resource. The description
        # of an arbitrary exception is not for a client to read — the app-level
        # handler makes the same choice, and for the same reason.
        logger.exception("Unhandled exception in an API resource")
        return {
            'error': 'Internal Server Error',
            'message': 'An unexpected error occurred. Check the server logs for details.',
            'code': 'INTERNAL_SERVER_ERROR',
            'status': 500,
        }, 500

    # Registered for HTTPException explicitly AND as the default. Not
    # belt-and-braces: flask-restx consults its default handler only for
    # exceptions that are NOT HTTPException — for those it builds
    # `{"message": ...}` itself, ignoring the default (Api.handle_error). A
    # handler registered against the type goes into the map it checks first,
    # which is the only way to answer an abort() from a resource in the same
    # shape as the rest of the API.
    api.errorhandler(_HTTPException)(_restx_error)
    api.errorhandler(_restx_error)

    api.authorizations = {
        'Bearer': {'type': 'apiKey', 'in': 'header', 'name': 'Authorization', 'description': 'Bearer token'}
    }

    api_models = create_api_models(api)
    api_resources = create_api_resources(api, api_models, container.managers)
    api_resources.update(create_client_certificate_resources(api, container.managers))

    ns_certificates = Namespace('certificates', description='Certificate operations')
    ns_client_certs = Namespace('client-certs', description='Client certificate operations')
    ns_ocsp = Namespace('ocsp', description='OCSP certificate status')
    ns_crl = Namespace('crl', description='Certificate Revocation List')
    ns_settings = Namespace('settings', description='Settings operations')
    ns_health = Namespace('health', description='Health check')
    ns_backups = Namespace('backups', description='Backup and restore')
    ns_cache = Namespace('cache', description='Cache management operations')
    ns_metrics = Namespace('metrics', description='Prometheus metrics and monitoring')
    ns_diagnostics = Namespace('diagnostics', description='Sanitized diagnostic snapshot for bug reports')
    ns_inventory = Namespace('inventory', description='Certificate inventory (issued + discovered)')
    ns_probe = Namespace('probe', description='Read the certificate a host is serving, now')

    namespaces = [
        ns_certificates, ns_client_certs, ns_ocsp, ns_crl, ns_settings,
        ns_health, ns_backups, ns_cache, ns_metrics, ns_diagnostics,
        ns_inventory, ns_probe
    ]
    for ns in namespaces:
        api.add_namespace(ns)

    ns_health.add_resource(api_resources['HealthCheck'], '')
    ns_metrics.add_resource(api_resources['MetricsList'], '')
    ns_diagnostics.add_resource(api_resources['DiagnosticsSnapshot'], '/snapshot')
    ns_settings.add_resource(api_resources['Settings'], '')
    ns_settings.add_resource(api_resources['DNSProviders'], '/dns-providers')
    ns_settings.add_resource(api_resources['CAProviderTest'], '/test-ca-provider')
    ns_cache.add_resource(api_resources['CacheStats'], '/stats')
    ns_cache.add_resource(api_resources['CacheClear'], '/clear')
    ns_certificates.add_resource(api_resources['CertificateList'], '')
    ns_certificates.add_resource(api_resources['CreateCertificate'], '/create')
    ns_certificates.add_resource(api_resources['ImportCertificate'], '/import')
    ns_certificates.add_resource(api_resources['ReplaceCertificate'], '/<string:domain>/replace')
    ns_certificates.add_resource(api_resources['ZombieScan'], '/zombies/scan')
    ns_certificates.add_resource(api_resources['CheckDNSAlias'], '/check-dns-alias')
    ns_certificates.add_resource(api_resources['CheckCAA'], '/check-caa')
    ns_certificates.add_resource(api_resources['CertificateDetail'], '/<string:domain>')
    ns_certificates.add_resource(api_resources['CertificateDeploymentStatus'], '/<string:domain>/deployment-status')
    ns_certificates.add_resource(api_resources['CertificateDeploymentBrowserReports'], '/deployment-status/browser')
    ns_certificates.add_resource(api_resources['CertificateDNSAliasCheck'], '/<string:domain>/dns-alias-check')
    ns_certificates.add_resource(api_resources['DownloadCertificate'], '/<string:domain>/download')
    ns_certificates.add_resource(api_resources['DownloadCertificateFile'], '/<string:domain>/download/<string:file_type>')
    ns_certificates.add_resource(api_resources['RenewCertificate'], '/<string:domain>/renew')
    ns_certificates.add_resource(api_resources['CertificateReissue'], '/<string:domain>/reissue')
    # Every certificate that lost its private key, queued at a pace (#966).
    ns_certificates.add_resource(api_resources['ReissueKeyless'], '/reissue-keyless')
    # An edit saved for the next renewal to apply, where each order costs.
    ns_certificates.add_resource(api_resources['PendingReissue'], '/<string:domain>/pending-reissue')
    ns_certificates.add_resource(api_resources['CertificateJobs'], '/jobs')
    ns_certificates.add_resource(api_resources['CertificateJob'], '/jobs/<string:job_id>')
    ns_certificates.add_resource(api_resources['CertificateAutoRenew'], '/<string:domain>/auto-renew')
    ns_certificates.add_resource(api_resources['CertificateRunDeploy'], '/<string:domain>/deploy')
    ns_backups.add_resource(api_resources['BackupList'], '')
    ns_backups.add_resource(api_resources['BackupCreate'], '/create')
    ns_backups.add_resource(api_resources['BackupUpload'], '/upload')
    ns_backups.add_resource(api_resources['BackupDownload'], '/download/<backup_type>/<filename>')
    ns_backups.add_resource(api_resources['BackupRestore'], '/restore/<backup_type>')
    ns_backups.add_resource(api_resources['BackupDelete'], '/delete/<backup_type>/<filename>')

    ns_client_certs.add_resource(api_resources['ClientCertificateList'], '')
    ns_client_certs.add_resource(api_resources['ClientCertificateCreate'], '/create')
    ns_client_certs.add_resource(api_resources['ClientCertificateDetail'], '/<string:identifier>')
    ns_client_certs.add_resource(api_resources['ClientCertificateDownload'],
                                 '/<string:identifier>/download/<string:file_type>')
    ns_client_certs.add_resource(api_resources['ClientCertificateRevoke'], '/<string:identifier>/revoke')
    ns_client_certs.add_resource(api_resources['ClientCertificateRenew'], '/<string:identifier>/renew')
    ns_client_certs.add_resource(api_resources['ClientCertificateStatistics'], '/stats')
    ns_client_certs.add_resource(api_resources['ClientCertificateBatch'], '/batch')
    ns_client_certs.add_resource(api_resources['ClientCertificateAuthorityCert'], '/ca')
    ns_client_certs.add_resource(api_resources['ClientCertificateAuthorityReset'], '/ca/reset')

    ns_ocsp.add_resource(api_resources['OCSPStatus'], '/status/<int:serial_number>')
    ns_crl.add_resource(api_resources['CRLDistribution'], '/download/<string:format_type>')

    ns_inventory.add_resource(api_resources['InventoryList'], '')
    ns_inventory.add_resource(api_resources['InventoryConfig'], '/config')
    ns_inventory.add_resource(api_resources['InventoryScan'], '/scan')
    ns_inventory.add_resource(api_resources['InventoryDomains'], '/domains')
    ns_inventory.add_resource(api_resources['InventoryHealth'], '/health')
    ns_probe.add_resource(api_resources['ProbeEndpoint'], '')
    ns_inventory.add_resource(api_resources['InventoryCryptoReport'], '/crypto-report')
    ns_inventory.add_resource(api_resources['InventoryAdopt'], '/<string:fingerprint>/adopt')
    # '/<string:fingerprint>' sits at the same depth as '/config', '/scan' and
    # '/crypto-report'. Werkzeug weights static segments above converters, so
    # those keep winning regardless of registration order — verified, not
    # assumed, and pinned by test_inventory_records_can_be_removed (#634).
    ns_inventory.add_resource(api_resources['InventoryRecord'], '/<string:fingerprint>')

    container.api = api


def setup_csrf_protection(app):
    """Reject cookie-authenticated state-changing requests whose Origin/Referer
    doesn't match the host. Bearer-token API clients are unaffected. Combined
    with SameSite=Strict on the session cookie, this is a defense-in-depth
    backstop against CSRF — it blocks the attack on browsers whose SameSite
    enforcement was bypassed (e.g. via subdomain confusion or legacy issues).
    """
    from urllib.parse import urlparse
    SAFE_METHODS = {'GET', 'HEAD', 'OPTIONS'}
    DEFAULT_PORTS = {'http': 80, 'https': 443}

    def _normalize(scheme: str, netloc: str) -> str:
        """Return a canonical "host:port" string with default ports stripped.

        Same-origin comparison must treat https://example.com and
        https://example.com:443 as identical — and similarly for http on :80.
        """
        netloc = (netloc or '').lower()
        scheme = (scheme or '').lower()
        if ':' in netloc:
            host, _, port = netloc.partition(':')
            try:
                port_int = int(port)
            except ValueError:
                return netloc
            if DEFAULT_PORTS.get(scheme) == port_int:
                return host
            return f'{host}:{port_int}'
        return netloc

    @app.before_request
    def _csrf_origin_check():
        if request.method in SAFE_METHODS:
            return None
        # Bearer-token requests are API clients, not browsers — they pick the
        # token themselves and aren't subject to ambient cookie auth.
        auth_header = request.headers.get('Authorization', '')
        if auth_header.lower().startswith('bearer '):
            return None
        # Only enforce for cookie-authenticated sessions. Unauthenticated
        # requests are rejected later by the auth decorators if needed.
        if not request.cookies.get('certmate_session'):
            return None

        expected = _normalize(request.scheme, request.host or '')
        origin = request.headers.get('Origin') or ''
        referer = request.headers.get('Referer') or ''
        source = origin or referer
        if not source:
            from flask import jsonify
            return jsonify({'error': 'CSRF protection: missing Origin/Referer'}), 403
        try:
            parsed = urlparse(source)
            source_host = _normalize(parsed.scheme, parsed.netloc)
        except ValueError:
            # The only thing urlparse raises. An empty host then fails the
            # comparison below, which is the fail-closed direction.
            source_host = ''
        if source_host != expected:
            from flask import jsonify
            return jsonify({'error': 'CSRF protection: Origin/Referer mismatch'}), 403
        return None




def setup_error_handlers(app):
    """Force JSON responses for unhandled errors on /api/* paths.

    Without these handlers, Werkzeug serves its HTML default page when a
    request fails to match a registered route (e.g. a trailing slash that
    no rule covers) or when an unhandled exception escapes a view function.
    Frontends that pipe the response through `r.json()` then surface
    "Unexpected token '<'" / NETWORK_ERROR — the symptom reported in #164.
    Non-API paths keep Flask's default behaviour.
    """
    from werkzeug.exceptions import HTTPException

    @app.errorhandler(HTTPException)
    def _api_http_exception(e):
        if request.path.startswith('/api/'):
            return jsonify({
                'error': e.name,
                'message': e.description,
                'code': error_code_for_status(e.code, e.name),
                'status': e.code,
            }), e.code
        return e

    @app.errorhandler(Exception)
    def _api_unhandled_exception(e):
        if not request.path.startswith('/api/'):
            raise e
        logger.exception(
            "Unhandled exception in API request",
            path=request.path,
            method=request.method,
        )
        return jsonify({
            'error': 'Internal Server Error',
            'message': 'An unexpected error occurred. Check the server logs for details.',
            'code': 'INTERNAL_SERVER_ERROR',
            'status': 500,
        }), 500


def worker_count():
    """How many gunicorn workers this process is one of, or None.

    A worker cannot ask itself this — each one is a separate process — so it
    reads the command line of its parent, which is the gunicorn master. That
    works on Linux, which is what the image runs; anywhere else it answers
    None and the caller says nothing rather than guessing.

    Returns None as well when the parent is not gunicorn at all, which is the
    case for `python app.py`, for pytest, and for anything embedding the app.
    """
    try:
        parent = os.getppid()
        with open(f'/proc/{parent}/cmdline', 'rb') as handle:
            argv = handle.read().split(b'\0')
    except (OSError, ValueError):
        return None

    args = [a.decode('utf-8', 'replace') for a in argv if a]
    if not any('gunicorn' in a for a in args):
        return None
    for index, arg in enumerate(args):
        if arg in ('-w', '--workers'):
            # A flag with no value is a command gunicorn would itself reject.
            # Answer None rather than falling through to the default: a guess
            # about a command line that cannot run is worse than no answer.
            if index + 1 >= len(args):
                return None
            try:
                return int(args[index + 1])
            except ValueError:
                return None
        if arg.startswith('--workers='):
            try:
                return int(arg.split('=', 1)[1])
            except ValueError:
                return None
    # gunicorn's own default is 1 when nothing says otherwise.
    return 1


def warn_if_multiple_workers():
    """Say so, loudly, if the single-worker assumption has been violated.

    Two things in CertMate are correct only under one worker, and both fail
    silently rather than visibly:

    * **APScheduler runs in-process.** Two workers means two schedulers, so
      every certificate is examined — and renewed — twice, against the CA's
      rate limits.
    * **The per-domain lock is a threading.Lock**, so with two workers it is
      two locks. Two requests for one domain would run certbot concurrently
      against the same --config-dir and interleave the four-file publish,
      producing the torn generation `reconcile_served_copies` exists to
      repair — deliberately rather than by a crash.

    The image ships `--workers 1` and the Helm chart pins one replica and
    refuses more at template time. Nothing checked the case where someone
    overrides the command, which is the one way left to reach it.
    """
    workers = worker_count()
    if workers is None or workers <= 1:
        return workers
    # get_certmate_logger returns a StructuredLogger, whose methods take
    # (message, **fields) — not the stdlib's lazy %-args. Passing them raises
    # TypeError, which inside a startup check would turn a warning about a
    # misconfiguration into a failure to boot.
    logger.critical(
        f"CertMate is running with {workers} gunicorn workers. It is a "
        "single-worker application: the renewal scheduler runs in-process, "
        "so every certificate will be examined and renewed once PER WORKER "
        "against the CA's rate limits, and the per-domain lock that "
        "serialises issuance is per-process, so two requests for one domain "
        "can run certbot concurrently and publish a mixed set of files. Run "
        "with --workers 1 and raise --threads instead.",
        workers=workers)
    return workers


def setup_api_contract_headers(app):
    """Tell every caller which interface they are talking to.

    The only version a client could read was the release number — in the
    Swagger document and in /health — and it moves on every patch whether or
    not anything a caller depends on moved with it. A client that pinned it
    would refuse a patch that changed nothing; one that ignored it had nothing
    else to read.

    `X-CertMate-API-Version` carries API_CONTRACT_VERSION, which moves only
    when the surface does. Sent as a header rather than only as a field so a
    client learns it from any response, including the error it is trying to
    understand, without a second call.

    Deprecation announcements ride along here for the same reason: see
    modules/api/deprecation.py.
    """
    from .core.constants import API_CONTRACT_VERSION
    from .api.deprecation import apply_deprecation_headers

    @app.after_request
    def _api_version(response):
        response.headers.setdefault('X-CertMate-API-Version',
                                    API_CONTRACT_VERSION)
        return response

    apply_deprecation_headers(app)
    # One form for every date-time an answer carries (#1127): modules/api/timestamps.py.
    from modules.api.timestamps import apply_timestamp_form
    apply_timestamp_form(app)


def setup_correlation_ids(app):
    """Give every request an id, and put it in every log line it produces.

    The structured logger has always had a `request_id` field and a LogContext
    to fill it. Nothing ever set either: the field was read off `g.request_id`,
    which no code assigned, and the slow-request watchdog took the raw
    `X-Request-Id` header — so on the overwhelmingly common case of a caller
    that sends no such header, every log line carried `request_id: null` and
    two lines from the same request could not be told from two lines from
    different ones.

    Three decisions here, none of them obvious:

    * a caller-supplied id is honoured, because the point of the header is to
      let a caller stitch its logs to ours — but only if it is an opaque token
      (see clean_correlation_id). An id reaches a log line and a response
      header, so an unbounded or newline-carrying one would let a caller write
      its own log entries and split the header. A rejected id is REPLACED by a
      generated one rather than sanitised: an id the caller did not send and
      cannot match is worse than an honest new one.
    * the id is echoed back in `X-Request-Id`, so a caller that sent nothing
      can still quote it in a bug report.
    * `g.request_id` is set as well as the log context, because
      `get_request_context()` already reads it and the slow-request watchdog
      reports it.
    """
    from .core.structured_logging import (
        LogContext, clean_correlation_id, new_correlation_id,
    )

    @app.before_request
    def _bind_correlation_id():
        from flask import g, request
        supplied = clean_correlation_id(request.headers.get('X-Request-Id'))
        g.request_id = supplied or new_correlation_id()
        # Entered here and exited in teardown rather than wrapping the view:
        # the id must be on the log lines of before_request handlers, error
        # handlers and after_request handlers too, which a decorator around
        # the view would miss.
        g._log_context = LogContext(request_id=g.request_id)
        g._log_context.__enter__()

    @app.after_request
    def _echo_correlation_id(response):
        from flask import g
        request_id = getattr(g, 'request_id', None)
        if request_id and 'X-Request-Id' not in response.headers:
            response.headers['X-Request-Id'] = request_id
        return response

    @app.teardown_request
    def _release_correlation_id(_exc):
        from flask import g
        context = getattr(g, '_log_context', None)
        if context is not None:
            try:
                context.__exit__(None, None, None)
            except Exception:  # pragma: no cover - defensive
                logger.debug("Could not release the request log context")


def _script_nonce():
    """The value this response's inline scripts carry, made the first time it is asked for.

    One per request and never reused: a script is the page's own when it
    carries it, and an injected one cannot know it. Made on demand so that a
    response that renders no template (the API, a file) and an error raised
    before any hook ran are served the same way.
    """
    if 'csp_nonce' not in g:
        g.csp_nonce = secrets.token_urlsafe(18)
    return g.csp_nonce


def setup_security_headers(app):
    @app.context_processor
    def nonce_for_templates():
        return {'csp_nonce': _script_nonce()}

    @app.after_request
    def add_security_headers(response):
        response.headers['X-Frame-Options'] = 'SAMEORIGIN'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-XSS-Protection'] = '1; mode=block'
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        if 'Content-Security-Policy' not in response.headers:
            response.headers['Content-Security-Policy'] = (
                "default-src 'self'; "
                # No 'unsafe-eval' and no 'unsafe-inline' for scripts (#314).
                #
                # Alpine is the `@alpinejs/csp` build, which parses an
                # expression itself where the standard build compiles it with
                # `new Function()`, and reaches nothing outside the component it
                # is evaluated in. No markup carries an event handler: a control
                # names an action (static/js/certmate.js). And the <script>
                # blocks written into the templates carry this response's
                # nonce, which is how the browser tells them from one that was
                # injected.
                #
                # ReDoc and its Montserrat/Roboto fonts used to require a CDN
                # script-src/style-src/font-src whitelist. v2.4.15 self-hosts the
                # redoc.standalone.js bundle under static/js/ and pins ReDoc's
                # typography to the system-font stack, so no font or script is
                # fetched from fonts.googleapis.com, fonts.gstatic.com or
                # cdn.redoc.ly.
                #
                # One residue: the vendored bundle still hardcodes
                # `cdn.redoc.ly/redoc/logo-mini.svg` for the sidebar logo
                # (static/js/redoc.standalone.js). `img-src 'self' data:` below
                # is what stops that request being made — ReDoc's own onError
                # handler then hides the element, so /redoc renders correctly
                # and makes no third-party request. Worth knowing that the
                # air-gap property there rests on the CSP, not on the bundle
                # being clean: loosening img-src would reintroduce the egress.
                f"script-src 'self' 'nonce-{_script_nonce()}'; "
                "style-src 'self' 'unsafe-inline'; "
                "font-src 'self'; "
                "img-src 'self' data:; "
                # Deployment-status checks (#125) cross-fetch every monitored
                # domain to verify it's serving the expected cert — these are
                # by definition NOT same-origin. Allow https: + a websocket
                # scheme for any future real-time push. data: stays excluded.
                "connect-src 'self' https: wss:; "
                "frame-ancestors 'self'; "
                "form-action 'self'; "
                "base-uri 'self'; "
                "object-src 'none'"
            )
        response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=(), payment=()'

        hsts_enabled = os.getenv('CERTMATE_ENABLE_HSTS', '').lower() == 'true'
        is_https = (request.is_secure or app.config.get('PREFERRED_URL_SCHEME') == 'https')

        if is_https or hsts_enabled:
            response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains; preload'
        return response


def _role_required_before_validation(view_class, verb):
    """The role a flask-restx method asks for, if its body is validated.

    None when the method declares no request model (nothing is validated, so
    nothing runs ahead of its own role check) or no `require_role`.
    """
    method = getattr(view_class, verb.lower(), None)
    if method is None or not getattr(method, '__apidoc__', {}).get('expect'):
        return None
    markers = [getattr(method, '_certmate_protection', None)]
    markers += [getattr(decorator, '_certmate_protection', None)
                for decorator in getattr(view_class, 'method_decorators', None) or []]
    for marker in markers:
        if marker and marker.startswith('require_role:'):
            return marker.split(':', 1)[1]
    return None


def setup_authorization_before_validation(app, container: AppContainer):
    """Who is asking is settled before what they sent is read.

    flask-restx validates a request's body against the route's model before it
    calls the method, and the role check is a decorator on the method. So a
    request with no credentials was answered about its body ("'domain' is a
    required property") by a route that would have refused it either way. Here
    the same check the decorator makes (`AuthManager.authorize`) runs first,
    for the methods that have both a model and a role. The decorator still
    runs afterwards; this only moves the refusal ahead of the validation.
    """
    from flask import request as flask_request
    auth = container.managers.get('auth')
    if auth is None:
        return

    @app.before_request
    def authorize_before_validation():
        view = app.view_functions.get(flask_request.endpoint)
        view_class = getattr(view, 'view_class', None)
        if view_class is None:
            return None
        role = _role_required_before_validation(view_class, flask_request.method)
        return auth.authorize(role) if role else None


def setup_rate_limiting(app, container: AppContainer):
    from flask import request as flask_request, jsonify as flask_jsonify
    rate_limiter = container.managers.get('rate_limiter')
    if not rate_limiter:
        return

    @app.before_request
    def check_rate_limit():
        path = flask_request.path
        if not path.startswith('/api/'):
            return None
        # /api/auth/ is exempt from this limiter (login has its own, and the
        # rest are reads the dashboard polls on every page, oidc/settings and
        # oidc/config among them), EXCEPT the OIDC callback. The callback is the
        # one auth endpoint an unauthenticated caller can make do real work (it
        # calls out to the IdP) and the dashboard never polls it, so it is the
        # one brought under the limiter, which it was not before: on a fresh
        # instance it had no limit at all.
        if path.startswith('/api/auth/') and path != '/api/auth/oidc/callback':
            return None
        # Admin can turn API rate limiting off entirely from settings (#319),
        # e.g. when a trusted automation fleet behind one IP would otherwise
        # trip a shared bucket. Defaults to on.
        if not rate_limiter.config.is_enabled():
            return None

        client_ip = flask_request.remote_addr or '0.0.0.0'  # nosec B104
        # Bucketing (#420). The per-API-key bucket exists so that many clients
        # behind one NAT/proxy IP don't share a single limit, and so an abusive
        # key is throttled independently of its source IP. But keying ONLY on
        # the caller-supplied token — hashed before it is validated — meant a
        # fresh bucket per request: `curl -H "Authorization: Bearer $RANDOM"`
        # in a loop was never limited, which also left the deliberately
        # unauthenticated OCSP and CRL endpoints unprotected, and flooded the
        # limiter towards MAX_KEYS until it evicted legitimate IP buckets.
        #
        # So: a coarse per-IP ceiling is ALWAYS checked, and checked first, so
        # a token-varying caller is cut off (and stops minting buckets) before
        # the per-key bucket is ever touched. The per-key bucket is then an
        # additional, tighter limit, not a replacement.
        auth_header = flask_request.headers.get('Authorization', '')
        key_identifier = None
        if auth_header.startswith('Bearer '):
            import hashlib
            token = auth_header[7:].strip()
            key_identifier = 'key:' + hashlib.sha256(token.encode()).hexdigest()[:32]
        identifier = 'ip:' + client_ip
        endpoint = 'default'
        if 'certificates' in path and 'create' in path:
            endpoint = 'certificate_create'
        elif 'certificates' in path and 'batch' in path:
            endpoint = 'certificate_batch'
        elif path.rstrip('/').endswith('/api/probe'):
            endpoint = 'probe'
        elif 'certificates' in path and 'renew' in path:
            endpoint = 'certificate_renew'
        elif 'certificates' in path and 'revoke' in path:
            endpoint = 'certificate_revoke'
        elif 'certificates' in path:
            endpoint = 'certificate_list'
        elif 'ocsp' in path:
            endpoint = 'ocsp_status'
        elif 'crl' in path:
            endpoint = 'crl_download'

        def _rate_limited():
            return flask_jsonify({
                'error': 'Rate limit exceeded',
                'message': 'Too many requests.',
                'retry_after': 60
            }), 429

        # Order matters: the IP ceiling first, so an abusive caller is
        # rejected without ever allocating a per-key bucket.
        if not rate_limiter.is_allowed(identifier, 'ip_ceiling'):
            return _rate_limited()

        # Then the working limit, per key when a bearer token is presented,
        # per IP otherwise (cookie/session and anonymous callers).
        bucket = key_identifier if key_identifier is not None else identifier
        if not rate_limiter.is_allowed(bucket, endpoint):
            return _rate_limited()


def create_app(test_config=None):
    """Application Factory for CertMate"""
    global _flask_app
    container = AppContainer()
    setup_directories(container, test_config)

    # Resolve project root (two levels up from modules/factory.py — it was
    # three when this file lived in modules/core/, and #668 moved it)
    # Using absolute paths to ensure reliability across environments (Docker, local, tests)
    factory_path = Path(__file__).resolve()
    base_dir = factory_path.parent.parent
    template_dir = (base_dir / "templates").resolve()
    static_dir = (base_dir / "static").resolve()

    if not template_dir.exists():
        logger.warning(f"Template directory not found at {template_dir}")
    if not static_dir.exists():
        logger.warning(f"Static directory not found at {static_dir}")

    app = Flask(
        __name__,
        template_folder=str(template_dir),
        static_folder=str(static_dir)
    )
    container.app = app

    configure_app(container, app, test_config)
    initialize_managers(container, app)
    app.config['MANAGERS'] = container.managers

    # Loud, once-at-startup warning when the instance will serve every request
    # as admin because nothing is configured yet. An operator who exposes
    # CertMate before completing setup — or who never set API_BEARER_TOKEN —
    # otherwise has no signal that the whole API is wide open.
    try:
        _auth = container.managers.get('auth')
        if _auth is not None and _auth.is_setup_mode():
            logger.warning(
                "CertMate is running UNAUTHENTICATED: no local-auth user and no "
                "operator-provided API bearer token, so EVERY request is served "
                "as admin. Anyone who can reach this instance has full control "
                "of all certificates and private keys. Complete setup (create an "
                "admin and enable local auth) or set API_BEARER_TOKEN before "
                "exposing it."
            )
        elif _auth is not None:
            # Keys created while the instance was in setup mode were created by
            # whoever could reach it then, and they stay valid after setup. They
            # can no longer be minted; the ones that exist wait for review.
            # Said here, in the log, and in Settings -> API Keys: never on the
            # unauthenticated /health, which would tell whoever planted one
            # that it is still there.
            # This module's logger is a StructuredLogger: message plus keyword
            # fields, no %-arguments (a positional one raises TypeError, which
            # the except below would have swallowed at debug level).
            unreviewed = _auth.unreviewed_setup_keys()
            if unreviewed:
                logger.critical(
                    f"{len(unreviewed)} API key(s) were created while this instance "
                    "was in setup mode, when every request was served as admin to "
                    "anyone who could reach it. Nobody can vouch for who created "
                    "them, and they are still valid. Review them in Settings -> API "
                    "Keys: confirm the ones you made, revoke the rest.",
                    unreviewed_setup_keys=len(unreviewed))
            restricted_admins = _auth.restricted_admin_keys()
            if restricted_admins:
                # Named by their key name, never by token. Not on /health: this
                # is for whoever reads the instance's own log.
                logger.warning(
                    f"{len(restricted_admins)} API key(s) are stored with the admin "
                    "role and allowed_domains. An admin key cannot be restricted to "
                    "domains, so each acts as an operator within its domains. Replace "
                    "them with an operator key (restricted) or an admin key "
                    "(unrestricted): " + ", ".join(restricted_admins),
                    restricted_admin_keys=len(restricted_admins))
    except Exception as e:
        logger.debug(f"Setup-mode startup check failed: {e}")

    # Enforce the request models the API already publishes.
    #
    # Ten endpoints declare a model with @api.expect and put it in the Swagger
    # document. Nothing validated against it: no validate=True, no
    # RESTX_VALIDATE — so the published schema was documentation that nothing
    # checked, and a caller reading it was told about a boundary that did not
    # exist.
    #
    # What this actually adds, measured rather than assumed, is REQUIRED-field
    # and TYPE checking. It does NOT add enum checking: a key_size of 1024 is
    # still passed through to the application, which rejects it with a better
    # message than JSON Schema would ("key_size must be one of [2048, 3072,
    # 4096], got 1024"). The enums stay in the model because they are true and
    # they document the API; tests/test_request_models_are_enforced.py pins
    # them against the validators that do the enforcing, so the document and
    # the behaviour cannot drift apart.
    #
    # One behaviour change worth stating: an explicit null for an optional
    # typed field is now a 400 ("None is not of type 'integer'") rather than
    # being ignored. Omitting the field is the way to say "use the default",
    # and that is what the UI and the clients do.
    app.config['RESTX_VALIDATE'] = True
    setup_api(container, app)
    register_web_routes(app, container.managers)
    register_acme_routes(app, container.managers)
    setup_csrf_protection(app)
    setup_error_handlers(app)
    setup_security_headers(app)
    setup_correlation_ids(app)
    setup_api_contract_headers(app)
    setup_rate_limiting(app, container)
    # After the rate limit, so a flood of unauthenticated requests is still counted.
    setup_authorization_before_validation(app, container)
    setup_slow_request_logging(app, container)
    setup_health_port(app, container)

    # Make the app instance available to background APScheduler jobs before
    # starting the scheduler so recovered misfired jobs can push an app context.
    _flask_app = app
    setup_scheduler(container)
    reconcile_served_copies(container)
    # EAB keys certbot logged before #1461, masked once, off the startup path.
    from .core.certbot_logs import mask_in_background
    container.certbot_log_mask = mask_in_background(container.cert_dir, container.data_dir)
    held = container.managers.get('inventory_held')
    container.inventory_held_sync = held.record_all_in_background() if held else None
    check_issuance_readiness(container)
    warn_if_multiple_workers()
    _stop_background_work_at_exit(container)

    return app, container


def stop_background_work(container: AppContainer) -> dict:
    """Stop everything this process started in the background, in order.

    Four things run outside a request: the APScheduler that drives renewals,
    the issuance thread pool behind the async API, the slow-request watchdog,
    and the event bus that delivers deploy hooks. Three of them published a way
    to be stopped and only one was ever called — `IssuanceExecutor.shutdown()`
    had no caller anywhere, and the watchdog's `stop_event` was handed to the
    container and never set. A stop handle nobody calls is not a safety net; it
    reads like one in review, which is worse than not having it.

    Order is the point, not the calls. Producers first, consumers last: the
    scheduler can queue a renewal, a renewal publishes an event, and an event
    dispatches a deploy hook — so stopping the bus first would drain a queue
    that is still being filled. The watchdog goes with them because it only
    reports on requests, and by here there are none.

    Bounded throughout. Nothing here waits for a certbot subprocess or a deploy
    hook: the scheduler is asked not to wait, the pool cancels what no worker
    has started, and the bus drains against a deadline. What could not be
    finished is named in the log rather than waited for.

    Idempotent: `python app.py` calls this on Ctrl-C and atexit calls it again
    on the way out, and under gunicorn only atexit does.
    """
    summary = {'scheduler': None, 'issuance': [], 'undelivered': 0,
               'checkpoint': None}
    if container.shutdown_complete:
        return summary
    container.shutdown_complete = True

    # The health port goes first: by here nothing it reports will stay true.
    # Partial containers (most of the test suite) have no managers at all.
    health_server = (container.managers or {}).get('health_server')
    if health_server is not None:
        health_server.shutdown()
        health_server.server_close()

    if container.scheduler is not None:
        if not getattr(container.scheduler, 'running', True):
            # Never started, or already stopped. Not a fault, and saying so at
            # WARNING on every clean exit is how a real warning gets ignored.
            summary['scheduler'] = 'not running'
        else:
            try:
                # wait=False: a renewal sweep runs for minutes, and holding
                # exit open for it only means the container runtime kills us
                # instead.
                container.scheduler.shutdown(wait=False)
                summary['scheduler'] = 'stopped'
            except Exception as e:
                # Refusing to stop. The process is going away and this must
                # not become a traceback — but it is worth a line, because
                # "stopped" happening and "stopped" being reported were
                # previously indistinguishable.
                summary['scheduler'] = f'not stopped cleanly: {e}'
                logger.warning(f"Scheduler did not stop cleanly: {e}")

    managers = container.managers or {}

    executor = managers.get('cert_executor')
    if executor is not None:
        try:
            summary['issuance'] = executor.shutdown() or []
        except Exception as e:
            logger.warning(f"Issuance executor did not stop cleanly: {e}")

    watchdog = container.request_watchdog or {}
    stop_event = watchdog.get('stop_event')
    if stop_event is not None:
        # It is a daemon thread, so this changes nothing about whether the
        # process exits. It changes whether the thread is torn down in the
        # middle of formatting another thread's stack.
        stop_event.set()

    bus = managers.get('events')
    if bus is not None:
        try:
            summary['undelivered'] = bus.stop() or 0
        except Exception as e:
            logger.warning(f"Event bus did not stop cleanly: {e}")

    # Seal the tail, last of all. A signed checkpoint is written every
    # `checkpoint_interval` entries, and nothing called it on the way out — so
    # the entries since the last one stayed unsealed, and anyone who could
    # write the file could drop them without the verification noticing.
    # `docs/compliance.md` lists that as a known limit.
    #
    # After the bus, deliberately: draining it dispatches handlers, and some of
    # them append audit entries. Sealing before that would sign a head that is
    # about to move and leave the newest entries — the ones written while
    # shutting down — outside the checkpoint this exists to create.
    #
    # It narrows the window rather than closing it. A crash or a SIGKILL still
    # leaves a tail, and an operator who holds the signing key can still
    # re-sign over a rewritten chain. Clean stops are the common case, and this
    # is what makes them prove something.
    audit = managers.get('audit')
    if audit is not None:
        try:
            checkpoint = audit.write_checkpoint()
            # None is a legitimate answer: no signer, or an empty chain. Told
            # apart from a failure, which logs.
            summary['checkpoint'] = checkpoint.get('seq') if checkpoint else None
        except Exception as e:
            summary['checkpoint'] = None
            logger.warning(f"Audit chain was not sealed on shutdown: {e}")

    return summary


def _stop_background_work_at_exit(container: AppContainer):
    """Register the shutdown above on the one hook both entry points have.

    There is no shutdown hook to hang this on otherwise: the image runs
    gunicorn from a plain command line, so there is no gunicorn config file
    with on_exit, and app.py's KeyboardInterrupt handler only covers
    `python app.py`. atexit runs when a gunicorn worker exits on SIGTERM, and
    does not run on SIGKILL — which is the correct behaviour for work that
    must never delay a kill.

    Registered here rather than in each component's constructor so that
    building one in a test does not leave a handler behind holding a reference
    to it.
    """
    atexit.register(stop_background_work, container)


def check_issuance_readiness(container: AppContainer):
    """Find out at startup whether certbot can run, not at the first renewal.

    certbot is the one dependency without which nothing works, and it was the
    one dependency nothing checked: a broken certbot produced an instance that
    started, reported ready, scheduled renewals and failed at the first one.
    The probe records its answer in `managers['issuance_status']`, which
    /health reports and /health/ready gates on — so a certbot that cannot run
    flips the pod out of rotation for the same reason a dead scheduler does.

    See modules.core.issuance_readiness for why this runs the command rather
    than checking that the file exists.
    """
    from .core import issuance_readiness
    try:
        status = issuance_readiness.probe(
            container.managers.get('shell_executor'))
    except Exception as e:
        logger.error(f"certbot readiness probe itself failed: {e}")
        status = issuance_readiness.get_status()
    container.managers['issuance_status'] = status
    return status


def reconcile_served_copies(container: AppContainer):
    """Repair any served certificate copy that a crash left half-published.

    Promoting a renewed certificate is four renames, so a process killed
    between the second and the third leaves a mixed generation on disk — a new
    certificate beside the previous private key, which is served and deployed
    exactly as if it were valid. The renewal sweep already reconciles this, but
    only when it next visits the domain. A torn promote is caused by a process
    dying, and a process that dies gets restarted: startup is the first moment
    anyone can notice, so it is where the repair belongs.

    Never raises and never blocks startup. The manager logs each repair; this
    wrapper exists so that a certificate manager which failed to build, or a
    filesystem that cannot be walked, does not stop the app from serving.
    """
    certificates = container.managers.get('certificates')
    if certificates is None or not hasattr(certificates,
                                           'reconcile_served_copies'):
        return
    try:
        certificates.reconcile_served_copies()
    except Exception as e:
        logger.error(
            f"Could not reconcile served certificate copies at startup: {e}. "
            f"A certificate interrupted mid-publish may still be serving a "
            f"key that does not match it.")
