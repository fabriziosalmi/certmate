"""The server runs a command only through ShellExecutor.

ShellExecutor is where a certbot child gets its environment: PYTHONWARNINGS with
cryptography 51's DSA deprecation ignored, after the operator's own filters. The issuance
preflight ran `certbot plugins` with subprocess.run directly, so under an operator's
PYTHONWARNINGS=error certbot failed on the deprecation before listing anything, and an
installed plugin read as missing (measured on the image built from 94d0104). This finds
every reference in app.py and modules/ to a function that runs a command, outside
modules/core/shell.py.
"""
import ast
import pathlib

import pytest

pytestmark = [pytest.mark.unit]

ROOT = pathlib.Path(__file__).resolve().parent.parent
SHELL = ROOT / 'modules' / 'core' / 'shell.py'

# The functions that run a command, by the module that offers them.
RUNS_A_COMMAND = {
    'subprocess': {'run', 'Popen', 'call', 'check_call', 'check_output', 'getoutput', 'getstatusoutput'},
    'os': {'system', 'popen', 'execl', 'execle', 'execlp', 'execlpe', 'execv', 'execve', 'execvp',
           'execvpe', 'spawnl', 'spawnle', 'spawnlp', 'spawnlpe', 'spawnv', 'spawnve', 'spawnvp',
           'spawnvpe', 'posix_spawn', 'posix_spawnp'},
    'pty': {'spawn'},
    'asyncio': {'create_subprocess_exec', 'create_subprocess_shell'},
}


def _runs_a_command(source, filename='<source>'):
    """(line, 'module.function') for each reference in *source* to a function that runs a command.

    A module imported under another name (`import subprocess as sp`) is followed, and so is a
    function imported by name (`from subprocess import run`).
    """
    tree = ast.parse(source, filename=filename)
    modules = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update((alias.asname or alias.name, alias.name)
                           for alias in node.names if alias.name in RUNS_A_COMMAND)
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            module = modules.get(node.value.id)
            if module and node.attr in RUNS_A_COMMAND[module]:
                found.append((node.lineno, f'{module}.{node.attr}'))
        elif isinstance(node, ast.ImportFrom) and node.module in RUNS_A_COMMAND:
            found.extend((node.lineno, f'{node.module}.{alias.name}') for alias in node.names
                         if alias.name in RUNS_A_COMMAND[node.module] or alias.name == '*')
    return sorted(found)


def _server_sources():
    return sorted([ROOT / 'app.py', *(ROOT / 'modules').rglob('*.py')])


def test_the_server_runs_a_command_only_through_the_shell_executor():
    elsewhere = [f'{path.relative_to(ROOT)}:{line} {name}'
                 for path in _server_sources() if path != SHELL
                 for line, name in _runs_a_command(path.read_text(encoding='utf-8'), str(path))]
    assert elsewhere == [], (
        'Run it through ShellExecutor (modules/core/shell.py), which gives a certbot child '
        f'the environment every certbot call gets: {elsewhere}')


def test_the_scan_finds_the_shell_executors_own_call():
    """A scan that found nothing anywhere would pass the test above."""
    assert 'subprocess.run' in {name for _, name in _runs_a_command(SHELL.read_text(encoding='utf-8'))}


@pytest.mark.parametrize('source, expected', [
    ('import subprocess\nsubprocess.run(["certbot", "plugins"])\n', [(2, 'subprocess.run')]),
    ('import subprocess as sp\nsp.Popen(["certbot"])\n', [(2, 'subprocess.Popen')]),
    ('from subprocess import check_output\ncheck_output(["certbot"])\n', [(1, 'subprocess.check_output')]),
    ('from subprocess import *\n', [(1, 'subprocess.*')]),
    ('import os\nos.system("certbot plugins")\n', [(2, 'os.system')]),
    ('import asyncio\nasyncio.create_subprocess_exec("certbot")\n', [(2, 'asyncio.create_subprocess_exec')]),
    # Not a command: the exceptions, and os's other functions.
    ('import subprocess, os\nsubprocess.TimeoutExpired\nos.environ.get("PATH")\n', []),
], ids=['run', 'aliased-module', 'imported-function', 'star-import', 'os-system', 'asyncio', 'not-a-command'])
def test_the_scan_finds_each_way_to_run_a_command(source, expected):
    assert _runs_a_command(source) == expected
