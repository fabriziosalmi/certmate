"""
Shell Execution Module for CertMate
Provides an interface for executing shell commands, enabling easier testing and mocking.
"""

import logging
import os
import subprocess
from typing import List, Optional

logger = logging.getLogger(__name__)

# certbot and acme import cryptography's DSA classes, and cryptography 51
# deprecated DSA: every certbot run starts by printing that deprecation on
# stderr, before anything certbot itself has to say. CertMate reads that stderr
# as certbot's answer (the failure an operator sees, the version /health
# reports), so a certbot child is told to ignore that one warning, and only it.
CERTBOT_WARNING_FILTERS = ('ignore:DSA is deprecated',)


def certbot_environment(env=None) -> dict[str, str]:
    """*env* (this process's environment when None) for a certbot child.

    The filters go last, after the operator's own PYTHONWARNINGS, which are
    kept: the last filter that matches wins, so even an ``error`` the operator
    set cannot turn that one deprecation into a certbot crash.
    """
    env = dict(os.environ if env is None else env)
    filters = [f for f in env.get('PYTHONWARNINGS', '').split(',')
               if f and f not in CERTBOT_WARNING_FILTERS]
    env['PYTHONWARNINGS'] = ','.join([*filters, *CERTBOT_WARNING_FILTERS])
    return env


def _is_certbot(cmd) -> bool:
    return bool(cmd) and os.path.basename(str(cmd[0])) == 'certbot'


# The flags whose next argument is a credential or an address; one list, used
# by every log line that prints a command. CertMate no longer puts the EAB pair
# on certbot's command line (#1461: certbot logs its own command line), so for
# those two flags this is a second line of defence for any command that does.
_SENSITIVE_FLAGS = frozenset({'--eab-kid', '--eab-hmac-key', '--email'})


def redact_command(cmd) -> list[str]:
    """The command as text that is safe to log: the value after a credential flag is ``***``."""
    safe: list[str] = []
    mask_next = False
    for part in cmd:
        part = str(part)
        flag, equals, _ = part.partition('=')
        if mask_next:
            safe.append('***')
            mask_next = False
        elif part in _SENSITIVE_FLAGS:
            safe.append(part)
            mask_next = True
        elif equals and flag in _SENSITIVE_FLAGS:
            safe.append(f'{flag}=***')
        else:
            safe.append(part)
    return safe

class ShellExecutor:
    """Interface for executing shell commands"""

    # A real execution runs certbot, which materialises certificate files on
    # disk. Callers can key post-execution filesystem assertions on this so a
    # non-executing double (MockShellExecutor) doesn't trip them.
    produces_artifacts = True

    def run(self, cmd: List[str], check: bool = False, capture_output: bool = True, 
            text: bool = True, timeout: Optional[int] = None, **kwargs) -> subprocess.CompletedProcess:
        """
        Run a shell command.
        
        Args:
            cmd: List of command arguments
            check: Whether to raise CalledProcessError if return code is non-zero
            capture_output: Whether to capture stdout/stderr
            text: Whether to decode output as text
            timeout: Timeout in seconds
            **kwargs: Additional arguments passed to subprocess.run
            
        Returns:
            subprocess.CompletedProcess instance
        """
        if _is_certbot(cmd):
            kwargs['env'] = certbot_environment(kwargs.get('env'))
        try:
            logger.debug(f"Executing command: {' '.join(redact_command(cmd))}")
            return subprocess.run(
                cmd,
                check=check,
                capture_output=capture_output,
                text=text,
                timeout=timeout,
                **kwargs
            )
        except subprocess.TimeoutExpired:
            logger.error(f"Command timed out: {' '.join(redact_command(cmd))}")
            raise
        except Exception as e:
            logger.error(f"Command execution failed: {e}")
            raise

class MockShellExecutor(ShellExecutor):
    """Mock implementation for testing"""

    # The mock returns canned results without running certbot, so no
    # certificate files appear on disk; skip artifact-existence checks.
    produces_artifacts = False

    def __init__(self):
        self.commands_executed = []
        self.envs_executed = []  # env dict passed alongside each command
        self.responses = {}  # Map cmd_substring -> (returncode, stdout, stderr)
        self.response_queue = []  # Queue of responses for sequential calls
        self.call_count = 0
        
    def add_response(self, cmd_substring: str, returncode: int = 0, stdout: str = "", stderr: str = ""):
        """Add a canned response for a command containing the substring"""
        self.responses[cmd_substring] = (returncode, stdout, stderr)
    
    def set_next_result(self, returncode: int = 0, stdout: str = "", stderr: str = "", should_timeout: bool = False):
        """Queue a response for the next command execution"""
        self.response_queue.append({
            'returncode': returncode,
            'stdout': stdout,
            'stderr': stderr,
            'should_timeout': should_timeout
        })
        
    @staticmethod
    def _honour_output_files(kwargs, stdout: str, stderr: str) -> None:
        """Write the canned output where the caller asked for it.

        A caller that passes `stdout=<file>` gets a real process writing to
        that file, and reads it back afterwards — the deploy-hook runner does
        exactly this, so that a hook which backgrounds something is not
        reported as a timeout. A double that answers only through the
        returned object does not stand in for that, and three tests went red
        holding output the code no longer looks at. A double that does not
        honour the contract it replaces hides whatever depends on the
        contract.
        """
        for key, text in (('stdout', stdout), ('stderr', stderr)):
            target = kwargs.get(key)
            if target is None or not hasattr(target, 'write'):
                continue
            payload = text or ''
            try:
                target.write(payload.encode('utf-8'))
            except TypeError:          # opened in text mode
                target.write(payload)

    def run(self, cmd: List[str], **kwargs) -> subprocess.CompletedProcess:
        cmd_str = " ".join(cmd)
        self.commands_executed.append(cmd_str)
        self.envs_executed.append(kwargs.get('env'))
        self.call_count += 1
        logger.info(f"Mock Executing: {' '.join(redact_command(cmd))}")
        
        # Check for queued response first
        if self.response_queue:
            response = self.response_queue.pop(0)
            if response['should_timeout']:
                raise subprocess.TimeoutExpired(cmd, kwargs.get('timeout', 0))
            self._honour_output_files(kwargs, response['stdout'],
                                      response['stderr'])
            return subprocess.CompletedProcess(
                cmd, 
                response['returncode'], 
                response['stdout'], 
                response['stderr']
            )
        
        # Look for canned response by substring
        for k, v in self.responses.items():
            if k in cmd_str:
                returncode, stdout, stderr = v
                self._honour_output_files(kwargs, stdout, stderr)
                return subprocess.CompletedProcess(cmd, returncode, stdout, stderr)

        # Default success
        self._honour_output_files(kwargs, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")
