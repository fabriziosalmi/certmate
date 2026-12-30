"""The frontend provider lists must cover every backend DNS provider.

The backend is a single, test-pinned source of truth
(test_provider_wiring_consistency.py), but the UI hand-maintains its own
provider lists in HTML/JS. They had silently drifted: arvancloud, infomaniak,
acme-dns and hetzner-cloud were issuable via the API but absent from the
settings picker entirely (a user could not configure them), and vultr had a
radio + Add-Account button but no modal field schema, so its modal rendered
empty.

These ratchets make that drift a build break: the provider picker and the
quick-add select must list exactly the canonical providers, and every
Add-Account button must have a credential schema to render.
"""
import re
from pathlib import Path

import pytest

from modules.core.dns_providers import DNSManager

pytestmark = [pytest.mark.unit]

_ROOT = Path(__file__).resolve().parent.parent
_SUPPORTED = set(DNSManager.SUPPORTED_PROVIDERS)


def _read(rel):
    return (_ROOT / rel).read_text()


def test_settings_dns_radio_picker_covers_all_providers():
    """templates/partials/settings_dns.html — the DNS provider radio picker
    must offer exactly the canonical provider set."""
    html = _read('templates/partials/settings_dns.html')
    radios = set(re.findall(r'name="dns_provider"\s+value="([a-z0-9-]+)"', html))
    missing = _SUPPORTED - radios
    extra = radios - _SUPPORTED
    assert not (missing or extra), (
        f"settings_dns.html provider radios drifted from "
        f"DNSManager.SUPPORTED_PROVIDERS: missing={sorted(missing)} "
        f"extra={sorted(extra)}"
    )


def test_settings_dns_radios_have_config_blocks():
    """Every provider radio must have a matching #<provider>-config block, or
    selecting it shows an empty configuration panel."""
    html = _read('templates/partials/settings_dns.html')
    radios = set(re.findall(r'name="dns_provider"\s+value="([a-z0-9-]+)"', html))
    config_blocks = set(re.findall(r'id="([a-z0-9-]+)-config"', html))
    missing = radios - config_blocks
    assert not missing, (
        f"provider radios with no #<provider>-config block: {sorted(missing)}"
    )


def test_index_quick_add_select_covers_all_providers():
    """templates/index.html — the quick-add domain DNS provider <select>
    must offer exactly the canonical provider set."""
    html = _read('templates/index.html')
    m = re.search(r'data-change="updateAccountSelection".*?</select>', html, re.S)
    assert m, "could not locate the quick-add DNS provider <select> in index.html"
    options = set(re.findall(r'<option value="([a-z0-9-]+)"', m.group(0)))
    missing = _SUPPORTED - options
    extra = options - _SUPPORTED
    assert not (missing or extra), (
        f"index.html quick-add provider select drifted from "
        f"DNSManager.SUPPORTED_PROVIDERS: missing={sorted(missing)} "
        f"extra={sorted(extra)}"
    )


def test_add_account_buttons_have_modal_field_schema():
    """Every Add-Account button (`data-click="showAddAccountModal"` with the
    provider as its argument) must have a credential schema in settings.js
    getProviderFields, or its modal renders no fields (the vultr bug)."""
    html = _read('templates/partials/settings_dns.html')
    button_providers = set(re.findall(
        r"""data-click="showAddAccountModal" data-args='\["([a-z0-9-]+)"\]'""", html))
    # The buttons are found by how they are written: a rewrite of the markup
    # that this pattern no longer matches must not pass for "no buttons".
    assert len(button_providers) >= 8, button_providers

    js = _read('static/js/settings.js')
    start = js.index('function getProviderFields')
    end = js.index('var fields = fieldMappings[provider]', start)
    schema_keys = set(re.findall(r"'([a-z0-9-]+)':\s*\[", js[start:end]))

    missing = button_providers - schema_keys
    assert not missing, (
        f"providers with an Add-Account button but no getProviderFields schema "
        f"(empty modal): {sorted(missing)}"
    )


# ---------------------------------------------------------------------------
# #382: the unified create/edit certificate drawer must be titled by mode.
# Static ratchets (no browser): the title node is parameterizable and the
# edit-mode switch actually swaps it — the drawer used to say "Create New
# Certificate" while editing an existing certificate.
# ---------------------------------------------------------------------------

def test_cert_drawer_title_is_parameterizable():
    html = _read('templates/index.html')
    m = re.search(r'<h2 id="drawerTitle"[^>]*>.*?</h2>', html, re.S)
    assert m, "index.html must expose the drawer title as #drawerTitle"
    assert 'Create New Certificate' in m.group(0), (
        "the default (create-mode) drawer title must remain the create title"
    )


def test_edit_mode_swaps_drawer_title():
    js = _read('static/js/dashboard.js')
    mode_fn = re.search(r'function setReissueFormMode\(.*?\n    \}', js, re.S)
    assert mode_fn, "setReissueFormMode not found in dashboard.js"
    body = mode_fn.group(0)
    assert "getElementById('drawerTitle')" in body, (
        "edit mode must retitle the drawer (#382), not only swap the submit button"
    )
    assert 'Edit Certificate' in body
    # Leaving edit mode must restore the stashed create-mode markup.
    assert 'createContent.set(title, CertMate.keepContent(title))' in body
    assert 'createContent.get(title)()' in body
