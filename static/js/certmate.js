/**
 * CertMate shared utilities
 * Loaded globally via base.html
 */
(function(window) {
    'use strict';

    var CM = {};

    // ── HTML Escaping ────────────────────────────────────────────
    CM.escapeHtml = function(str) {
        if (str == null) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    };

    // ── One status badge (#1511, P68) ────────────────────────────
    // The state of a row on the server list, the client list and the
    // inventory: a 20 px pill with an icon and a label, in the colour of
    // the state. The client "Active" was a square chip, the shape of the
    // "vpn" usage tag beside it, and the inventory pill another green with
    // no icon. Square chips are for category tags (a usage, a source).
    // Returns HTML: the label and the title are escaped here.
    var STATUS_TONES = {
        success: 'bg-green-500/10 text-success-fg ring-green-500/20',
        warning: 'bg-yellow-500/10 text-warning-fg ring-yellow-500/20',
        danger: 'bg-red-500/10 text-danger-fg ring-red-500/20',
        info: 'bg-blue-500/10 text-info-fg ring-blue-500/20',
        neutral: 'bg-surface-2 text-muted ring-border'
    };
    var STATUS_SHAPE = 'inline-flex items-center gap-1 h-5 px-2 rounded-full text-xs font-medium ' +
        'whitespace-nowrap ring-1 ring-inset ';
    CM.statusBadge = function(tone, icon, label, title) {
        var glyph = String(icon || 'fa-circle').replace(/[^a-z0-9 -]/g, '');
        return '<span class="' + STATUS_SHAPE +
            (STATUS_TONES[tone] || STATUS_TONES.neutral) + '"' +
            (title ? ' title="' + CM.escapeHtml(title) + '"' : '') + '>' +
            '<i class="fas ' + glyph + '" aria-hidden="true"></i>' + CM.escapeHtml(label) + '</span>';
    };
    // The same badge as an element, for a list built as DOM nodes.
    CM.statusBadgeNode = function(tone, icon, label, title) {
        var glyph = String(icon || 'fa-circle').replace(/[^a-z0-9 -]/g, '');
        return CM.el('span', {
            class: STATUS_SHAPE + (STATUS_TONES[tone] || STATUS_TONES.neutral),
            title: title || null
        }, [CM.el('i', {class: 'fas ' + glyph, 'aria-hidden': 'true'}), label == null ? '' : String(label)]);
    };

    // What a CA account still lacks before it can issue, as keys of
    // CA_ACCOUNT_NEEDS: [] when it can. The global contact email stands in
    // for an account's own, as it does when CertMate issues.
    CM.CA_ACCOUNT_NEEDS = {
        acme_url: {noun: 'ACME directory URL', phrase: 'an ACME directory URL'},
        eab: {noun: 'EAB credentials', phrase: 'EAB credentials'},
        email: {noun: 'contact email', phrase: 'a contact email'}
    };
    // A field is given when it has a value or names where its value lives
    // (`<field>_env`, `<field>_file`), as the server reads it
    // (modules/core/secret_refs.py has_value). The reference is not resolved here.
    CM.caAccountHas = function(account) {
        account = account || {};
        return Array.prototype.slice.call(arguments, 1).some(function (field) {
            return Boolean(account[field] || account[field + '_env'] || account[field + '_file']);
        });
    };
    CM.caAccountMissing = function(provider, account, settings) {
        account = account || {};
        var missing = [];
        var acme = provider !== 'letsencrypt' && provider !== 'letsencrypt_staging';
        // The directory URL is a gap only where the server has no pinned one
        // (ca_manager.get_acme_server_url: private_ca and requires_acme_url).
        // DigiCert's is pinned; an account may override it.
        if (acme && (provider === 'private_ca' || provider === 'sectigo') &&
                !account.acme_url) missing.push('acme_url');
        if (acme && provider !== 'private_ca' && !(CM.caAccountHas(account, 'eab_kid', 'eab_key_id') &&
                CM.caAccountHas(account, 'eab_hmac', 'eab_hmac_key'))) missing.push('eab');
        if (!(account.email || (settings && settings.email))) missing.push('email');
        return missing;
    };
    // The missing keys in one sentence part: 'noun' words for "No ...",
    // 'phrase' words for "... needs ...", e.g. "an ACME directory URL, EAB
    // credentials and a contact email".
    CM.caAccountMissingText = function(missing, form, conjunction) {
        var words = missing.map(function (key) { return CM.CA_ACCOUNT_NEEDS[key][form]; });
        if (words.length < 2) return words.join('');
        return words.slice(0, -1).join(', ') + ' ' + conjunction + ' ' + words[words.length - 1];
    };

    CM.configuredCAProviders = function(settings, usableOnly) {
        var providers = (settings && settings.ca_providers) || {};
        var configured = Object.keys(providers).filter(function (id) {
            var config = providers[id] || {};
            if (usableOnly) {
                var accounts = config.accounts ? Object.values(config.accounts) : [config];
                return accounts.some(function (account) {
                    return CM.caAccountMissing(id, account, settings).length === 0;
                });
            }
            return Boolean(config.enabled || config.email || config.acme_url ||
                CM.caAccountHas(config, 'eab_kid', 'eab_key_id') || Object.keys(config.accounts || {}).length);
        });
        var defaultCA = (settings && settings.default_ca) || 'letsencrypt';
        if (defaultCA === 'letsencrypt' && (!usableOnly || settings.email) && configured.indexOf(defaultCA) < 0) {
            configured.unshift(defaultCA); // Let's Encrypt works without a saved CA account.
        }
        return configured;
    };

    // ── Tagged-template HTML builder ─────────────────────────────
    // Usage:  el.innerHTML = CertMate.html`<div title="${userText}">...</div>`;
    // Each ${value} is auto-escaped. Pre-rendered fragments must be wrapped
    // with CertMate.raw(...) to opt out (e.g. nested templates, icon HTML).
    // Arrays are joined; their elements are escaped or kept-raw the same way.
    function HtmlSafe(s) { this.s = String(s); }
    CM.raw = function(s) { return new HtmlSafe(s == null ? '' : s); };
    CM.html = function(strings /*, ...values */) {
        var out = strings[0];
        for (var i = 1; i < arguments.length; i++) {
            var v = arguments[i];
            if (v instanceof HtmlSafe) {
                out += v.s;
            } else if (Array.isArray(v)) {
                for (var j = 0; j < v.length; j++) {
                    var x = v[j];
                    out += (x instanceof HtmlSafe) ? x.s : CM.escapeHtml(x);
                }
            } else if (v == null || v === false) {
                // null / undefined / false render as empty (handy for ?: branches)
            } else {
                out += CM.escapeHtml(v);
            }
            out += strings[i];
        }
        return out;
    };

    // ── DOM builder ──────────────────────────────────────────────
    // Usage:  CertMate.el('button', {type: 'button', class: 'btn', 'data-id': id}, [icon, 'Label'])
    // The element is built, not parsed: an attribute value goes in through
    // setAttribute and a string child as a text node, so no value can become
    // markup. An attribute whose value is null, undefined or false is left out,
    // and true sets it empty (`required`, `disabled`). A child may be a node, a
    // string or a number, an array of them, or null, undefined, false or ''
    // (nothing).
    function appendChildren(parent, children) {
        if (children === null || children === undefined || children === false || children === '') return;
        if (!Array.isArray(children)) children = [children];
        children.forEach(function (child) {
            if (Array.isArray(child)) appendChildren(parent, child);
            else if (child === null || child === undefined || child === false || child === '') return;
            else if (typeof child === 'object' && child.nodeType) parent.appendChild(child);
            else parent.appendChild(document.createTextNode(String(child)));
        });
        return parent;
    }
    CM.el = function (tag, attrs, children) {
        var node = document.createElement(tag);
        if (attrs) {
            Object.keys(attrs).forEach(function (name) {
                var value = attrs[name];
                if (value === null || value === undefined || value === false) return;
                node.setAttribute(name, value === true ? '' : String(value));
            });
        }
        appendChildren(node, children);
        return node;
    };
    // The same children, as a DocumentFragment: what replaceChildren or
    // appendChild takes when there is more than one node.
    CM.fragment = function (children) {
        return appendChildren(document.createDocumentFragment(), children);
    };
    // What a control holds now, to put back later: a button that says
    // "Saving..." while it works says what it said before when it is done.
    // A copy is kept and a copy put back each time, as reading and writing the
    // markup did, so a glyph changed in place meanwhile does not stay changed.
    CM.keepContent = function (node) {
        var kept = Array.prototype.map.call(node.childNodes, function (child) { return child.cloneNode(true); });
        return function () {
            node.replaceChildren.apply(node, kept.map(function (child) { return child.cloneNode(true); }));
        };
    };

    // ── Toast Notifications ──────────────────────────────────────
    var toastContainer = null;

    function ensureToastContainer() {
        if (toastContainer && document.body.contains(toastContainer)) return toastContainer;
        toastContainer = document.createElement('div');
        toastContainer.id = 'cm-toasts';
        // Anchor top-right on desktop; on mobile span the viewport (left-4 +
        // right-4) instead of `right-4 w-full`, which pushed the left edge to
        // -16px and clipped content on screens narrower than the max width.
        toastContainer.className = 'fixed top-4 right-4 left-4 sm:left-auto z-[9999] flex flex-col gap-3 sm:max-w-sm pointer-events-none';
        // Announce async results to assistive tech. Individual error toasts
        // additionally get role="alert" (assertive) below.
        toastContainer.setAttribute('aria-live', 'polite');
        toastContainer.setAttribute('aria-atomic', 'false');
        document.body.appendChild(toastContainer);
        return toastContainer;
    }
    // The live region is on the page before the first toast: one made at the
    // moment of the first message is not yet watched by a screen reader, and
    // that first message could go unannounced (P34).
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', ensureToastContainer);
    } else if (document.body) {
        ensureToastContainer();
    }

    // How long a toast stays when the caller does not say: long enough to read
    // it. 5 s (10 s with a Report button) was the same for "Saved" and for a
    // 560-character renewal error (P34); now it is that or 4 s plus 60 ms a
    // character, whichever is longer, up to a minute. A toast also waits while
    // it is pointed at or focused, and has a button to close it.
    function toastDuration(message, opts) {
        var base = (opts && opts.errorContext) ? 10000 : 5000;
        var reading = 4000 + 60 * String(message == null ? '' : message).length;
        return Math.min(60000, Math.max(base, reading));
    }

    var TOAST_ICONS = {
        success: 'fa-check-circle',
        error: 'fa-exclamation-circle',
        warning: 'fa-exclamation-triangle',
        info: 'fa-info-circle'
    };

    var TOAST_COLORS = {
        success: 'bg-success-surface border-success-line text-success-strong',
        error: 'bg-danger-surface border-danger-line text-danger-strong',
        warning: 'bg-warning-surface border-warning-line text-warning-strong',
        info: 'bg-info-surface border-info-line text-info-strong'
    };

    CM.toast = function(message, type, duration, options) {
        type = type || 'info';
        // When an errorContext is supplied, give the user time to find
        // the Report button before the toast auto-dismisses. 10s vs the
        // 5s default — still goes away on its own so a chatty page
        // doesn't grow a pile of toasts.
        if (duration === undefined || duration === null) {
            duration = toastDuration(message, options);
        }
        var container = ensureToastContainer();
        var opts = options || {};
        // A toast with a key takes the place of the one before it with the
        // same key: "Issuing certificate for ..." gives way to its result
        // instead of standing next to it (P34).
        if (opts.key) CM.dismissToast(opts.key);

        // Render the "Report this issue" button when (a) the caller
        // supplied an errorContext (so there's something to report),
        // (b) the type is error (we don't want to clutter success
        // toasts with a bug report affordance), and (c) the current
        // user role is admin — the diagnostics snapshot endpoint
        // is admin-only and a viewer click would just 403.
        var canReport = (
            type === 'error' &&
            opts.errorContext &&
            CM.role === 'admin' &&
            typeof CM.reportIssue === 'function'
        );

        var toast = document.createElement('div');
        toast.className = 'pointer-events-auto relative border rounded-lg shadow-lg p-4 flex flex-col gap-2 transform translate-x-full opacity-0 transition-all duration-300 overflow-hidden ' + (TOAST_COLORS[type] || TOAST_COLORS.info);
        // Errors are assertive (interrupt the screen reader); the polite
        // container handles success/info without interrupting.
        if (type === 'error') {
            toast.setAttribute('role', 'alert');
        }
        if (opts.key) toast.setAttribute('data-toast-key', opts.key);

        var toastIcon = TOAST_ICONS[type] || TOAST_ICONS.info;
        var header = CM.el('div', {class: 'flex items-start gap-3'}, [
            CM.el('i', {'aria-hidden': 'true', class: 'fas ' + toastIcon + ' text-lg mt-0.5 flex-shrink-0'}),
            CM.el('div', {class: 'flex-1 text-sm font-medium'}, message == null ? '' : String(message)),
            CM.el('button', {
                type: 'button',
                class: 'flex-shrink-0 -m-1 inline-flex items-center justify-center min-w-6 min-h-6 rounded ' +
                    'text-current opacity-50 hover:opacity-100',
                'data-action': 'dismiss',
                'aria-label': 'Dismiss notification'
            },
                CM.el('i', {class: 'fas fa-times', 'aria-hidden': 'true'}))
        ]);

        // A link the message points to (options.link = {href, text}), e.g.
        // the CRL after a revoke (P45). Same-origin only, decided by the URL
        // the browser would follow ('/\\host' and '//host' leave the origin).
        var link = null;
        if (opts.link && typeof opts.link.href === 'string' && opts.link.href) {
            try {
                if (new URL(opts.link.href, window.location.href).origin === window.location.origin) link = opts.link;
            } catch (e) { link = null; }
        }
        var linkRow = link
            ? CM.el('div', {class: 'pl-7 text-xs'},
                CM.el('a', {class: 'font-medium underline', href: link.href}, String(link.text || link.href)))
            : null;

        var reportRow = canReport
            ? CM.el('div', {class: 'pl-7 flex justify-start'},
                CM.el('button', {
                    'data-action': 'report',
                    class: 'text-xs font-medium underline opacity-80 hover:opacity-100 ' +
                        'disabled:opacity-40 disabled:no-underline disabled:cursor-wait'
                }, [
                    CM.el('i', {'aria-hidden': 'true', class: 'fas fa-bug mr-1'}),
                    'Report this issue'
                ]))
            : null;

        var progress = duration > 0
            ? CM.el('div', {class: 'toast-progress', style: '--toast-duration:' + duration + 'ms'})
            : null;

        toast.replaceChildren(CM.fragment([header, linkRow, reportRow, progress]));

        container.appendChild(toast);

        toast.querySelector('[data-action="dismiss"]').addEventListener('click', function () {
            toast.remove();
        });

        if (canReport) {
            var reportBtn = toast.querySelector('[data-action="report"]');
            reportBtn.addEventListener('click', function () {
                reportBtn.disabled = true;
                reportBtn.innerHTML = '<i aria-hidden="true" class="fas fa-spinner fa-spin mr-1"></i>Preparing…';
                CM.reportIssue(opts.errorContext)['finally'](function () {
                    reportBtn.disabled = false;
                    reportBtn.innerHTML = '<i aria-hidden="true" class="fas fa-bug mr-1"></i>Report this issue';
                });
            });
        }

        // Animate in
        requestAnimationFrame(function() {
            toast.classList.remove('translate-x-full', 'opacity-0');
            toast.classList.add('translate-x-0', 'opacity-100');
        });

        // Auto dismiss, held while the toast is pointed at or has focus. The
        // progress bar holds with it.
        if (duration > 0) {
            var bar = toast.querySelector('.toast-progress');
            var remaining = duration;
            var startedAt = 0;
            var timer = null;
            var hovered = false;
            var focused = false;
            var leave = function () {
                timer = null;
                toast.classList.add('translate-x-full', 'opacity-0');
                setTimeout(function() { toast.remove(); }, 300);
            };
            var run = function () {
                if (timer || hovered || focused) return;
                startedAt = Date.now();
                timer = setTimeout(leave, remaining);
                if (bar) bar.style.animationPlayState = 'running';
            };
            var hold = function () {
                if (!timer) return;
                clearTimeout(timer);
                timer = null;
                // Back from a pause, there is time to move away and back again.
                remaining = Math.max(1500, remaining - (Date.now() - startedAt));
                if (bar) bar.style.animationPlayState = 'paused';
            };
            toast.addEventListener('mouseenter', function () { hold(); hovered = true; });
            toast.addEventListener('mouseleave', function () { hovered = false; run(); });
            toast.addEventListener('focusin', function () { hold(); focused = true; });
            toast.addEventListener('focusout', function (e) {
                if (e.relatedTarget && toast.contains(e.relatedTarget)) return;
                focused = false;
                run();
            });
            run();
        }

        return toast;
    };

    // Take away the toast(s) shown with this key, e.g. a progress toast whose
    // work ended without a message of its own.
    CM.dismissToast = function(key) {
        if (!key || !toastContainer) return;
        Array.prototype.forEach.call(toastContainer.querySelectorAll('[data-toast-key]'), function (el) {
            if (el.getAttribute('data-toast-key') === key) el.remove();
        });
    };

    // ── Current-user role (cross-page) ───────────────────────────
    // dashboard.js has had its own currentRole for a while; we mirror it
    // here on CM.role so report-issue.js (and any future cross-page
    // helper) can gate UI without depending on dashboard.js being
    // loaded — e.g. /settings doesn't load it. The two stores converge:
    // refreshRole() is idempotent and dashboard.js's loadCertificates
    // continues to drive its own local copy.
    CM.role = 'viewer';
    CM.ROLE_LEVELS = { viewer: 0, operator: 1, admin: 2 };
    CM.roleAtLeast = function (name) {
        return (CM.ROLE_LEVELS[CM.role] || 0) >= (CM.ROLE_LEVELS[name] || 0);
    };
    CM.refreshRole = function () {
        return fetch('/api/auth/me', { credentials: 'same-origin' })
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(function (data) {
                if (data && data.user && data.user.role) {
                    CM.role = data.user.role;
                }
            })
            .catch(function () { /* keep last-known role */ });
    };
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', CM.refreshRole);
    } else {
        CM.refreshRole();
    }

    // ── Styled Confirm Dialog ────────────────────────────────────
    function createOverlay() {
        var overlay = document.createElement('div');
        overlay.className = 'fixed inset-0 z-[10000] flex items-center justify-center p-4';
        // Marker so other components (e.g. the dashboard's cert-detail Escape
        // handler) can tell a CM dialog is on top and yield the Escape to it.
        overlay.setAttribute('data-cm-overlay', '');
        overlay.innerHTML = '<div class="absolute inset-0 bg-black/50 backdrop-blur-sm"></div>';
        return overlay;
    }

    var dialogSeq = 0;
    function createDialogBox(title, bodyHtml, role) {
        var box = document.createElement('div');
        var titleId = 'cm-dialog-title-' + (++dialogSeq);
        // Dialog semantics so assistive tech announces this as a modal dialog
        // and scopes the user inside it. 'alertdialog' for confirm (a decision
        // is required), 'dialog' for prompt/info.
        box.setAttribute('role', role || 'dialog');
        box.setAttribute('aria-modal', 'true');
        box.setAttribute('aria-labelledby', titleId);
        box.setAttribute('tabindex', '-1');
        box.className = 'relative bg-surface rounded-xl shadow-2xl w-full max-w-md border border-border transform scale-95 opacity-0 transition-all duration-200';
        box.innerHTML =
            '<div class="px-6 py-4 border-b border-border">' +
                '<h2 id="' + titleId + '" class="text-lg font-semibold text-foreground">' + CM.escapeHtml(title) + '</h2>' +
            '</div>' +
            '<div class="px-6 py-4">' + bodyHtml + '</div>';
        return box;
    }

    // Trap Tab focus inside a dynamically-created overlay and restore focus to
    // the previously-focused element when it closes. Mirrors the [data-modal-
    // root] machinery below, for the JS-built confirm/prompt overlays that
    // aren't static modal roots.
    function trapOverlayFocus(overlay) {
        var prevFocus = document.activeElement;
        overlay.addEventListener('keydown', function (e) {
            if (e.key !== 'Tab') return;
            var f = overlay.querySelectorAll(FOCUSABLE_SELECTOR);
            if (!f.length) { e.preventDefault(); return; }
            var first = f[0], last = f[f.length - 1];
            if (e.shiftKey && document.activeElement === first) {
                e.preventDefault(); last.focus();
            } else if (!e.shiftKey && document.activeElement === last) {
                e.preventDefault(); first.focus();
            }
        });
        return function restoreFocus() {
            if (prevFocus && typeof prevFocus.focus === 'function') {
                try { prevFocus.focus(); } catch (e) { /* element gone */ }
            }
        };
    }

    function animateIn(overlay, box) {
        document.body.appendChild(overlay);
        requestAnimationFrame(function() {
            box.classList.remove('scale-95', 'opacity-0');
            box.classList.add('scale-100', 'opacity-100');
        });
    }

    function animateOut(overlay) {
        var box = overlay.querySelector('.relative');
        if (box) {
            box.classList.add('scale-95', 'opacity-0');
            box.classList.remove('scale-100', 'opacity-100');
        }
        setTimeout(function() { overlay.remove(); }, 200);
    }

    // The dialogs' buttons are the page's buttons (#1511, P42): the confirm
    // was Tailwind blue-600 beside the brand blue of every other primary.
    var BTN_CANCEL = 'btn btn-secondary';
    var BTN_DANGER = 'btn btn-danger';
    var BTN_PRIMARY = 'btn btn-primary';

    CM.confirm = function(message, title, options) {
        title = title || 'Confirm';
        options = options || {};
        var danger = options.danger !== false; // default to danger styling

        return new Promise(function(resolve) {
            var overlay = createOverlay();
            var bodyHtml =
                '<p class="text-muted text-sm">' + CM.escapeHtml(message) + '</p>' +
                '<div class="flex justify-end gap-3 mt-6">' +
                    '<button data-action="cancel" class="' + BTN_CANCEL + '">Cancel</button>' +
                    '<button data-action="confirm" class="' + (danger ? BTN_DANGER : BTN_PRIMARY) + '">' + CM.escapeHtml(options.confirmText || 'Confirm') + '</button>' +
                '</div>';

            var box = createDialogBox(title, bodyHtml, 'alertdialog');
            overlay.appendChild(box);
            var restoreFocus = trapOverlayFocus(overlay);
            animateIn(overlay, box);

            var confirmBtn = box.querySelector('[data-action="confirm"]');
            var cancelBtn = box.querySelector('[data-action="cancel"]');

            function close(result) {
                animateOut(overlay);
                restoreFocus();
                resolve(result);
            }

            confirmBtn.addEventListener('click', function() { close(true); });
            cancelBtn.addEventListener('click', function() { close(false); });
            overlay.querySelector('.absolute').addEventListener('click', function() { close(false); });

            // Focus the safe choice (Cancel) for destructive prompts so an
            // inadvertent Enter doesn't confirm a delete/revoke before the
            // message is read; focus Confirm for non-destructive ones.
            setTimeout(function() { (danger ? cancelBtn : confirmBtn).focus(); }, 50);
            overlay.addEventListener('keydown', function(e) {
                if (e.key === 'Escape') close(false);
            });
        });
    };

    // ── Styled Prompt Dialog ─────────────────────────────────────
    // options (4th arg, optional): { inputType: 'text'|'password' }. The type
    // is allow-listed so callers can never inject arbitrary input attributes.
    CM.prompt = function(message, title, defaultValue, options) {
        title = title || 'Input';
        defaultValue = defaultValue || '';
        options = options || {};
        var inputType = options.inputType === 'password' ? 'password' : 'text';
        var autocomplete = inputType === 'password' ? 'new-password' : 'off';

        return new Promise(function(resolve) {
            var overlay = createOverlay();
            var inputId = 'cm-prompt-' + Date.now();
            var bodyHtml =
                '<label for="' + inputId + '" class="block text-muted text-sm mb-3">' + CM.escapeHtml(message) + '</label>' +
                '<input id="' + inputId + '" type="' + inputType + '" value="' + CM.escapeHtml(defaultValue) + '" ' +
                    'autocomplete="' + autocomplete + '" ' +
                    'class="w-full px-3 py-2 border text-foreground border-border rounded-lg bg-input text-sm focus:ring-2 focus:ring-blue-500 focus:border-blue-500 outline-none">' +
                '<div class="flex justify-end gap-3 mt-6">' +
                    '<button data-action="cancel" class="' + BTN_CANCEL + '">Cancel</button>' +
                    '<button data-action="confirm" class="' + BTN_PRIMARY + '">OK</button>' +
                '</div>';

            var box = createDialogBox(title, bodyHtml);
            overlay.appendChild(box);
            var restoreFocus = trapOverlayFocus(overlay);
            animateIn(overlay, box);

            var input = box.querySelector('input');
            var confirmBtn = box.querySelector('[data-action="confirm"]');
            var cancelBtn = box.querySelector('[data-action="cancel"]');

            function close(value) {
                animateOut(overlay);
                restoreFocus();
                resolve(value);
            }

            confirmBtn.addEventListener('click', function() { close(input.value); });
            cancelBtn.addEventListener('click', function() { close(null); });
            overlay.querySelector('.absolute').addEventListener('click', function() { close(null); });

            input.addEventListener('keydown', function(e) {
                if (e.key === 'Enter') close(input.value);
            });
            // Escape at the overlay level so it works regardless of which
            // control (input or button) currently holds focus.
            overlay.addEventListener('keydown', function(e) {
                if (e.key === 'Escape') close(null);
            });

            setTimeout(function() { input.focus(); input.select(); }, 50);
        });
    };

    // ── API Fetch Wrapper ────────────────────────────────────────
    CM.api = function(method, url, data, options) {
        options = options || {};
        var fetchOptions = {
            method: method,
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' }
        };
        if (data && method !== 'GET') {
            fetchOptions.body = JSON.stringify(data);
        }
        return fetch(url, fetchOptions).then(function(response) {
            if (response.status === 401) {
                window.location.href = '/login';
                return Promise.reject(new Error('Unauthorized'));
            }
            if (!response.ok) {
                return response.json().catch(function() {
                    return { error: 'Request failed (' + response.status + ')' };
                }).then(function(body) {
                    var err = new Error(body.error || body.message || 'Request failed');
                    err.status = response.status;
                    err.body = body;
                    return Promise.reject(err);
                });
            }
            if (response.status === 204) return null;
            return response.json();
        });
    };

    // ── A refused field, by its label ────────────────────────────
    // A refusal of a settings write carries `field`, the request field it is
    // about (API contract 2.73). Given that and the fields a form holds, as
    // { issuer_url: { label: 'Issuer URL', id: 'input-id' } }, the field is
    // marked aria-invalid, outlined and focused until it is edited, and the
    // message comes back led by the field's label, the server's text after it
    // as it was sent (UX audit P61). With no field, or one the form does not
    // hold, the message comes back as it was and nothing is marked: a field
    // is never guessed from words in the text.
    CM.markFieldError = function(message, field, fields) {
        var text = String(message == null ? '' : message);
        fields = fields || {};
        Object.keys(fields).forEach(function(key) {
            var el = document.getElementById(fields[key].id);
            if (el) clearFieldError(el);
        });
        var known = field && Object.prototype.hasOwnProperty.call(fields, field) ? fields[field] : null;
        if (!known) return text;
        text = known.label + ': ' + text;
        var el = document.getElementById(known.id);
        if (el) {
            el.setAttribute('aria-invalid', 'true');
            el.classList.add('border-red-500');
            el.addEventListener('input', function onInput(event) {
                clearFieldError(event.target);
                event.target.removeEventListener('input', onInput);
            });
            el.focus();
        }
        return text;
    };
    function clearFieldError(el) {
        el.removeAttribute('aria-invalid');
        el.classList.remove('border-red-500');
    }

    // ── Debug Logger ─────────────────────────────────────────────
    CM.debug = {
        _container: null,
        _output: null,

        init: function(containerId, outputId) {
            this._container = document.getElementById(containerId || 'debugConsole');
            this._output = document.getElementById(outputId || 'debugOutput');
        },

        log: function(message, type) {
            type = type || 'info';
            var output = this._output || document.getElementById('debugOutput');
            if (!output) return;

            var colors = { info: '#60a5fa', success: '#4ade80', error: '#f87171', warning: '#fbbf24' };
            var now = CM.formatTime(new Date());
            var entry = document.createElement('div');
            var text = message == null ? '' : String(message);
            entry.style.cssText = 'padding:2px 0;border-bottom:1px solid rgba(255,255,255,0.1)';
            entry.replaceChildren(
                CM.el('span', {style: 'color:#9ca3af'}, '[' + now + ']'),
                ' ',
                CM.el('span', {style: 'color:' + (colors[type] || colors.info)}, text));
            output.appendChild(entry);
            output.scrollTop = output.scrollHeight;
        },

        toggle: function() {
            var container = this._container || document.getElementById('debugConsole');
            if (container) container.classList.toggle('hidden');
        },

        clear: function() {
            var output = this._output || document.getElementById('debugOutput');
            if (output) output.replaceChildren();
        }
    };

    // ── Modal standardization (R-2) ───────────────────────────────
    // Global behavior for any [data-modal-root] element: Esc key,
    // backdrop click, [data-modal-close] buttons, focus trap inside,
    // and a `modal:close` CustomEvent dispatched on dismiss so
    // callsites can subscribe for side-effects (form reset, body
    // overflow restore) without intercepting individual close
    // buttons. Visibility is still toggled by `.hidden` class — the
    // existing showLoadingModal / closeXxxModal helpers don't have
    // to change shape.
    var FOCUSABLE_SELECTOR =
        'a[href], button:not([disabled]), textarea:not([disabled]), ' +
        'input:not([disabled]):not([type="hidden"]), select:not([disabled]), ' +
        '[tabindex]:not([tabindex="-1"])';
    var modalLastFocus = (typeof WeakMap !== 'undefined') ? new WeakMap() : null;

    function isModalVisible(el) {
        return el && el.matches && el.matches('[data-modal-root]')
            && !el.classList.contains('hidden');
    }

    function visibleModal() {
        var roots = document.querySelectorAll('[data-modal-root]');
        for (var i = roots.length - 1; i >= 0; i--) {
            if (isModalVisible(roots[i])) return roots[i];
        }
        return null;
    }

    // True when any CM dialog (confirm/prompt/modal overlay) or a visible
    // macro [data-modal-root] modal is on screen. Lets another component yield
    // the Escape key to the dialog on top instead of both reacting to it. The
    // overlay marker outlives the close animation (animateOut removes the node
    // 200ms later), so this still reads true during the keydown that closed it.
    CM.anyDialogOpen = function() {
        return !!document.querySelector('[data-cm-overlay]') || !!visibleModal();
    };

    function focusableIn(root) { return root.querySelectorAll(FOCUSABLE_SELECTOR); }

    function dismissModal(root) {
        if (!root || root.hasAttribute('data-modal-no-dismiss')) return;
        root.classList.add('hidden');
        root.dispatchEvent(new CustomEvent('modal:close', { bubbles: false }));
    }

    CM.modal = {
        open: function(id) {
            var root = document.getElementById(id);
            if (!root) return;
            if (modalLastFocus) modalLastFocus.set(root, document.activeElement);
            root.classList.remove('hidden');
            var f = focusableIn(root);
            if (f.length > 0) f[0].focus();
            root.dispatchEvent(new CustomEvent('modal:open', { bubbles: false }));
        },
        close: function(id) {
            var root = document.getElementById(id);
            dismissModal(root);
        }
    };

    // Esc to close + Tab to trap focus inside the topmost open modal.
    document.addEventListener('keydown', function(e) {
        var root = visibleModal();
        if (!root) return;
        if (e.key === 'Escape' && !root.hasAttribute('data-modal-no-dismiss')) {
            e.preventDefault();
            dismissModal(root);
            return;
        }
        if (e.key === 'Tab') CM.trapTab(e, root);
    });

    // ── Keeping Tab inside an open dialog ────────────────────────
    // An element marked [data-focus-trap] keeps Tab and Shift+Tab inside it
    // while it is shown (not .hidden, not inert, on the page): the create
    // drawer, the certificate detail and its Replace form, the client
    // certificate dialog and the keyboard shortcuts overlay. They let Tab walk
    // out to the page behind them (P14). Focus that is outside when Tab is
    // pressed is brought in. The toasts are part of the cycle, after the
    // dialog's own controls: a result shown in a toast while a dialog is open
    // must be reachable too (P34).
    function tabbableIn(root) {
        return Array.prototype.filter.call(root.querySelectorAll(FOCUSABLE_SELECTOR), function (el) {
            return el.getClientRects().length > 0 && !el.closest('[inert]') &&
                getComputedStyle(el).visibility !== 'hidden';
        });
    }

    CM.trapTab = function(e, root) {
        if (e.key !== 'Tab' || !root) return;
        var inside = tabbableIn(root);
        var region = document.getElementById('cm-toasts');
        var toasts = region ? tabbableIn(region) : [];
        var active = document.activeElement;
        if (!inside.length && !toasts.length) { e.preventDefault(); return; }
        var cycle = inside.concat(toasts);
        var at = toasts.indexOf(active);
        if (at !== -1) {
            // Among the toasts the order is ours; after the last one, back in.
            e.preventDefault();
            at += inside.length;
            cycle[(at + (e.shiftKey ? -1 : 1) + cycle.length) % cycle.length].focus();
            return;
        }
        if (!root.contains(active)) {
            e.preventDefault();
            (e.shiftKey ? cycle[cycle.length - 1] : cycle[0]).focus();
            return;
        }
        // Inside the dialog the browser moves focus, except at either end.
        if (!e.shiftKey && active === inside[inside.length - 1]) {
            e.preventDefault();
            cycle[inside.length % cycle.length].focus();
        } else if (e.shiftKey && active === inside[0]) {
            e.preventDefault();
            cycle[cycle.length - 1].focus();
        }
    };

    function openFocusTraps() {
        return Array.prototype.filter.call(document.querySelectorAll('[data-focus-trap]'), function (el) {
            return !el.classList.contains('hidden') && !el.hasAttribute('inert') &&
                !el.hasAttribute('data-closing') && el.getClientRects().length > 0;
        });
    }

    document.addEventListener('keydown', function(e) {
        if (e.key !== 'Tab' || e.defaultPrevented) return;
        // A confirm or prompt, or a [data-modal-root] modal, keeps its own.
        if (CM.anyDialogOpen()) return;
        var traps = openFocusTraps();
        if (!traps.length) return;
        var root = traps[traps.length - 1];
        for (var i = traps.length - 1; i >= 0; i--) {
            if (traps[i].contains(document.activeElement)) { root = traps[i]; break; }
        }
        CM.trapTab(e, root);
    });

    // [data-modal-close] anywhere, or click on the root itself (backdrop).
    document.addEventListener('click', function(e) {
        var closeBtn = e.target.closest && e.target.closest('[data-modal-close]');
        if (closeBtn) {
            var root = closeBtn.closest('[data-modal-root]');
            if (root) dismissModal(root);
            return;
        }
        var clickedRoot = e.target.closest && e.target.closest('[data-modal-root]');
        if (clickedRoot && e.target === clickedRoot) {
            dismissModal(clickedRoot);
        }
    });

    // Observe `.hidden` class toggles to auto-focus on open and
    // restore focus on close. Existing callsites that call
    // `.classList.remove('hidden')` directly (e.g. showLoadingModal,
    // showCurlModal flows) get focus management for free.
    if (typeof MutationObserver !== 'undefined' && modalLastFocus) {
        var modalObserver = new MutationObserver(function(mutations) {
            mutations.forEach(function(m) {
                if (m.attributeName !== 'class') return;
                var t = m.target;
                if (!t.matches('[data-modal-root]')) return;
                var wasHidden = m.oldValue ? m.oldValue.indexOf('hidden') !== -1 : false;
                var isHidden = t.classList.contains('hidden');
                if (wasHidden && !isHidden) {
                    modalLastFocus.set(t, document.activeElement);
                    var f = focusableIn(t);
                    if (f.length > 0) f[0].focus();
                } else if (!wasHidden && isHidden) {
                    var prev = modalLastFocus.get(t);
                    if (prev && typeof prev.focus === 'function') {
                        try { prev.focus(); } catch (e) { /* element gone */ }
                    }
                }
            });
        });
        // Attach the observer to every modal root. If the script loaded
        // BEFORE DOMContentLoaded we have to wait for it (the roots may not
        // exist yet); if it loaded AFTER (defer / dynamic import), the event
        // has already fired and `addEventListener` would silently never run —
        // leaving modals without Esc / backdrop / focus-trap support. Mirror
        // the readyState pattern used by CM.refreshRole above.
        function _attachModalObservers() {
            document.querySelectorAll('[data-modal-root]').forEach(function(root) {
                modalObserver.observe(root, {
                    attributes: true, attributeFilter: ['class'], attributeOldValue: true
                });
            });
        }
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', _attachModalObservers);
        } else {
            _attachModalObservers();
        }
    }

    // ── Debug-console gating ─────────────────────────────────────
    // The Debug button + console in index.html / settings.html are
    // dev-only surfaces. Show them only when explicitly opted in via
    // `?debug=1` in the URL (persisted to localStorage, so once
    // toggled it stays on for the session/install) or by setting
    // localStorage.certmate_debug = '1' directly. `?debug=0` clears
    // the flag.
    try {
        var params = new URLSearchParams(window.location.search);
        if (params.has('debug')) {
            if (params.get('debug') === '0') {
                localStorage.removeItem('certmate_debug');
            } else {
                localStorage.setItem('certmate_debug', '1');
            }
        }
    } catch (e) { /* old browser or storage disabled */ }

    CM.debugEnabled = (function() {
        try { return localStorage.getItem('certmate_debug') === '1'; }
        catch (e) { return false; }
    })();

    // Even with `?debug=1` explicitly opted-in, gate the actual unhide
    // on the caller being an admin. The debug surfaces leak internal
    // information (deployment-probe logs, cache hit/miss counters,
    // settings shape, etc.) that shouldn't be visible to viewer or
    // operator roles even if they figure out the URL flag — defense in
    // depth on top of the URL opt-in (8.2 fix).
    if (CM.debugEnabled) {
        document.addEventListener('DOMContentLoaded', function() {
            fetch('/api/auth/me', { credentials: 'same-origin' })
                .then(function(r) { return r.ok ? r.json() : null; })
                .then(function(data) {
                    if (!data || !data.user || data.user.role !== 'admin') return;
                    document.querySelectorAll('[data-debug-control]').forEach(function(el) {
                        el.classList.remove('hidden');
                    });
                })
                .catch(function() { /* network/parse error: leave debug hidden */ });
        });
    }


    /**
     * Copy text to the clipboard, with a fallback for non-secure contexts.
     *
     * navigator.clipboard is undefined over plain HTTP, which is how CertMate
     * is commonly run on a LAN. Callers that only used the async API silently
     * did nothing there — and for a one-time API key that means the token is
     * gone for good (#427).
     *
     * Returns a Promise<boolean>: true when the text reached the clipboard.
     * Never rejects, so callers can decide what to tell the user.
     */
    CM.copyText = function(text) {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            return navigator.clipboard.writeText(text)
                .then(function() { return true; })
                .catch(function() { return CM._copyTextFallback(text); });
        }
        return Promise.resolve(CM._copyTextFallback(text));
    };

    CM._copyTextFallback = function(text) {
        var textarea = document.createElement('textarea');
        textarea.value = text;
        // Off-screen but focusable: execCommand needs a real selection.
        textarea.style.position = 'fixed';
        textarea.style.top = '0';
        textarea.style.left = '0';
        textarea.style.opacity = '0';
        document.body.appendChild(textarea);
        textarea.focus();
        textarea.select();
        var ok = false;
        try {
            ok = document.execCommand('copy');
        } catch (err) {
            ok = false;
        }
        document.body.removeChild(textarea);
        return ok;
    };

    CM.copyDiagnosticsSnapshot = function(buttonEl) {
        var restoreButton = buttonEl ? CM.keepContent(buttonEl) : null;
        if (buttonEl) {
            buttonEl.disabled = true;
            buttonEl.innerHTML = '<i aria-hidden="true" class="fas fa-spinner fa-spin mr-1"></i>Copying…';
        }
        return CM.api('GET', '/api/diagnostics/snapshot')
            .then(function(data) {
                var text = JSON.stringify(data, null, 2);
                return CM.copyText(text).then(function(ok) {
                    if (ok) {
                        CM.toast('Diagnostic snapshot copied to clipboard!', 'success');
                    } else {
                        CM.toast('Could not copy the snapshot — your browser blocked clipboard access.', 'error');
                    }
                });
            })
            .catch(function(err) {
                CM.toast('Failed to retrieve diagnostic snapshot: ' + (err.message || err), 'error');
            })
            .finally(function() {
                if (buttonEl) {
                    buttonEl.disabled = false;
                    restoreButton();
                }
            });
    };

    // ── Scroll lock (modals) ─────────────────────────────────────
    // Stop the page behind an open modal from scrolling on wheel/touch. The
    // page scroller is <html> (base.html sets `overflow-y: scroll`), so we
    // toggle overflow there; scrollbar-gutter:stable keeps the layout from
    // shifting when the scrollbar is removed. Counter-based so stacked modals
    // don't unlock the page prematurely.
    var _scrollLocks = 0;
    CM.lockScroll = function () {
        _scrollLocks++;
        document.documentElement.style.overflow = 'hidden';
    };
    CM.unlockScroll = function () {
        _scrollLocks = Math.max(0, _scrollLocks - 1);
        if (_scrollLocks === 0) document.documentElement.style.overflow = '';
    };

    // ── How long is left, in words ───────────────────────────────
    //
    // One sentence, one implementation. There were three, and they had already
    // drifted: two carried a "less than a day" case and one did not, so a
    // certificate with 23 hours of life was described in the past tense on the
    // notifications page while the dashboard got it right (#938).
    //
    // The magnitude comes from `seconds_left`, never from a day count. That is
    // the whole fix. `days_until_expiry` is `timedelta.days`, which truncates
    // toward minus infinity, so anything expired by less than 24 hours is -1
    // and NEVER 0 — which made the "less than a day ago" branch that already
    // existed unreachable, and every fresh expiry read "1 day ago". A day count
    // is still the fallback for a server too old to send seconds, because "1
    // day ago" is the best answer available from -1.
    var SECONDS_IN_DAY = 86400;

    CM.lifetimePhrase = function (cert) {
        cert = cert || {};
        var seconds = typeof cert.seconds_left === 'number' ? cert.seconds_left : null;
        var days = typeof cert.days_until_expiry === 'number' ? cert.days_until_expiry : null;
        if (seconds === null && days === null) return '';

        // `expired` is the API's answer and outranks any arithmetic here; it is
        // null when the certificate could not be parsed, and then the sign of
        // what we do have is all there is to go on.
        var expired = cert.expired === true ||
            (cert.expired !== false && (seconds !== null ? seconds <= 0 : days < 0));

        var magnitude = seconds !== null
            ? Math.abs(seconds)
            : Math.abs(days) * SECONDS_IN_DAY;
        var whole = Math.floor(magnitude / SECONDS_IN_DAY);
        var direction = expired ? 'ago' : 'left';

        if (whole === 0) return 'less than a day ' + direction;
        return whole + (whole === 1 ? ' day ' : ' days ') + direction;
    };

    // ── Dates, in one convention ─────────────────────────────────
    //
    // Twenty-one call sites formatted dates, and five pinned `en-US` while
    // sixteen took the browser's locale — `client-certs.js` did both, four
    // lines apart. The activity feed printed `08/09/2026` above `8 set, 16:23`
    // on the same row: a numeric date whose order is a guess, and an Italian
    // month abbreviation inside an interface that is entirely in English
    // (#940).
    //
    // Two decisions, and only one of them is about locale.
    //
    // **Named months, never numeric.** `08/09/2026` is 8 September or 9 August
    // depending on a convention the page does not state, and that is true in
    // every locale. "Sep 8, 2026" cannot be read two ways.
    //
    // **Pinned to `en-US`.** The application is English — it is the
    // DOCUMENTATION that is translated, not the interface — so a date in the
    // reader's language is an inconsistency rather than a courtesy. It also
    // means a screenshot in a bug report shows what everyone else sees.
    //
    // Four shapes because four things are being said: a day, a moment, an
    // audited moment (seconds matter in an audit log), and a clock reading.
    //
    // The clock is 24-hour, stated rather than inherited: `en-US` would
    // otherwise render "04:27 PM", and this is an operations tool whose times
    // sit next to log lines and audit entries. The Italian locale these sites
    // used to fall into already showed 14:27, so this keeps what an operator
    // was reading and loses only the ambiguity.
    var DATE_LOCALE = 'en-US';
    var CLOCK = { hour12: false };

    function _formatted(value, options) {
        if (value === null || value === undefined || value === '') return '';
        var date = (value instanceof Date) ? value : new Date(value);
        // An unparseable timestamp is not a date, and `Invalid Date` printed
        // into a table is worse than an empty cell: it reads as data.
        if (isNaN(date.getTime())) return '';
        return date.toLocaleString(DATE_LOCALE, options);
    }

    CM.formatDate = function (value) {
        return _formatted(value, { year: 'numeric', month: 'short', day: 'numeric' });
    };
    CM.formatDateTime = function (value) {
        return _formatted(value, { year: 'numeric', month: 'short', day: 'numeric',
                                   hour: '2-digit', minute: '2-digit', hour12: CLOCK.hour12 });
    };
    CM.formatTimestamp = function (value) {
        return _formatted(value, { year: 'numeric', month: 'short', day: 'numeric',
                                   hour: '2-digit', minute: '2-digit', second: '2-digit',
                                   hour12: CLOCK.hour12 });
    };
    CM.formatTime = function (value) {
        return _formatted(value, { hour: '2-digit', minute: '2-digit', second: '2-digit',
                                   hour12: CLOCK.hour12 });
    };

    // A size in the unit that reads: 512 B, 1.9 KB, 51 KB, 3.5 MB. One decimal
    // below 10 of a unit, none above. Rounding everything to tenths of a MB
    // listed a 44 KB backup as "0 MB", which reads as an empty archive.
    CM.formatBytes = function (bytes) {
        var n = Number(bytes) || 0;
        var units = ['B', 'KB', 'MB', 'GB', 'TB'];
        var i = 0;
        while (n >= 1024 && i < units.length - 1) {
            n /= 1024;
            i++;
        }
        var shown = (i === 0 || n >= 10) ? Math.round(n) : Math.round(n * 10) / 10;
        return shown + ' ' + units[i];
    };

    // ── Actions ──────────────────────────────────────────────────
    // What a control does is named in the markup and looked up here, so that
    // no markup carries script (an `onclick` attribute is inline script, and a
    // Content-Security-Policy that allows it allows an injected one too):
    //
    //   <button data-click="closeCertDrawer">
    //   <button data-click="ccSortCertificates" data-args='["status"]'>
    //   <select data-change="applyPrivateCaPreset">
    //   <button data-click="uploadBackup" data-pass="el">
    //
    // `data-args` is a JSON array, the arguments as data and never as code.
    // `data-pass` names what the page adds after them, in order: `el` (the
    // control), `event`, `value`, `checked`.
    //
    // Only a name registered with CertMate.actions() is ever called. A name
    // that is not there is reported and nothing runs.
    //
    // One listener on the document serves every control, including markup a
    // script builds later. Two things an inline handler did by itself are
    // rules here:
    //   - the innermost control wins. A click on a button, link or field
    //     inside a `data-click` row is the button's, not the row's, which is
    //     what `event.stopPropagation()` on each inner button was for;
    //   - `data-self` limits a control to events on itself and not on what it
    //     contains: the backdrop of a dialog.
    // And one it did not: a `data-click` element that is not a button or a
    // link (a table row with `role="button"`) answers Enter and Space.
    var ACTIONS = Object.create(null);

    // For markup a script builds: the attributes that name an action, with
    // its arguments encoded as data.
    //   '<button type="button"' + CertMate.does('click', 'deleteCertificate', [cert.domain]) + '>'
    CM.does = function (type, name, args, pass) {
        var out = ' data-' + type + '="' + CM.escapeHtml(name) + '"';
        if (args && args.length) out += ' data-args="' + CM.escapeHtml(JSON.stringify(args)) + '"';
        if (pass) out += ' data-pass="' + CM.escapeHtml(pass) + '"';
        return out + ' ';
    };
    // The same attributes as an object, for CertMate.el:
    //   CertMate.el('button', Object.assign({type: 'button'},
    //       CertMate.doesAttrs('click', 'deleteCertificate', [cert.domain])))
    CM.doesAttrs = function (type, name, args, pass) {
        var out = {};
        out['data-' + type] = name;
        if (args && args.length) out['data-args'] = JSON.stringify(args);
        if (pass) out['data-pass'] = pass;
        return out;
    };
    var CONTROLS = 'a[href], button, input, select, textarea, label, summary';

    CM.actions = function (named) {
        Object.keys(named).forEach(function (name) {
            if (typeof named[name] !== 'function') {
                throw new Error('CertMate.actions: ' + name + ' is not a function');
            }
            ACTIONS[name] = named[name];
        });
    };
    CM.hasAction = function (name) { return name in ACTIONS; };

    // The same, for functions a page already has under a name: the ones its
    // markup used to call from a handler attribute. A dotted name is a method, and is
    // called on its object. A name that is not there fails here, when the page
    // loads, and not at the click.
    CM.globalActions = function (names) {
        var named = {};
        names.forEach(function (name) {
            var path = name.split('.');
            var owner = path.slice(0, -1).reduce(function (o, key) { return o == null ? o : o[key]; }, window);
            var fn = owner == null ? undefined : owner[path[path.length - 1]];
            if (typeof fn !== 'function') {
                throw new Error('CertMate.globalActions: ' + name + ' is not a function of this page');
            }
            named[name] = path.length > 1 ? function () { return fn.apply(owner, arguments); } : fn;
        });
        CM.actions(named);
    };

    function actionOf(event, type) {
        if (!event.target || typeof event.target.closest !== 'function') return null;
        var el = event.target.closest('[data-' + type + ']');
        if (!el) return null;
        if (el.hasAttribute('data-self') && event.target !== el) return null;
        if (type === 'click' && event.target !== el) {
            var inner = event.target.closest(CONTROLS + ', [data-click]');
            if (inner && inner !== el && el.contains(inner)) return null;
        }
        return el;
    }

    function runAction(el, type, event) {
        var name = el.getAttribute('data-' + type);
        if (!(name in ACTIONS)) {
            console.error('CertMate: no action is registered as "' + name + '"');
            return;
        }
        var args = [];
        var given = el.getAttribute('data-args');
        if (given) {
            args = JSON.parse(given);
            if (!Array.isArray(args)) throw new Error('data-args is not a JSON array: ' + given);
        }
        (el.getAttribute('data-pass') || '').split(',').forEach(function (what) {
            what = what.trim();
            if (what === 'el') args.push(el);
            else if (what === 'event') args.push(event);
            else if (what === 'value') args.push(el.value);
            else if (what === 'checked') args.push(el.checked);
            else if (what) throw new Error('data-pass: "' + what + '" is not el, event, value or checked');
        });
        return ACTIONS[name].apply(el, args);
    }

    ['click', 'change', 'input'].forEach(function (type) {
        document.addEventListener(type, function (event) {
            var el = actionOf(event, type);
            if (el) runAction(el, type, event);
        });
    });
    document.addEventListener('keydown', function (event) {
        if (event.key !== 'Enter' && event.key !== ' ' && event.key !== 'Spacebar') return;
        var el = event.target;
        if (!el || !el.hasAttribute || !el.hasAttribute('data-click') || el.matches(CONTROLS)) return;
        event.preventDefault();          // Space would scroll the page
        runAction(el, 'click', event);
    });

    // The actions every page has. The two buttons in the top bar open what a
    // key opens, by sending the key: the palette and the shortcuts list each
    // listen for theirs and know nothing of the buttons.
    CM.actions({
        print: function () { window.print(); },
        openCommandPalette: function () {
            document.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', metaKey: true }));
        },
        openShortcutsHelp: function () {
            document.dispatchEvent(new KeyboardEvent('keydown', { key: '?' }));
        },
        'CertMate.copyDiagnosticsSnapshot': function (el) { return CM.copyDiagnosticsSnapshot(el); }
    });

    // ── Expose globally ──────────────────────────────────────────
    window.CertMate = CM;

})(window);
