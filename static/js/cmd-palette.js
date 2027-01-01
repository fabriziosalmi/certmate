/**
 * Cmd+K Global Search Palette — static/js/cmd-palette.js
 * Provides a spotlight-style search across navigation, settings, and certificates.
 */
(function() {
    'use strict';

    var paletteEl = null;
    var inputEl = null;
    var resultsEl = null;
    var statusEl = null;
    var selectedIndex = 0;
    var currentResults = [];
    var certCache = null;        // server certificates (lazy-fetched)
    var clientCertCache = null;  // client certificates (lazy-fetched)
    var lastFocusedBeforeOpen = null;

    // Static searchable items
    var staticItems = [
        { type: 'nav', icon: 'fa-certificate', label: 'Server Certificates', desc: 'Manage SSL/TLS certificates', url: '/' },
        { type: 'nav', icon: 'fa-id-card', label: 'Client Certificates', desc: 'mTLS, VPN, user auth certificates', url: '/#client' },
        { type: 'nav', icon: 'fa-cog', label: 'Settings', desc: 'Configure DNS, CA, storage', url: '/settings' },
        { type: 'nav', icon: 'fa-question-circle', label: 'Help & Documentation', desc: 'Getting started, guides', url: '/help' },
        { type: 'nav', icon: 'fa-history', label: 'Activity Log', desc: 'Recent operations and events', url: '/activity' },
        { type: 'nav', icon: 'fa-boxes-stacked', label: 'Certificate Inventory', desc: 'Discovered certificates, probes, adoption', url: '/inventory' },
        { type: 'nav', icon: 'fa-shield-alt', label: 'Crypto Audit Report', desc: 'Key types, algorithms, readiness', url: '/inventory/crypto-report' },
        { type: 'nav', icon: 'fa-book', label: 'API Documentation', desc: 'ReDoc API reference', url: '/redoc' },
        { type: 'settings', icon: 'fa-server', label: 'DNS Provider Settings', desc: 'Configure DNS providers', url: '/settings#dns' },
        { type: 'settings', icon: 'fa-shield-alt', label: 'CA Settings', desc: 'Certificate authority configuration', url: '/settings#ca' },
        { type: 'settings', icon: 'fa-sliders-h', label: 'General Settings', desc: 'Notifications, defaults', url: '/settings#general' },
        { type: 'settings', icon: 'fa-database', label: 'Storage Settings', desc: 'Certificate storage paths', url: '/settings#storage' },
        { type: 'settings', icon: 'fa-bell', label: 'Notification Settings', desc: 'Email, webhooks, weekly digest', url: '/settings#notifications' },
        { type: 'settings', icon: 'fa-rocket', label: 'Deploy Hooks', desc: 'Post-issuance deploy automation', url: '/settings#deploy' },
        { type: 'settings', icon: 'fa-network-wired', label: 'Deployment Probes', desc: 'Probe certificate deployment status', url: '/settings#probe' },
        { type: 'settings', icon: 'fa-users', label: 'User Management', desc: 'Manage user accounts', url: '/settings#users' },
        { type: 'settings', icon: 'fa-key', label: 'API Keys', desc: 'Manage API keys and rate limits', url: '/settings#apikeys' },
        { type: 'settings', icon: 'fa-id-badge', label: 'SSO / OIDC', desc: 'Single sign-on configuration', url: '/settings#oidc' },
        { type: 'settings', icon: 'fa-archive', label: 'Backup & Restore', desc: 'Backup configuration and certificates', url: '/settings#backup' },
        { type: 'action', icon: 'fa-plus-circle', label: 'New Server Certificate', desc: 'Issue an SSL/TLS server certificate', action: 'openServerDrawer' },
        { type: 'action', icon: 'fa-id-card', label: 'New Client Certificate', desc: 'Issue an mTLS / client identity certificate', action: 'openClientDrawer' },
        { type: 'action', icon: 'fa-moon', label: 'Toggle Dark Mode', desc: 'Switch theme', action: 'toggleTheme' },
        { type: 'action', icon: 'fa-bell', label: 'Notifications', desc: 'Check certificate alerts', action: 'toggleNotifs' }
    ];

    function createPaletteHTML() {
        var div = document.createElement('div');
        div.id = 'cmdPalette';
        div.className = 'fixed inset-0 z-[100] hidden';
        // The input is a combobox over a listbox (P36): the highlighted result
        // is named to assistive technology through aria-activedescendant, and
        // the number of results is spoken through the status line. On a touch
        // screen or a narrow one (P57) the key hints are hidden and a Cancel
        // button closes the palette. The media variant below is where a
        // keyboard is assumed; it is written out in full each time because
        // Tailwind finds classes by reading this file as text.
        div.innerHTML =
            '<div class="fixed inset-0 bg-black/50 backdrop-blur-sm" id="cmdPaletteOverlay"></div>' +
            '<div role="dialog" aria-modal="true" aria-label="Command palette" class="fixed inset-x-4 top-[15vh] sm:inset-x-auto sm:left-1/2 sm:-translate-x-1/2 sm:w-full sm:max-w-lg bg-surface border-border rounded-xl shadow-2xl border overflow-hidden">' +
                '<div class="flex items-center px-4 border-b border-border">' +
                    '<i class="fas fa-search text-gray-400 mr-3" aria-hidden="true"></i>' +
                    '<input id="cmdPaletteInput" type="text" role="combobox" aria-expanded="false" aria-controls="cmdPaletteResults" aria-autocomplete="list" ' +
                           'aria-label="Search pages, settings, certificates" placeholder="Search pages, settings, certificates..." autocomplete="off" ' +
                           'class="flex-1 min-w-0 py-3 bg-transparent text-foreground placeholder-gray-400 outline-none text-sm">' +
                    '<kbd class="hidden [@media(hover:hover)_and_(min-width:640px)]:inline-flex items-center px-2 py-0.5 text-xs text-gray-400 bg-surface-2 rounded">ESC</kbd>' +
                    '<button type="button" id="cmdPaletteCancel" class="inline-flex [@media(hover:hover)_and_(min-width:640px)]:hidden items-center justify-center min-h-[44px] min-w-[44px] -mr-2 px-2 text-sm font-medium text-accent">Cancel</button>' +
                '</div>' +
                '<div id="cmdPaletteResults" role="listbox" aria-label="Results" class="overflow-y-auto py-2"></div>' +
                '<div id="cmdPaletteStatus" role="status" class="sr-only"></div>' +
                '<div class="hidden [@media(hover:hover)_and_(min-width:640px)]:flex px-4 py-2 border-t border-border items-center justify-between text-xs text-muted">' +
                    '<div><kbd class="px-1.5 py-0.5 bg-surface-2 rounded mr-1">&uarr;&darr;</kbd> navigate <kbd class="px-1.5 py-0.5 bg-surface-2 rounded mx-1">&crarr;</kbd> select</div>' +
                    '<div><kbd class="px-1.5 py-0.5 bg-surface-2 rounded">esc</kbd> close</div>' +
                '</div>' +
            '</div>';
        document.body.appendChild(div);
        paletteEl = div;
        inputEl = document.getElementById('cmdPaletteInput');
        resultsEl = document.getElementById('cmdPaletteResults');
        statusEl = document.getElementById('cmdPaletteStatus');

        // Event listeners
        document.getElementById('cmdPaletteOverlay').addEventListener('click', closePalette);
        document.getElementById('cmdPaletteCancel').addEventListener('click', closePalette);
        // On the document, not the dialog: a click on a spot inside the
        // palette that takes no focus (a group header, "No results found")
        // leaves focus on the body, and Tab from there must still land here.
        document.addEventListener('keydown', function(e) {
            if (isOpen()) keepTabInside(e);
        }, true);
        inputEl.addEventListener('input', onSearch);
        inputEl.addEventListener('keydown', onKeyDown);
        // Re-size the results pane on viewport changes while open.
        window.addEventListener('resize', function() {
            if (isOpen()) {
                sizeResults();
                fitPlaceholder();
            }
        });
    }

    // The palette is modal: Tab and Shift+Tab move between the controls it
    // shows (the input, and Cancel where it is visible) and never to the page
    // behind it (P36), wherever focus was when the key was pressed. Results
    // are reached with the arrow keys.
    function keepTabInside(e) {
        if (e.key !== 'Tab') return;
        var stops = [inputEl, document.getElementById('cmdPaletteCancel')].filter(function(el) {
            return el && el.getClientRects().length > 0;
        });
        e.preventDefault();
        var at = stops.indexOf(document.activeElement);
        var next = at === -1 ? 0 : (at + (e.shiftKey ? stops.length - 1 : 1)) % stops.length;
        if (stops[next]) stops[next].focus();
    }

    // The full placeholder needs about 246px at text-sm; on a phone the
    // Cancel button leaves the input 212px at 360 and 242px at 390, and the
    // text was cut to "Search pages, settings, certifica". Where it does not
    // fit, the short one is shown; the aria-label keeps the full name.
    var PLACEHOLDER_FULL = 'Search pages, settings, certificates...';
    var PLACEHOLDER_SHORT = 'Search...';
    var measureCtx = null;

    function fitPlaceholder() {
        if (!inputEl) return;
        var style = window.getComputedStyle(inputEl);
        var room = inputEl.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
        var fits = true;
        if (room > 0) {
            if (!measureCtx) measureCtx = document.createElement('canvas').getContext('2d');
            if (measureCtx) {
                measureCtx.font = style.font;
                fits = Math.ceil(measureCtx.measureText(PLACEHOLDER_FULL).width) <= room;
            }
        }
        inputEl.placeholder = fits ? PLACEHOLDER_FULL : PLACEHOLDER_SHORT;
    }

    // Size the results pane to fit the viewport without overflowing.
    // Panel sits at top-[15vh] with ~82px of chrome (input + footer +
    // borders); we leave a 20px breathing margin at the bottom. On tall
    // viewports this means no scrollbar at all; on short ones we floor
    // to 180px so the user still sees ~3 rows.
    function sizeResults() {
        if (!resultsEl) return;
        var max = Math.max(180, Math.round(window.innerHeight * 0.85) - 102);
        resultsEl.style.maxHeight = max + 'px';
    }

    function openPalette() {
        if (!paletteEl) createPaletteHTML();
        // Remember what had focus so we can restore it on close (a11y).
        lastFocusedBeforeOpen = document.activeElement;
        paletteEl.classList.remove('hidden');
        inputEl.value = '';
        selectedIndex = 0;
        sizeResults();
        fitPlaceholder();
        onSearch();
        // Delay focus to ensure visible
        setTimeout(function() { inputEl.focus(); }, 50);
        // Prefetch certs if not cached
        if (!certCache || !clientCertCache) fetchCerts();
    }

    function closePalette() {
        if (paletteEl) paletteEl.classList.add('hidden');
        // Restore focus to the element that was active before opening, unless
        // a result handler intentionally moved focus elsewhere (navigation).
        if (lastFocusedBeforeOpen && typeof lastFocusedBeforeOpen.focus === 'function') {
            try { lastFocusedBeforeOpen.focus(); } catch (e) { /* element gone */ }
        }
        lastFocusedBeforeOpen = null;
    }

    function isOpen() {
        return paletteEl && !paletteEl.classList.contains('hidden');
    }

    function fetchCerts() {
        // How a certificate's expiry reads in the palette. Three states, not
        // two: a certificate whose validity could not be parsed is not an
        // expired certificate, and telling an operator it is sends them to
        // renew something that may be perfectly valid.
        function describeExpiry(c) {
            if (!c.exists) { return 'Not found'; }
            // `expired`, not a day count. days_until_expiry truncates, so a
            // certificate with 23 hours left reports 0, and `days > 0` read
            // that as Expired -- which is exactly what the comment above says
            // not to do to an operator (#829).
            if (c.expired === true) { return 'Expired'; }
            var days = c.days_until_expiry;
            if (c.expired !== false || days === null || days === undefined) { return 'Expiry unknown'; }
            return days === 0 ? 'Less than a day left' : days + ' days left';
        }

        // Server certificates.
        fetch('/api/certificates', { credentials: 'same-origin' })
            .then(function(r) { return r.ok ? r.json() : []; })
            .then(function(certs) {
                certCache = Array.isArray(certs) ? certs.map(function(c) {
                    return {
                        type: 'cert',
                        icon: 'fa-lock',
                        // An IP certificate by its address (#1130).
                        label: c.ip_address || c.domain,
                        // `null > 0` is false, so an unparseable expiry used to
                        // read as 'Expired' here — the same defect the dashboard
                        // was fixed for in v2.2.4, in a file written after it.
                        // Unknown is its own state, as it is in the inventory.
                        desc: describeExpiry(c) + ((c.tags && c.tags.length)
                            ? ' · ' + c.tags.map(function (t) { return '#' + t; }).join(' ') : ''),
                        // Searched but not shown (#1043): what an operator wrote
                        // about a certificate finds it the same way its name does.
                        keywords: ((c.tags || []).join(' ') + ' ' + (c.notes || '') +
                                   (c.ip_address ? ' ' + c.domain : '')).trim(),
                        // Every other name it covers finds it too (#1247); see onSearch.
                        sans: Array.isArray(c.san_domains) ? c.san_domains.filter(function (n) {
                            return typeof n === 'string';
                        }) : [],
                        domain: c.domain
                    };
                }) : [];
                if (isOpen()) onSearch();
            })
            .catch(function() { certCache = []; });

        // Client certificates (cross-type search — closes the D1 "triple search").
        fetch('/api/client-certs', { credentials: 'same-origin' })
            .then(function(r) { return r.ok ? r.json() : {}; })
            .then(function(data) {
                var list = (data && data.certificates) || [];
                clientCertCache = Array.isArray(list) ? list.map(function(c) {
                    return {
                        type: 'clientcert',
                        icon: 'fa-id-card',
                        label: c.common_name || '(no CN)',
                        desc: (c.revoked ? 'Revoked' : (c.cert_usage || 'Client certificate')) + (c.email ? ' · ' + c.email : ''),
                        cn: c.common_name
                    };
                }) : [];
                if (isOpen()) onSearch();
            })
            .catch(function() { clientCertCache = []; });
    }

    function onSearch() {
        var query = (inputEl.value || '').toLowerCase().trim();
        var allItems = staticItems.slice();
        if (certCache) allItems = allItems.concat(certCache);
        if (clientCertCache) allItems = allItems.concat(clientCertCache);

        function matches(text) { return !!text && text.toLowerCase().indexOf(query) !== -1; }

        if (!query) {
            currentResults = allItems.slice(0, 8);
        } else {
            currentResults = [];
            allItems.forEach(function(item) {
                if (currentResults.length >= 10) return;
                if (matches(item.label) || matches(item.desc) || matches(item.keywords)) {
                    currentResults.push(item);
                    return;
                }
                // A certificate is found by any name it covers (#1247), and says
                // which one: otherwise example.com answering www.example.com
                // reads as a wrong result.
                var san = (item.sans || []).filter(matches)[0];
                if (san) {
                    currentResults.push(Object.assign({}, item, {
                        desc: (item.desc ? item.desc + ' · ' : '') + 'SAN ' + san
                    }));
                }
            });
        }

        selectedIndex = 0;
        renderResults();
        var n = currentResults.length;
        statusEl.textContent = n === 0 ? 'No results' : n === 1 ? '1 result' : n + ' results';
    }

    function optionId(i) { return 'cmdPaletteOption-' + i; }

    function renderResults() {
        if (currentResults.length === 0) {
            inputEl.setAttribute('aria-expanded', 'false');
            inputEl.removeAttribute('aria-activedescendant');
            resultsEl.innerHTML = '<div role="presentation" class="px-4 py-6 text-center text-sm text-muted"><i class="fas fa-search mr-2" aria-hidden="true"></i>No results found</div>';
            return;
        }

        var typeLabels = { nav: 'Navigation', settings: 'Settings', action: 'Actions', cert: 'Server Certificates', clientcert: 'Client Certificates' };
        var lastType = '';
        var groups = [];
        var group = null;

        currentResults.forEach(function(item, i) {
            if (item.type !== lastType) {
                lastType = item.type;
                group = CertMate.el('div', {role: 'group', 'aria-labelledby': 'cmdPaletteGroup-' + i},
                    CertMate.el('div', {'aria-hidden': 'true', id: 'cmdPaletteGroup-' + i, class: 'px-4 pt-2 pb-1 text-[10px] font-semibold text-muted uppercase tracking-wider'},
                        typeLabels[item.type] || item.type));
                groups.push(group);
            }
            var isSelected = i === selectedIndex;
            var iconName = item.icon == null ? '' : item.icon;
            var iconTone = isSelected ? 'text-primary' : 'text-gray-400';
            group.appendChild(CertMate.el('div', {
                class: 'cmd-result flex items-center px-4 py-2 cursor-pointer ' +
                    (isSelected ? 'bg-primary/10 text-primary' : 'text-label hover:bg-gray-100 dark:hover:bg-gray-700/50'),
                role: 'option', id: optionId(i), 'aria-selected': isSelected ? 'true' : 'false', 'data-index': i
            }, [
                CertMate.el('i', {class: 'fas ' + iconName + ' w-5 text-center mr-3 ' + iconTone, 'aria-hidden': 'true'}),
                CertMate.el('div', {class: 'flex-1 min-w-0'}, [
                    CertMate.el('div', {class: 'text-sm font-medium truncate'}, item.label),
                    item.desc ? CertMate.el('div', {class: 'text-xs text-muted truncate'}, item.desc) : null
                ]),
                CertMate.el('i', {class: 'fas ' + (item.type === 'action' ? 'fa-bolt' : 'fa-arrow-right') + ' text-xs text-gray-400 ml-2', 'aria-hidden': 'true'})
            ]));
        });

        resultsEl.replaceChildren(CertMate.fragment(groups));
        inputEl.setAttribute('aria-expanded', 'true');
        inputEl.setAttribute('aria-activedescendant', optionId(selectedIndex));

        // Click handlers on result items
        resultsEl.querySelectorAll('.cmd-result').forEach(function(el) {
            el.addEventListener('click', function() {
                selectItem(parseInt(el.dataset.index));
            });
        });
    }

    function selectItem(index) {
        var item = currentResults[index];
        if (!item) return;
        closePalette();

        if (item.action === 'toggleTheme') {
            if (typeof toggleTheme === 'function') toggleTheme();
            return;
        }
        if (item.action === 'toggleNotifs') {
            window.location.href = '/notifications';
            return;
        }
        // focusCreate kept for back-compat; both open the server creation drawer.
        if (item.action === 'openServerDrawer' || item.action === 'focusCreate') {
            openDrawerAction('server');
            return;
        }
        if (item.action === 'openClientDrawer') {
            openDrawerAction('client');
            return;
        }
        if (item.type === 'cert') {
            jumpToServerCert(item.domain);
            return;
        }
        if (item.type === 'clientcert') {
            jumpToClientCert(item.cn);
            return;
        }
        if (item.url) {
            navigateTo(item.url);
        }
    }

    /**
     * Navigate to a URL that may be same-page-with-a-different-hash (#425).
     *
     * Eleven of the palette's settings entries point at '/settings#<tab>'.
     * Assigning location.href to a fragment-only change does NOT reload the
     * page, and settings.html/index.html read location.hash exactly once in
     * x-data — so choosing "API Keys" while already on /settings changed the
     * URL and then visibly did nothing.
     *
     * Same-page hash changes are dispatched as a hashchange event, which the
     * pages now listen for; cross-page navigation is unchanged.
     */
    function navigateTo(url) {
        var target = new URL(url, window.location.href);
        var samePage = target.pathname === window.location.pathname
            && target.search === window.location.search;
        if (samePage && target.hash && target.hash !== window.location.hash) {
            window.location.hash = target.hash;   // fires hashchange
            return;
        }
        if (samePage && target.hash === window.location.hash) {
            // Already exactly where the entry points: nothing to navigate,
            // but the panel must still reflect it (the user asked for it).
            // A plain Event, not new HashChangeEvent(): the constructor is
            // unsupported in some engines and would throw here, and the
            // listeners read location.hash rather than the event's
            // oldURL/newURL, so the generic type carries everything needed.
            window.dispatchEvent(new Event('hashchange'));
            return;
        }
        window.location.href = url;
    }

    // Open the creation drawer to the given type. On the dashboard openCertDrawer
    // is in scope, so open directly; elsewhere stash the intent and navigate
    // there (index.html reads cm_open_drawer on load).
    function openDrawerAction(type) {
        if (typeof window.openCertDrawer === 'function') {
            window.openCertDrawer(type);
        } else {
            try { sessionStorage.setItem('cm_open_drawer', type); } catch (e) { /* storage off */ }
            window.location.href = '/';
        }
    }

    // Jump-and-flash to a server cert: on the dashboard, ensure the server view
    // is showing and pulse the row in place; otherwise navigate to the dashboard
    // with ?flash= so it pulses once the list has loaded.
    function jumpToServerCert(domain) {
        if (!domain) return;
        if (window.location.pathname === '/') {
            var sBtn = document.getElementById('certViewServerBtn');
            if (sBtn) sBtn.click();
            setTimeout(function() {
                if (!(typeof window.flashCertRow === 'function' && window.flashCertRow(domain))) {
                    window.location.href = '/?flash=' + encodeURIComponent(domain);
                }
            }, 60);
        } else {
            window.location.href = '/?flash=' + encodeURIComponent(domain);
        }
    }

    // Client certs live in the client view; switch to it and pulse the row,
    // the mirror of jumpToServerCert. flashClientCertRow finds the row by
    // common name (client rows key on the identifier, not the CN), clears any
    // filter hiding it, and pages to it; if it is not loaded, fall back to the
    // top of the view.
    function jumpToClientCert(cn) {
        var cBtn = document.getElementById('certViewClientBtn');
        if (cBtn) {
            cBtn.click();
            setTimeout(function() {
                if (!(typeof window.flashClientCertRow === 'function' && window.flashClientCertRow(cn))) {
                    window.scrollTo({ top: 0, behavior: 'smooth' });
                }
            }, 60);
        } else {
            navigateTo('/#client');
        }
    }

    function onKeyDown(e) {
        if (e.key === 'ArrowDown') {
            e.preventDefault();
            selectedIndex = Math.min(selectedIndex + 1, currentResults.length - 1);
            renderResults();
            scrollToSelected();
        } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            selectedIndex = Math.max(selectedIndex - 1, 0);
            renderResults();
            scrollToSelected();
        } else if (e.key === 'Enter') {
            e.preventDefault();
            selectItem(selectedIndex);
        } else if (e.key === 'Escape') {
            e.preventDefault();
            closePalette();
        }
    }

    function scrollToSelected() {
        var selected = resultsEl.querySelector('.cmd-result[data-index="' + selectedIndex + '"]');
        if (selected) selected.scrollIntoView({ block: 'nearest' });
    }

    // Global keyboard shortcut: Cmd+K / Ctrl+K
    document.addEventListener('keydown', function(e) {
        if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
            e.preventDefault();
            if (isOpen()) {
                closePalette();
            } else {
                openPalette();
            }
        }
        if (e.key === 'Escape' && isOpen()) {
            closePalette();
        }
    });
})();
