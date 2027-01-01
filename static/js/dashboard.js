/**
 * Dashboard — Server certificate management module.
 * Handles certificate CRUD, deployment status checking, filtering,
 * sorting, detail panel, and debug console.
 *
 * static/js/dashboard.js
 */
(function () {
    'use strict';

    // API Configuration - session cookies are sent automatically
    var API_HEADERS = {
        'Content-Type': 'application/json'
    };

    var escapeHtml = CertMate.escapeHtml;
    // Markup built as DOM nodes (CertMate.el): no value is parsed as HTML.
    function dom(tag, attrs, children) { return CertMate.el(tag, attrs, children); }
    // The markup of built nodes, for a template that is still a string.
    function htmlOf(nodes) {
        var box = document.createElement('div');
        box.append(nodes);
        return box.innerHTML;
    }
    // What a control said before a mode changed it, by control, to give back
    // when the mode ends (CertMate.keepContent): the drawer's create title and
    // button while it edits, the import label while it imports, a check
    // button while its check runs.
    var createContent = new WeakMap();
    var importContent = new WeakMap();
    var checkContent = new WeakMap();
    var browserDeploymentReportQueue = {};
    var browserDeploymentReportTimer = null;

    // --- Role-aware UI gating (audit punch-list M2) -----------------------
    // Default to viewer until /api/auth/me responds. The server is the
    // source of truth — these checks only suppress controls the user
    // would get a 403 from anyway, so a brief mis-render at startup is
    // safe. We refresh on every loadCertificates() so a session role
    // change between requests doesn't leave the UI stuck.
    var ROLE_LEVELS = { viewer: 0, operator: 1, admin: 2 };
    var currentRole = 'viewer';

    function roleAtLeast(name) {
        return (ROLE_LEVELS[currentRole] || 0) >= (ROLE_LEVELS[name] || 0);
    }

    function refreshCurrentRole() {
        return fetch('/api/auth/me', { credentials: 'same-origin' })
            .then(function (r) {
                if (!r.ok) return null;
                return r.json();
            })
            .then(function (data) {
                if (data && data.user && data.user.role) {
                    currentRole = data.user.role;
                }
            })
            .catch(function () { /* keep last-known role */ });
    }

    // hideLoadingModal() completes the bar and hides the indicator half a
    // second later. This is that pending hide, so that work started in the
    // meantime can call it off: a renewal that fails at once leaves the focus
    // on its button, and Enter starts another while the bar is still filling.
    var _loadingHideTimer = null;

    // Show enhanced loading modal with progress
    function showLoadingModal(title, message) {
        title = title || 'Processing Certificate...';
        message = message || 'This may take a few minutes';
        clearTimeout(_loadingHideTimer);
        var modal = document.getElementById('loadingModal');
        document.getElementById('loadingTitle').textContent = title;
        document.getElementById('loadingMessage').textContent = message;
        // Indeterminate progress: we have no real percentage to report, so we
        // show a steady partial bar instead of faking a random climb to 90%.
        // Activity is conveyed by the modal's spinner; hideLoadingModal()
        // completes the bar to 100% on real completion.
        document.getElementById('progressBar').style.width = '40%';
        // Toggle `hidden` and the flex centering utilities together — the
        // static markup keeps only `hidden` so we never ship `hidden flex`
        // at the same time (display utilities conflicting; works today
        // only because of Tailwind's class ordering).
        modal.classList.remove('hidden');
        modal.classList.add('flex', 'items-center', 'justify-center');

        // No fake progress interval — return null. hideLoadingModal() tolerates
        // a null arg (it already guards `if (progressInterval)`).
        return null;
    }

    // Hide loading modal and complete progress
    function hideLoadingModal(progressInterval) {
        document.getElementById('progressBar').style.width = '100%';
        clearTimeout(_loadingHideTimer);
        _loadingHideTimer = setTimeout(function () {
            var modal = document.getElementById('loadingModal');
            modal.classList.add('hidden');
            modal.classList.remove('flex', 'items-center', 'justify-center');
            if (progressInterval) clearInterval(progressInterval);
        }, 500);
    }

    // Show message function with improved styling
    function showMessage(message, type, options) {
        // options.errorContext (when supplied) triggers the "Report
        // this issue" button in the resulting toast — see report-issue.js.
        CertMate.toast(message, type, undefined, options);
    }

    // Clear filters function
    function clearFilters() {
        currentTagFilter = '';
        currentSearch = '';
        var searchBox = document.getElementById('certificateSearch');
        if (searchBox) searchBox.value = '';
        renderTagFilterBar();
        setStatusFilter('all');
    }

    // Status filter chips (redesign phase 5) — replaced the #statusFilter select.
    // The clicked chip becomes aria-pressed; the rest reset.
    //
    // The choice is kept in the URL (?status=, P73): it was in memory only, so a
    // reload, or a link sent to a colleague, came back to All.
    var STATUS_FILTERS = ['all', 'valid', 'overdue', 'due', 'expired'];

    function markStatusChips(value) {
        currentStatusFilter = value;
        document.querySelectorAll('[data-status-chip]').forEach(function (chip) {
            chip.setAttribute('aria-pressed', chip.getAttribute('data-status-chip') === value ? 'true' : 'false');
        });
    }

    function setStatusFilter(value) {
        if (STATUS_FILTERS.indexOf(value) === -1) value = 'all';
        markStatusChips(value);
        certificatePage = 1;
        try {
            var params = new URLSearchParams(window.location.search);
            if (value === 'all') params.delete('status'); else params.set('status', value);
            var qs = params.toString();
            history.replaceState(history.state, '', window.location.pathname + (qs ? '?' + qs : '') + window.location.hash);
        } catch (e) { /* no URL to keep it in */ }
        filterCertificates();
    }

    // The filter the URL asks for, before the list is first drawn.
    function statusFilterFromQuery() {
        try {
            var value = new URLSearchParams(window.location.search).get('status');
            if (value && STATUS_FILTERS.indexOf(value) !== -1) markStatusChips(value);
        } catch (e) { /* old browser, keep All */ }
    }

    function queueBrowserDeploymentReport(domain, result) {
        if (!domain || !result || !result.reachable) {
            return;
        }

        browserDeploymentReportQueue[domain] = {
            domain: domain,
            reachable: true,
            checked_at: result.timestamp || new Date().toISOString(),
            method: result.method || 'browser-fallback',
            source: 'browser'
        };

        if (!browserDeploymentReportTimer) {
            browserDeploymentReportTimer = setTimeout(flushBrowserDeploymentReports, 250);
        }
    }

    function flushBrowserDeploymentReports() {
        browserDeploymentReportTimer = null;
        var reports = Object.keys(browserDeploymentReportQueue).map(function (domain) {
            return browserDeploymentReportQueue[domain];
        });
        browserDeploymentReportQueue = {};

        if (!reports.length) {
            return Promise.resolve();
        }

        return fetch('/api/certificates/deployment-status/browser', {
            method: 'POST',
            headers: API_HEADERS,
            credentials: 'same-origin',
            body: JSON.stringify({ reports: reports })
        }).catch(function (error) {
            console.warn('Failed to send browser deployment reports:', error);
        });
    }

    // Update statistics cards with deployment info. The placeholder strip they
    // replace is markup in _dashboard_topbar.html, shaped like these three.
    // Whether a certificate has expired is the API's answer, not a day count.
    //
    // days_until_expiry is whole days and truncates, so a certificate with 23
    // hours left reports 0. Reading `<= 0` as expired therefore rendered a
    // perfectly valid certificate with a red Expired badge, which is every
    // certificate on a default step-ca, whose default lifetime is 24 hours
    // (#829). The API now sends `expired` and `seconds_left`.
    //
    // `expired` is null when the certificate could not be parsed. That is
    // neither expired nor fine, so lifeKnown() is false there and the row
    // falls through to the same "we do not know" handling as before, instead
    // of `null <= 0` quietly meaning true.
    function lifeKnown(cert) {
        return cert.expired === true || cert.expired === false;
    }

    function hasExpired(cert) {
        return cert.expired === true;
    }

    // Renewal due or overdue, by the server's renewal rule (#1429): 30 days for
    // a 90-day certificate, 80 hours for a 160-hour one, which a fixed 30 days
    // called expiring from the moment it was issued. An answer from a server
    // before API contract 2.62 has no expiry_status, so the old 30 days stay as
    // the fallback for it.
    function isExpiring(cert) {
        if (cert.expiry_status) {
            return cert.expiry_status === 'warning' || cert.expiry_status === 'critical';
        }
        return lifeKnown(cert) && !hasExpired(cert) && cert.days_until_expiry <= 30;
    }

    // The two states of a renewal, named as renewal_policy and the notifications
    // name them (UX perception audit, 2026-11-18, P25): Overdue (red) once the
    // server says critical, Due (amber) from the instant it renews at until then.
    // They shared one amber "Expiring" chip, and the detail, the bell and the
    // notifications page each had a third name for it. The fallback for an
    // answer without expiry_status is the old 7 days.
    function isOverdue(cert) {
        if (cert.expiry_status) return cert.expiry_status === 'critical';
        return isExpiring(cert) && cert.days_until_expiry <= 7;
    }

    function isDue(cert) {
        return isExpiring(cert) && !isOverdue(cert);
    }

    // A span in whole days, or in hours when it is not whole days: "6-day"
    // and "6 days", "160-hour" and "80 hours".
    function spanText(seconds, plural) {
        var days = seconds / 86400;
        var whole = days >= 1 && Math.abs(days - Math.round(days)) < 0.05;
        var n = whole ? Math.round(days) : Math.max(1, Math.round(seconds / 3600));
        var unit = whole ? 'day' : 'hour';
        return plural ? n + ' ' + unit + (n === 1 ? '' : 's') : n + '-' + unit;
    }

    // When the renewal is due, against the certificate's lifetime (P23): a
    // 90-day certificate and a 6-day one with four days left are Overdue and
    // Valid, which looked arbitrary with nothing on screen to say why. Read
    // from the instants the server sent (`renews_at`, `not_before`, the
    // expiry), never a rule of its own. '' when they are not all there.
    function renewalRuleText(cert) {
        var expires = cert.expires_at || cert.expiry_date;
        if (!cert.renews_at || !cert.not_before || !expires) return '';
        var end = new Date(expires).getTime();
        var start = new Date(cert.not_before).getTime();
        var renews = new Date(cert.renews_at).getTime();
        if (isNaN(end) || isNaN(start) || isNaN(renews) || end <= start) return '';
        var lifetime = (end - start) / 1000;
        var margin = Math.max(0, (end - renews) / 1000);
        var share = Math.abs(margin - lifetime / 2) < 3600 ? 'half of its'
            : Math.abs(margin - lifetime / 3) < 3600 ? 'a third of its' : 'in a';
        return spanText(margin, true) + ' before expiry, ' + share + ' ' + spanText(lifetime) + ' lifetime';
    }

    // When it renews and why then: "renews Nov 19, 2026 (3 days before expiry,
    // half of its 6-day lifetime)". '' for a certificate nothing here renews
    // (it has no `renews_at`).
    function renewalReason(cert) {
        if (!cert.renews_at) return '';
        var rule = renewalRuleText(cert);
        var date = CertMate.formatDate(new Date(cert.renews_at));
        var late = isOverdue(cert) || hasExpired(cert);
        // "Since" only for a date already past, as renewsAtHtml decides: with a
        // renewal threshold under 7 days the server calls a certificate
        // Overdue (under min(7 days, a sixth of its life) left) before its
        // renews_at, and "due since <a future date>" was false.
        var when;
        if (cert.needs_renewal && new Date(cert.renews_at) <= new Date()) {
            when = 'renewal due since ' + date;
        } else if (late) {
            var expires = cert.expires_at || cert.expiry_date;
            when = (expires ? 'expires ' + CertMate.formatDate(new Date(expires)) + ', ' : '') +
                'renewal set for ' + date;
        } else {
            when = 'renews ' + date;
        }
        return when + (rule ? ' (' + rule + ')' : '') + (isOverdue(cert) ? ', and not renewed yet' : '');
    }

    // The status chip's title: the state, and the date and rule behind it.
    function statusReason(cert, statusText) {
        var reason = renewalReason(cert);
        return reason ? statusText + ': ' + reason + '.' : '';
    }

    // Valid: it exists, has its key, its life is known, and it is neither
    // expired nor due for renewal. The counter and the Valid filter both ask
    // here, so they agree with each other and with the row's badge. Both used
    // "more than 30 days left" after #1429 moved Expiring to the renewal rule:
    // a 47-day certificate with 20 days left was counted nowhere, and one due
    // for renewal with 40 days left was counted Valid and Expiring.
    function isValid(cert) {
        return cert.exists && !lostItsKey(cert) && lifeKnown(cert) && !hasExpired(cert) && !isExpiring(cert);
    }

    // No private key anywhere (#966): what restoring a share-safe backup
    // leaves. It cannot serve TLS and renewal cannot repair it, only a reissue
    // can, so it is never "Valid", whatever its expiry date says.
    function lostItsKey(cert) {
        return cert.reissue_required === true;
    }
    var LOST_KEY_TITLE = 'No private key anywhere: this certificate cannot be renewed, only reissued.';

    // Seconds where the API sends them, days elsewhere: ordering a 23-hour
    // certificate against one that lapsed an hour ago needs finer grain than
    // a day, and both of those are 0 or -1 in days.
    function remaining(cert) {
        if (typeof cert.seconds_left === 'number') return cert.seconds_left;
        if (typeof cert.days_until_expiry === 'number') return cert.days_until_expiry * 86400;
        return 0;
    }

    function updateStats(certificates) {
        if (!Array.isArray(certificates)) {
            certificates = [];
        }

        var chipCounts = {
            all: certificates.length,
            valid: certificates.filter(isValid).length,
            overdue: certificates.filter(function (cert) { return cert.exists && isOverdue(cert); }).length,
            due: certificates.filter(function (cert) { return cert.exists && isDue(cert); }).length,
            expired: certificates.filter(function (cert) { return cert.exists && hasExpired(cert); }).length
        };
        Object.keys(chipCounts).forEach(function (k) {
            var c = document.querySelector('[data-status-count="' + k + '"]');
            if (c) { c.textContent = chipCounts[k]; }
        });
    }

    // Deployment Status Cache System
    function DeploymentCache() {
        this.cache = new Map();
        this.defaultTTL = 300000; // 5 minutes default
        this.loadSettings();
    }

    DeploymentCache.prototype.loadSettings = function () {
        try {
            var savedSettings = localStorage.getItem('deployment-cache-settings');
            if (savedSettings) {
                var settings = JSON.parse(savedSettings);
                this.defaultTTL = settings.ttl || this.defaultTTL;
            }
        } catch (error) {
            // Ignore settings load failures, defaults will be used
        }
    };

    DeploymentCache.prototype.saveSettings = function (ttl) {
        try {
            this.defaultTTL = ttl;
            localStorage.setItem('deployment-cache-settings', JSON.stringify({ ttl: ttl }));
        } catch (error) {
            // Ignore settings save failures
        }
    };

    DeploymentCache.prototype.set = function (domain, result) {
        var timestamp = Date.now();
        this.cache.set(domain, {
            result: result,
            timestamp: timestamp,
            ttl: this.defaultTTL
        });
    };

    DeploymentCache.prototype.get = function (domain) {
        var cached = this.cache.get(domain);
        if (!cached) return null;

        var now = Date.now();
        var isExpired = (now - cached.timestamp) > cached.ttl;

        if (isExpired) {
            this.cache.delete(domain);
            return null;
        }

        return cached.result;
    };

    DeploymentCache.prototype.invalidate = function (domain) {
        this.cache.delete(domain);
    };

    DeploymentCache.prototype.clear = function () {
        this.cache.clear();
    };

    DeploymentCache.prototype.getStatus = function () {
        var now = Date.now();
        var entries = [];
        this.cache.forEach(function (data, domain) {
            entries.push({
                domain: domain,
                age: Math.round((now - data.timestamp) / 1000),
                remaining: Math.round((data.ttl - (now - data.timestamp)) / 1000),
                status: data.result.deployed ? 'deployed' : 'not-deployed'
            });
        });
        return {
            totalEntries: this.cache.size,
            ttl: Math.round(this.defaultTTL / 1000),
            entries: entries
        };
    };

    // Initialize cache
    var deploymentCache = new DeploymentCache();

    // Global variable to store all certificates
    var allCertificates = [];

    // Async issuance lifecycle (redesign phase 3). A create submitted with
    // async:true returns 202 + a job id; we track each in-flight job here so the
    // table can show an optimistic "Issuing" row and poll the job to resolution.
    var pendingJobs = {};        // job_id -> { domain, provider, sanCount, state, error, errorCode, payload, domainsDisplay }
    var pendingPollTimers = {};  // job_id -> setTimeout handle

    // Active status filter (redesign phase 5). The status chips replaced the old
    // #statusFilter <select>; this is the single source of truth they drive.
    var currentStatusFilter = 'all';
    // Active tag filter (#1043): one tag, or '' for none. Combined with the status
    // chips, so "expiring" + "loadbalancer" is a question the page can answer.
    var currentTagFilter = '';
    // Free-text search of the list (#1385): lower-cased and trimmed, '' for none.
    // Combined with the status chips and the tag, and applied before the list is paged.
    var currentSearch = '';
    var certificatePage = 1;
    var certificatePageSize = 25;
    var filteredCertificates = [];
    var visibleCertificates = [];
    var deploymentPageTimer = null;
    var deploymentPageVersion = 0;
    try {
        var savedPageSize = Number(localStorage.getItem('certificate-page-size'));
        if ([25, 50, 100].indexOf(savedPageSize) !== -1) certificatePageSize = savedPageSize;
    } catch (e) { /* browser storage unavailable */ }

    function changeCertificatePageSize(select) {
        var size = Number(select.value);
        if ([25, 50, 100].indexOf(size) === -1) return;
        certificatePageSize = size;
        certificatePage = 1;
        try { localStorage.setItem('certificate-page-size', String(size)); } catch (e) { /* browser storage unavailable: the size holds for this visit only */ }
        filterCertificates();
    }

    function changeCertificatePage(delta) {
        certificatePage += delta;
        filterCertificates();
    }

    function certificatePageRows(certificates) {
        filteredCertificates = applySorting(certificates);
        var pages = Math.max(1, Math.ceil(filteredCertificates.length / certificatePageSize));
        certificatePage = Math.max(1, Math.min(certificatePage, pages));
        var start = (certificatePage - 1) * certificatePageSize;
        var rows = filteredCertificates.slice(start, start + certificatePageSize);
        var summary = document.getElementById('certificatePageSummary');
        if (summary) summary.textContent = filteredCertificates.length
            ? (start + 1) + '–' + (start + rows.length) + ' of ' + filteredCertificates.length
            : '0 certificates';
        var previous = document.getElementById('certificatePreviousPage');
        var next = document.getElementById('certificateNextPage');
        if (previous) previous.disabled = certificatePage <= 1;
        if (next) next.disabled = certificatePage >= pages;
        return rows;
    }

    // Deployment checks: the rows on screen first, then every other certificate,
    // so the Deployed card counts the whole list and not the pages that happen
    // to have been opened. A new page, filter or sort restarts the pass with its
    // own rows first, and what the cache already holds is not asked again. The
    // card is recomputed when a pass ends, even one with nothing left to ask.
    function checkVisibleDeployments() {
        clearTimeout(deploymentPageTimer);
        var version = ++deploymentPageVersion;
        var current = {shouldContinue: function () { return version === deploymentPageVersion; }};
        function due(cert) { return cert.exists && !deploymentCache.get(cert.domain); }
        var onScreen = {};
        visibleCertificates.forEach(function (cert) { onScreen[cert.domain] = true; });
        var shown = visibleCertificates.filter(due);
        var rest = (Array.isArray(allCertificates) ? allCertificates : []).filter(function (cert) {
            return due(cert) && !onScreen[cert.domain];
        });
        deploymentPageTimer = setTimeout(function () {
            runDeploymentChecks(shown, current).then(function () {
                if (current.shouldContinue()) return runDeploymentChecks(rest, current);
            }).then(function () {
                if (current.shouldContinue()) updateDeploymentStats();
            });
        }, 300);
    }

    // What a search of the list looks at: the same things the command palette
    // finds a certificate by, so the two never disagree about what matches: its
    // name, or its address for an IP certificate, the host it is served at, every
    // other name it covers (#1247), its tags and its note (#1043).
    function certificateMatchesSearch(cert, query) {
        if (!query) return true;
        var haystack = [cert.domain, cert.ip_address, cert.host, cert.notes]
            .concat(Array.isArray(cert.san_domains) ? cert.san_domains : [])
            .concat(Array.isArray(cert.tags) ? cert.tags : []);
        return haystack.some(function (value) {
            return typeof value === 'string' && value.toLowerCase().indexOf(query) !== -1;
        });
    }

    function setCertificateSearch(value) {
        currentSearch = String(value || '').trim().toLowerCase();
        certificatePage = 1;
        filterCertificates();
    }

    // Filter and search certificates
    function filterCertificates() {
        var statusFilter = currentStatusFilter;

        // Ensure allCertificates is an array
        if (!Array.isArray(allCertificates)) {
            allCertificates = [];
        }

        var filteredCerts = allCertificates.filter(function (cert) {
            // Status and tag filters apply to the whole list, before pagination.
            // Free-text search lives in the ⌘K palette.
            var matchesStatus = true;
            if (statusFilter !== 'all') {
                // The same predicates the counters count with (updateStats).
                switch (statusFilter) {
                    case 'valid':
                        matchesStatus = isValid(cert);
                        break;
                    case 'overdue':
                        matchesStatus = cert.exists && isOverdue(cert);
                        break;
                    case 'due':
                        matchesStatus = cert.exists && isDue(cert);
                        break;
                    case 'expired':
                        matchesStatus = cert.exists && hasExpired(cert);
                        break;
                }
            }

            var matchesTag = !currentTagFilter ||
                (Array.isArray(cert.tags) && cert.tags.indexOf(currentTagFilter) !== -1);

            return matchesStatus && matchesTag && certificateMatchesSearch(cert, currentSearch);
        });

        displayCertificates(filteredCerts);
    }

    // ---- Tags (#1043) ------------------------------------------------------
    // A tag is 1-32 characters from a small charset the server enforces, so the
    // chip text is escaped anyway but never needs quoting in an attribute.
    function tagChipNodes(tags) {
        return tags.map(function (tag) {
            return dom('button', {
                type: 'button', 'data-tag-chip': tag, title: 'Show only certificates tagged ' + tag,
                class: 'inline-flex items-center px-1.5 py-0.5 rounded text-[11px] font-medium bg-surface-2 text-muted ring-1 ring-inset ring-border hover:text-foreground'
            }, '#' + tag);
        });
    }

    // The row above the table that lists every tag in use. Hidden when nothing
    // is tagged, so an instance that does not use the feature sees no new chrome.
    function renderTagFilterBar() {
        var bar = document.getElementById('tagFilterBar');
        if (!bar) return;
        var seen = {};
        (Array.isArray(allCertificates) ? allCertificates : []).forEach(function (cert) {
            (Array.isArray(cert.tags) ? cert.tags : []).forEach(function (tag) { seen[tag] = (seen[tag] || 0) + 1; });
        });
        var tags = Object.keys(seen).sort();
        // A filter on a tag nobody carries any more would leave an empty table
        // and no way to see why; drop it.
        if (currentTagFilter && !seen[currentTagFilter]) currentTagFilter = '';
        if (!tags.length) {
            bar.classList.add('hidden');
            bar.classList.remove('flex');
            bar.replaceChildren();
            return;
        }
        bar.replaceChildren(dom('span', {class: 'text-xs font-medium text-muted mr-1'}, 'Tags'), CertMate.fragment(tags.map(function (tag) {
            return dom('button', {
                type: 'button', 'data-tag-filter': tag, 'aria-pressed': tag === currentTagFilter ? 'true' : 'false',
                class: 'inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-xs font-medium text-muted ring-1 ring-inset ring-border hover:text-foreground aria-pressed:bg-primary/15 aria-pressed:text-foreground aria-pressed:ring-primary/40'
            }, ['#' + tag + ' ', dom('span', {class: 'text-[10px] tabular-nums opacity-70'}, seen[tag])]);
        })));
        bar.classList.remove('hidden');
        bar.classList.add('flex');
        bar.querySelectorAll('[data-tag-filter]').forEach(function (btn) {
            btn.addEventListener('click', function () { setTagFilter(btn.getAttribute('data-tag-filter')); });
        });
    }

    // Choosing the tag already chosen clears it, like pressing a pressed chip.
    function setTagFilter(tag) {
        currentTagFilter = (currentTagFilter === tag) ? '' : (tag || '');
        certificatePage = 1;
        renderTagFilterBar();
        filterCertificates();
    }

    // Sorting state
    var currentSort = { field: 'domain', dir: 'asc' };

    function sortCertificates(field) {
        certificatePage = 1;
        if (currentSort.field === field) {
            currentSort.dir = currentSort.dir === 'asc' ? 'desc' : 'asc';
        } else {
            currentSort.field = field;
            currentSort.dir = 'asc';
        }
        // Reset every sortable column's icon + aria-sort to neutral,
        // then mark the active column with both the right glyph and the
        // matching aria-sort value (B2). Browsers / screen readers use
        // aria-sort to announce "ascending" / "descending" — the visual
        // icon alone was inaccessible to non-sighted users.
        document.querySelectorAll('[id^="sort-icon-"]').forEach(function (icon) {
            icon.className = 'fas fa-sort ml-1 text-gray-400';
        });
        document.querySelectorAll('[id^="sort-th-"]').forEach(function (th) {
            th.setAttribute('aria-sort', 'none');
        });
        var activeIcon = document.getElementById('sort-icon-' + field);
        if (activeIcon) {
            activeIcon.className = 'fas fa-sort-' + (currentSort.dir === 'asc' ? 'up' : 'down') + ' ml-1 text-primary';
        }
        var activeTh = document.getElementById('sort-th-' + field);
        if (activeTh) {
            activeTh.setAttribute('aria-sort', currentSort.dir === 'asc' ? 'ascending' : 'descending');
        }
        filterCertificates();
    }

    function applySorting(certs) {
        var field = currentSort.field;
        var dir = currentSort.dir === 'asc' ? 1 : -1;
        return certs.slice().sort(function (a, b) {
            // numeric (P73): site2 before site10, as a person counts.
            if (field === 'domain') return dir * a.domain.localeCompare(b.domain, undefined, { numeric: true });
            if (field === 'status') return dir * (remaining(a) - remaining(b));
            if (field === 'expiry') return dir * (remaining(a) - remaining(b));
            if (field === 'provider') {
                var pa = (a.dns_provider || '').toLowerCase();
                var pb = (b.dns_provider || '').toLowerCase();
                if (pa !== pb) {
                    // Certs with no provider sort to the bottom regardless of direction.
                    if (!pa) return 1;
                    if (!pb) return -1;
                    return dir * pa.localeCompare(pb);
                }
                // Tiebreaker: within a provider group, order by expiry (most
                // overdue / soonest first), independent of the chosen direction.
                return remaining(a) - remaining(b);
            }
            if (field === 'ca') {
                // Same shape as 'provider' above, on purpose: sorting by CA is
                // how #854's operator groups internal apart from public when
                // both live in one list. Certificates with no recorded CA sort
                // to the bottom either way rather than forming a group of
                // their own at the top.
                var ca = (a.ca_provider || '').toLowerCase();
                var cb = (b.ca_provider || '').toLowerCase();
                if (ca !== cb) {
                    if (!ca) return 1;
                    if (!cb) return -1;
                    return dir * ca.localeCompare(cb);
                }
                return remaining(a) - remaining(b);
            }
            return 0;
        });
    }

    // Per-cert auto-renew toggle button (issue #111).
    function autoRenewButtonHtml(safeDomain, autoRenewEnabled) {
        var icon = autoRenewEnabled ? 'fa-toggle-on' : 'fa-toggle-off';
        var color = autoRenewEnabled
            ? 'text-gray-400 hover:text-purple-600 dark:hover:text-purple-400'
            : 'text-amber-500 hover:text-amber-700 dark:text-amber-400 dark:hover:text-amber-300';
        var title = autoRenewEnabled ? 'Disable auto-renew' : 'Enable auto-renew';
        // safeDomain is already escapeHtml-ed by the caller (dashboard.js
        // L581). aria-label combines the action verb with the domain so
        // screen readers announce "Enable auto-renew foo.example.com"
        // instead of just "Enable auto-renew" repeated per row (B1 fix).
        return '<button type="button" data-action="toggle-auto-renew" data-domain="' + safeDomain +
            '" data-auto-renew="' + (autoRenewEnabled ? 'true' : 'false') + '" ' +
            'class="p-1.5 ' + color + ' rounded hover:bg-hover" ' +
            'title="' + title + '" aria-label="' + title + ' ' + safeDomain + '">' +
            '<i class="fas ' + icon + '" aria-hidden="true"></i></button>';
    }

    function deploymentStatusDisplay(role, result) {
        var isBrowser = role === 'browser';
        // "Server" (the probe ran from CertMate's server) vs "Browser" (from
        // your browser). Avoids reading "Backend: Unreachable" as "the CertMate
        // app is down" when it only means the target endpoint failed a probe.
        var roleLabel = isBrowser ? 'Browser' : 'Server';
        var roleIcon = isBrowser ? 'fa-globe' : 'fa-server';
        // chipClass: subtle surface + status-coloured foreground (the role icon
        // and the status glyph both inherit it). statusIcon: a small glyph that
        // encodes the state so it is not conveyed by colour alone (WCAG 1.4.1).
        var chipClass, statusIcon, statusText;

        if (isBrowser) {
            if (result && result.reachable) {
                chipClass = 'bg-success-surface text-success-fg'; statusIcon = 'fa-check'; statusText = 'Reachable';
            } else if (result && result.reachable === false && result.error === 'network') {
                // The browser tried and its request failed. A no-cors fetch says
                // no more than that: a name that does not resolve, a refused
                // connection and a certificate the browser does not trust all
                // fail the same way, so it is not called "Unreachable".
                chipClass = 'bg-danger-surface text-danger-fg'; statusIcon = 'fa-xmark'; statusText = 'Could not connect';
            } else if (result && result.reachable === false) {
                chipClass = 'bg-danger-surface text-danger-fg'; statusIcon = 'fa-xmark'; statusText = 'Unreachable';
            } else {
                chipClass = 'bg-surface-2 text-muted'; statusIcon = 'fa-minus'; statusText = 'Not Checked';
            }
        } else {
            if (result && result.error === 'backend-unavailable') {
                chipClass = 'bg-surface-2 text-muted'; statusIcon = 'fa-exclamation'; statusText = 'Unavailable';
            } else if (result && result.probe_status === 'unverifiable') {
                // A wildcard cert with no deployment_host cannot be probed
                // unambiguously (a wildcard does not cover its apex, #381).
                // Show a neutral info chip, NOT a red "Wrong Cert" — the
                // mismatch_reason tooltip explains how to make it verifiable.
                chipClass = 'bg-info-surface text-info-fg'; statusIcon = 'fa-circle-info'; statusText = 'Not Verifiable';
            } else if (result && result.deployed && result.certificate_match === true) {
                chipClass = 'bg-success-surface text-success-fg'; statusIcon = 'fa-check'; statusText = 'Deployed';
            } else if (result && result.reachable && result.certificate_match === false) {
                chipClass = 'bg-warning-surface text-warning-fg'; statusIcon = 'fa-triangle-exclamation'; statusText = 'Wrong Cert';
            } else if (result && result.reachable === false) {
                chipClass = 'bg-danger-surface text-danger-fg'; statusIcon = 'fa-xmark'; statusText = 'Unreachable';
            } else {
                chipClass = 'bg-surface-2 text-muted'; statusIcon = 'fa-minus'; statusText = 'Unknown';
            }
        }

        return {
            roleIcon: roleIcon,
            statusIcon: statusIcon,
            chipClass: chipClass,
            text: roleLabel + ': ' + statusText
        };
    }

    // Shared chip presentation so the initial render (deploymentBadgeNode) and
    // the post-probe update (updateDeploymentUI) always produce identical
    // markup — otherwise the cell flips from icon chip to stale text after a
    // deployment check.
    function deploymentChipClass(display) {
        return 'inline-flex items-center gap-1 px-1.5 py-1 rounded-md ' + display.chipClass;
    }

    // Detail variant (bordered, as tall as the action buttons): the two chips
    // of the detail panel, which also say in words what the probe found.
    function deploymentSquareClass(display) {
        return 'inline-flex items-center gap-1.5 h-10 px-3 rounded-lg border border-border text-sm font-medium whitespace-nowrap ' + display.chipClass;
    }
    // The status glyph is fixed-width (fa-fw): check, cross, minus and spinner
    // are not the same width, and the chip changing width moved the chip beside
    // it every time a probe finished.
    // `withText`: the detail variant, which carries "Server: Deployed" in words.
    function deploymentChipNodes(display, withText) {
        return [
            dom('i', {class: 'fas ' + display.roleIcon, 'aria-hidden': 'true'}),
            dom('i', {class: 'fas fa-fw ' + display.statusIcon + ' text-[0.65rem]', 'aria-hidden': 'true'}),
            withText ? dom('span', null, display.text) : null
        ];
    }

    // A chip in a state that is not a probe result (being checked, or the check
    // failed), drawn by the same helpers as a result. It was a different shape
    // (a taller pill with px-2.5 py-0.5, and a text label on failure): every
    // row's Deployment cell shrank and grew back while the dashboard opened, and
    // the detail modal's square chips lost their square.
    function setDeploymentChipState(statusElement, statusIcon, chipClass, label, word) {
        var browser = statusElement.getAttribute('data-deployment-role') === 'browser';
        var detail = statusElement.getAttribute('data-deployment-variant') === 'square';
        var display = {
            roleIcon: browser ? 'fa-globe' : 'fa-server',
            statusIcon: statusIcon,
            chipClass: chipClass,
            text: (browser ? 'Browser' : 'Server') + ': ' + word
        };
        statusElement.className = detail ? deploymentSquareClass(display) : deploymentChipClass(display);
        statusElement.replaceChildren.apply(statusElement, deploymentChipNodes(display, detail).filter(Boolean));
        statusElement.title = label;
        statusElement.setAttribute('aria-label', label);
    }

    function deploymentBadgeNode(role, result, domain, square) {
        var display = deploymentStatusDisplay(role, result);
        var title = display.text;
        if (result && result.method) {
            title += ' via ' + result.method;
        }
        if (result && result.port) {
            title += ' :' + result.port;
        }
        if (result && result.protocol && result.protocol !== result.method) {
            title += ' (' + result.protocol + ')';
        }
        if (result && result.timestamp) {
            title += ' at ' + result.timestamp;
        }
        // Surface WHY a probe reports a problem (#381): which host was probed
        // and what it served vs expected, or why a wildcard is not verifiable.
        // Hovering the error icon now explains the mismatch instead of leaving
        // the operator to guess.
        if (result && result.mismatch_reason) {
            title += ' — ' + result.mismatch_reason;
        }
        // Compact icon chip: role glyph + status glyph side by side. The full
        // "Role: Status …" string lives in title (tooltip) and aria-label, and
        // role="img" makes screen readers announce it as a single labelled unit.
        // No `id` here on purpose: this badge renders in up to three places per
        // domain (desktop cell, mobile meta, detail panel), so an id would be
        // duplicated (invalid HTML). The data-deployment-* attributes identify
        // it for updates; the deployed-count reads deploymentCache directly.
        return dom('span', {
            'data-deployment-domain': domain,
            'data-deployment-role': role,
            role: 'img',
            'data-deployment-variant': square ? 'square' : null,
            title: title,
            'aria-label': title,
            class: square ? deploymentSquareClass(display) : deploymentChipClass(display)
        }, deploymentChipNodes(display, square));
    }

    // Build deployment status badges: two compact icon chips (server,
    // browser) on a single horizontal row.
    function deploymentBadgesNode(cert, square) {
        var cachedStatus = deploymentCache.get(cert.domain) || {};
        var browserStatus = cachedStatus.browser || null;
        var badges = [deploymentBadgeNode('backend', cachedStatus, cert.domain, square),
            deploymentBadgeNode('browser', browserStatus, cert.domain, square)];
        // Square variant returns the bare badges so they sit in the modal's
        // quick-action row; the default wraps them in their own chip row.
        return square ? CertMate.fragment(badges) : dom('div', {class: 'flex items-center gap-1.5'}, badges);
    }
    // The same, as markup, for the detail panel's template.
    function deploymentBadgesHtml(cert, square) {
        return htmlOf(deploymentBadgesNode(cert, square));
    }

    function providerDisplayName(provider) {
        var safeProvider = escapeHtml(provider || '');
        return safeProvider ? safeProvider.charAt(0).toUpperCase() + safeProvider.slice(1) : '';
    }
    // The same name as text, for a node built with dom().
    function providerName(provider) {
        var name = String(provider || '');
        return name ? name.charAt(0).toUpperCase() + name.slice(1) : '';
    }

    // Provider label with its brand logo (or monogram) inline, shared by the
    // table Provider column and the detail modal. `label` must already be
    // escaped (providerDisplayName output). Returns '' when there's no label;
    // falls back to the bare label when no icon exists for the provider.
    // The same cell as a node; `label` is text here (providerName output).
    function providerCellNode(provider, label, wrapClass) {
        if (!label) return null;
        var icon = CertMate.providerIconNode
            ? CertMate.providerIconNode(provider, label, { sizeCls: 'h-4 w-4', textCls: 'text-[8px]' })
            : null;
        return dom('span', {class: 'inline-flex items-center gap-1.5 ' + (wrapClass || '')}, [icon, dom('span', null, label)]);
    }
    function providerCellHtml(provider, label, wrapClass) {
        if (!label) return '';
        var icon = window.providerIconHtml
            ? window.providerIconHtml(provider, label, { sizeCls: 'h-4 w-4', textCls: 'text-[8px]' })
            : null;
        return '<span class="inline-flex items-center gap-1.5 ' + (wrapClass || '') + '">' +
            (icon || '') + '<span>' + label + '</span></span>';
    }

    // The authority that issued a certificate, spelled the way Settings spells
    // it. #854 is a private-CA operator: the table named the DNS provider and
    // said nothing about the CA, which is the one field that tells an
    // internally-trusted certificate apart from a publicly-trusted one.
    //
    // A literal map rather than a fetch, because the table renders before any
    // settings call returns and a column that fills in late reads as a bug.
    // `tests/test_the_dashboard_says_which_ca_issued.py` runs this map against
    // CAManager.ca_providers, so a CA added to the backend cannot quietly
    // surface here as a bare key.
    var CA_NAMES = {
        'letsencrypt': "Let's Encrypt",
        'letsencrypt_staging': "Let's Encrypt (Staging)",
        'digicert': 'DigiCert',
        'private_ca': 'Private CA',
        'zerossl': 'ZeroSSL',
        'google': 'Google Trust Services',
        'sslcom': 'SSL.com',
        'sectigo': 'Sectigo',
        'actalis': 'Actalis'
    };

    // Escaped, like providerDisplayName. An unrecognised key is shown as
    // itself rather than dropped: metadata naming a CA this build has never
    // heard of is still evidence about that certificate, and hiding it would
    // put the row back in the state #854 complained about.
    function caDisplayName(ca) {
        return ca ? escapeHtml(CA_NAMES[ca] || ca) : '';
    }
    // The same name as text, for a node built with dom().
    function caName(ca) {
        return ca ? String(CA_NAMES[ca] || ca) : '';
    }

    // An em-dash, not "Let's Encrypt". Certificates issued before CertMate
    // recorded the CA in metadata have no answer here, and defaulting to the
    // common one would be a guess presented as a fact to exactly the operator
    // this column exists for.
    var CA_NOT_RECORDED_TITLE = 'Not recorded \u2014 this certificate was ' +
        'issued before CertMate stored the CA, or by an older version';
    var CA_NOT_RECORDED =
        '<span class="text-muted" title="' + CA_NOT_RECORDED_TITLE + '">\u2014</span>';
    function caNotRecordedNode() {
        return dom('span', {class: 'text-muted', title: CA_NOT_RECORDED_TITLE}, '\u2014');
    }

    // An external certificate (#1159): imported with no CA, never renewed
    // here. Its owner replaces it by upload.
    var EXTERNAL_TITLE = 'External: CertMate stores, deploys and watches it, and never renews it. ' +
        'Replace it by uploading the next certificate.';
    var EXTERNAL_LABEL = '<span title="' + EXTERNAL_TITLE + '">External</span>';

    // When the CA would like this certificate replaced (ARI, RFC 9773), from
    // the record the renewal sweep keeps (#962) — the dashboard never asks the
    // CA itself. Every state renders as a sentence: "not checked yet" is an
    // answer, and an absent row would read as "nothing to know".
    // When the sweep renews it (#393): the one instant the server decided, after the threshold,
    // the lifetime and the CA's window. Shown as it is, never recomputed here.
    //
    // A past date says since when the renewal is due (UX perception audit,
    // 2026-11-18, P37): "Renewal due since <renews_at>", amber while the
    // certificate is Due, red once it is Overdue or expired. renews_at is when
    // the renewal fell due, not when the certificate became Overdue (that is
    // later, at min(7 days, a sixth of its life) left), so the date never says
    // "overdue since"; the chip and the line below say which state it is in. "The next renewal run renews it" is said only
    // while no renewal of this certificate has failed: after a failure the
    // next run meets the same cause, and the banner says it.
    var RENEWAL_DUE_SINCE = 'Renewal due since';

    function renewsAtHtml(cert) {
        if (!cert.renews_at) return '<span class="text-muted">\u2014</span>';
        // Without its private key a renewal cannot run: only a reissue repairs
        // it (LOST_KEY_TITLE says so in the banner), so no date is promised.
        // Whether the sweep reissues it (auto_reissue_keyless) is a setting
        // this page does not read, so the line says what it needs, not who.
        if (lostItsKey(cert)) return '<span class="text-muted">Needs a reissue: it has no private key</span>';
        var due = cert.needs_renewal && new Date(cert.renews_at) <= new Date();
        if (!due) return '<span>' + escapeHtml(CertMate.formatDateTime(cert.renews_at)) + '</span>';
        var late = isOverdue(cert) || hasExpired(cert);
        var tone = late ? 'text-danger-fg' : 'text-warning-fg';
        return '<span class="' + tone + '">' + RENEWAL_DUE_SINCE + ' ' +
            escapeHtml(CertMate.formatDateTime(cert.renews_at)) + '</span>' +
            // No promise that the sweep renews it: it skips a certificate whose
            // auto-renew is off, every certificate while auto-renew is off
            // globally, and a certificate on disk with no settings entry that
            // it cannot renew on its own; the listing says auto_renew true for
            // that last one. Only an auto-renew that is off is certain, and
            // then the certificate is renewed by hand.
            (!lastRenewalFailure(cert) && cert.auto_renew === false
                ? '<div class="text-xs ' + tone + '">' + (hasExpired(cert) ? 'Expired' : late ? 'Overdue' : 'Due') +
                    ': auto-renew is off for this certificate, so renew it by hand</div>'
                : '');
    }

    // The last renewal of this certificate that failed, as the server keeps it
    // (`last_renewal_attempt`, P37), or null. Kept until a renewal replaces
    // the certificate, so it is there after a reload and for the sweep's own
    // failures, not only for a job this page watched.
    function lastRenewalFailure(cert) {
        var attempt = cert && cert.last_renewal_attempt;
        return attempt && attempt.outcome === 'failed' && cert.external !== true ? attempt : null;
    }

    // The cause a failed job's error names, short enough for a toast: the
    // first non-empty line, without the "Certificate ... failed:" prefix
    // the toast already says (or the lineage path's "Renewal failed:"), kept
    // whole up to 200 characters and cut on a word beyond. A first line that
    // ends on a colon only announces the cause, so the next line is the one
    // shown. Used by the toast and by the detail panel's last failed renewal.
    function failureCause(error) {
        var text = String(error || '').replace(/^\s*(Certificate )?(creation|reissue|renewal|issuance) failed:\s*/i, '');
        var lines = text.split('\n').map(function (line) { return line.trim(); })
            .filter(function (line) { return line; });
        text = lines[0] || '';
        // certbot's "An unexpected error occurred:" names the cause on
        // the next line. CertMate's own "certbot exited ... without
        // reporting an error. The last it printed:" states the cause
        // before its colon: keep that sentence, drop the announcement.
        if (/:$/.test(text)) {
            var stated = text.match(/^(.*[.!?])\s+[^.!?]*:$/);
            if (stated) text = stated[1];
            else if (lines[1]) text = lines[1];
        }
        // The whole line, not its first sentence: a refusal's second
        // sentence is often the remedy ("Use DNS-01 instead.").
        if (text.length > 200) {
            var cut = text.slice(0, 199);
            var space = cut.lastIndexOf(' ');
            text = (space > 0 ? cut.slice(0, space) : cut).replace(/[\s.,;:]+$/, '') + '\u2026';
        }
        text = text.replace(/:$/, '');
        if (text && !/[.!?\u2026]$/.test(text)) text += '.';
        return text || 'The job failed without a message.';
    }

    // A failed validation or a rate limit at production Let's Encrypt says
    // that staging exists and how to use it (UX perception audit, 2026-11-18,
    // P22): what staging helps with is repeating validation attempts without
    // spending production's limits. From `ca_failure` (failure_hints.ca_failure,
    // read from the whole error): "validation" or "rate_limit". Not "account"
    // (staging refuses the same email), "order" (the same policy and CAA),
    // "other", or null (the CA was not reached: no certbot lineage, a
    // certificate that already exists, a DNS provider refusing CertMate's
    // credentials, an unreachable directory). Production is "letsencrypt"
    // without the staging flag: before 2.12.0 Let's Encrypt staging was
    // recorded as "letsencrypt" with it, and still renews from staging. No
    // recorded CA is not known to be production.
    var STAGING_HELPS_WITH = ['validation', 'rate_limit'];

    function stagingWouldHelp(caProvider, staging, caFailure) {
        return STAGING_HELPS_WITH.indexOf(caFailure) !== -1 && caProvider === 'letsencrypt' && staging !== true;
    }

    var STAGING_HINT_SHORT = 'Test with staging first';
    var STAGING_LIMITS = 'Staging certificates are not trusted by browsers, and their rate limits are ' +
        'separate from production\'s.';

    // The how, for what the reader may do. The create form offers a CA only
    // once Settings, CA has an account for it that can issue
    // (CertMate.configuredCAProviders); only an admin adds one, and a viewer
    // requests no certificate. A second certificate for a domain that has one
    // needs a Name, which must be shaped like a domain (an address takes none).
    function stagingHintText(host, isIp) {
        var what = isIp ? 'address' : 'domain';
        if (!roleAtLeast('operator')) {
            return escapeHtml(STAGING_HINT_SHORT + ': an operator can request a certificate for this ' + what +
                ' from Let\'s Encrypt (Staging), once Settings, CA has an account for it. ' +
                STAGING_LIMITS);
        }
        var example = 'staging.' + String(host || '').replace(/^\*\./, '');
        return escapeHtml(STAGING_HINT_SHORT + ': request a certificate for this ' + what + ' with ') +
            '<span class="font-medium">Let\'s Encrypt (Staging)</span> as its Certificate Authority' +
            (isIp ? '. ' : escapeHtml('; if the domain already has a certificate, give the new one a Name of its ' +
                'own, shaped like a domain, such as ' + example + '. ')) +
            (roleAtLeast('admin')
                ? 'If the list does not offer it, add it in ' +
                  '<a href="/settings#ca" class="text-info-fg hover:underline">Settings, CA</a> with Add CA Account. '
                : 'If the list does not offer it, an admin can add it in Settings, CA. ') +
            escapeHtml(STAGING_LIMITS);
    }

    function stagingHintHtml(host, isIp, extraClass) {
        return '<div class="mt-1 text-label break-words ' + (extraClass || '') + '" data-staging-hint>' +
            stagingHintText(host, isIp) + '</div>';
    }

    // The banner's account of the last failed renewal: when, why, what to
    // check, and where the run is recorded.
    function lastRenewalFailureHtml(cert) {
        var failed = lastRenewalFailure(cert);
        if (!failed) return '';
        var when = CertMate.formatDateTime(failed.attempted_at);
        return '<div class="mt-2 text-sm text-danger-fg" data-last-renewal-failed>' +
            '<div class="font-semibold">Last renewal failed' + (when ? ' ' + escapeHtml(when) : '') + '</div>' +
            '<div class="[overflow-wrap:anywhere]" title="' + escapeHtml(failed.error || '') + '">' + escapeHtml(failureCause(failed.error)) + '</div>' +
            (failed.hint ? '<div class="mt-1 text-label break-words">' + escapeHtml(failed.hint) + '</div>' : '') +
            (stagingWouldHelp(cert.ca_provider, cert.staging, failed.ca_failure)
                ? stagingHintHtml(cert.host || cert.domain, !!cert.ip_address) : '') +
            '<a href="/activity" class="text-xs text-info-fg hover:underline">See it in the Activity log</a>' +
            '</div>';
    }

    // The ACME profile it was issued with (#395), and the warning a renewal leaves when the CA
    // no longer offers it and issued its default profile instead.
    function acmeProfileHtml(cert) {
        var html = cert.acme_profile
            ? '<span class="font-mono">' + escapeHtml(cert.acme_profile) + '</span>'
            : '<span class="text-muted">The CA\'s default</span>';
        if (cert.acme_profile_withdrawn_at) {
            html += '<div class="text-xs text-warning-fg">Withdrawn by the CA: renewed with its default on ' +
                escapeHtml(CertMate.formatDate(cert.acme_profile_withdrawn_at)) + '</div>';
        }
        return '<div class="text-right">' + html + '</div>';
    }

    function renewalWindowHtml(info) {
        if (!info) {
            return '<span class="text-muted" title="The renewal sweep has not asked the CA about this certificate yet">Not checked yet</span>';
        }
        var checked = info.checked_at
            ? ' title="Checked ' + escapeHtml(CertMate.formatDateTime(info.checked_at)) + '"'
            : '';
        switch (info.status) {
            case 'window':
                var html = '<span' + checked + '>' +
                    escapeHtml(CertMate.formatDate(info.window_start)) + ' \u2013 ' +
                    escapeHtml(CertMate.formatDate(info.window_end)) + '</span>' +
                    '<div class="text-xs text-muted">Renews at ' +
                    escapeHtml(CertMate.formatDateTime(info.renew_at)) + '</div>';
                // The server keeps only https; checked again here because this
                // string becomes an href.
                if (typeof info.explanation_url === 'string' && /^https:\/\//.test(info.explanation_url)) {
                    html += '<a href="' + escapeHtml(info.explanation_url) + '" target="_blank" rel="noopener noreferrer" ' +
                        'class="text-xs text-info-fg hover:underline">Why the CA set this window</a>';
                }
                return '<div class="text-right">' + html + '</div>';
            case 'unsupported':
                return '<span class="text-muted"' + checked + '>The CA does not publish one</span>';
            case 'unavailable':
                return '<span class="text-warning-fg"' + checked + '>The CA did not answer at the last check</span>';
            case 'no_identifier':
                return '<span class="text-muted"' + checked + '>Cannot be asked: no Authority Key Identifier</span>';
            case 'imported':
                return '<span class="text-muted"' + checked + '>Not asked: imported certificate; renewal CA is not its issuer</span>';
            case 'external':
                return '<span class="text-muted"' + checked + '>Not asked: external certificate, not renewed by CertMate</span>';
            case 'disabled':
                return '<span class="text-muted">Off (ari_enabled is false)</span>';
        }
        return '<span class="text-muted">\u2014</span>';
    }

    // The certificate's public key as the crypto report reads it (#1578):
    // key_algorithm, key_size, key_curve, key_classification, key_detail.
    // Neutral, like the report's Acceptable, so an ordinary RSA or ECDSA estate
    // is not a list of warnings; amber only for a key the report calls weak,
    // with the report's reason on hover. The size is said where the name does
    // not carry it, and an ECDSA curve by its NIST name where it has one.
    var KEY_CURVE_NAMES = {secp256r1: 'P-256', prime256v1: 'P-256', secp384r1: 'P-384', secp521r1: 'P-521'};
    var KEY_SIZE_SAID = {RSA: true, DSA: true};
    // The badge's tone, icon, label and title: CertMate.statusBadge takes
    // them for the detail panel's markup, CertMate.statusBadgeNode for a row.
    function certificateKeyBadgeParts(cert) {
        var algorithm = cert.key_algorithm;
        var label = (!algorithm || algorithm === 'Unknown') ? 'Unknown'
            : cert.key_curve ? algorithm + ' ' + (KEY_CURVE_NAMES[cert.key_curve] || cert.key_curve)
            : (KEY_SIZE_SAID[algorithm] && cert.key_size) ? algorithm + ' ' + cert.key_size
            : algorithm;
        return cert.key_classification === 'weak'
            ? ['warning', 'fa-triangle-exclamation', label, cert.key_detail]
            : ['neutral', 'fa-key', label, 'Public key'];
    }
    function certificateKeyBadge(cert) {
        return CertMate.statusBadge.apply(CertMate, certificateKeyBadgeParts(cert));
    }

    function displayCertificates(certificates) {
        var container = document.getElementById('certificatesList');
        var thead = document.querySelector('#certificatesTable thead');
        // The header and the pager wait, invisible, for the first list (see
        // index.html): they appear in the same frame as the rows they belong to.
        thead.classList.remove('invisible');
        var pager = document.getElementById('certificatePager');
        if (pager) pager.classList.remove('invisible');

        if (!Array.isArray(certificates)) {
            certificates = [];
        }
        visibleCertificates = certificatePageRows(certificates);
        checkVisibleDeployments();

        if (certificates.length === 0) {
            var isFiltered = currentStatusFilter !== 'all' || currentTagFilter || currentSearch;
            thead.style.display = 'none';

            if (isFiltered) {
                container.innerHTML = '<tr data-empty-state><td colspan="7">' +
                    '<div class="px-6 py-12 text-center">' +
                    '<div class="mx-auto max-w-sm border-2 border-dashed border-border rounded-xl p-8">' +
                    '<div class="mx-auto h-16 w-16 flex items-center justify-center bg-surface-2 rounded-full mb-4">' +
                    '<i aria-hidden="true" class="fas fa-search text-gray-400 text-2xl"></i>' +
                    '</div>' +
                    '<h3 class="tracking-[-0.02em] text-lg font-medium text-foreground mb-2">No matching certificates</h3>' +
                    '<p class="text-muted mb-6">Try adjusting your search criteria or filters.</p>' +
                    '<button data-click="clearFilters" class="inline-flex items-center px-4 py-2 border border-border shadow-sm text-sm font-medium rounded-md text-label bg-input hover:bg-gray-50 dark:hover:bg-gray-600">' +
                    '<i aria-hidden="true" class="fas fa-times mr-2"></i>Clear Filters</button>' +
                    '</div>' +
                    '</div>' +
                    '</td></tr>';
            } else {
                container.innerHTML = '<tr data-empty-state><td colspan="7">' +
                    '<div class="px-6 py-8"><div class="mx-auto max-w-lg">' +
                    '<div class="text-center mb-6">' +
                    '<div class="mx-auto h-16 w-16 flex items-center justify-center bg-info-surface rounded-full mb-4"><i aria-hidden="true" class="fas fa-rocket text-blue-500 text-2xl"></i></div>' +
                    '<h3 class="tracking-[-0.02em] text-lg font-medium text-foreground mb-2">Welcome to CertMate</h3>' +
                    '<p class="text-muted">Follow these steps to get started:</p>' +
                    '</div>' +
                    '<ol id="welcomeSteps" class="space-y-3 mb-6 text-sm"></ol>' +
                    '<div class="text-center"><button type="button" data-click="openCreateCertForm" class="btn btn-primary"><i aria-hidden="true" class="fas fa-plus mr-2"></i>Create Certificate</button></div>' +
                    '</div></div>' +
                    '</td></tr>';
                refreshWelcomeSteps();
            }
            renderPendingRows();
            return;
        }

        thead.style.display = '';

        // Action button shorthand. The aria-label is `${title} ${domain}` so
        // screen readers announce both the action and which row it targets:
        // without it, the actions column reads as "Renew, Force renew,
        // Download, API, Auto-renew, Delete" with no domain context,
        // repeated for every row in the table (B1 fix).
        function actionBtn(action, domain, hoverColor, title, icon) {
            return dom('button', {
                type: 'button', 'data-action': action, 'data-domain': domain,
                class: 'inline-flex items-center justify-center p-2 text-gray-500 dark:text-gray-300 hover:text-' + hoverColor + '-600 dark:hover:text-' + hoverColor + '-400 rounded hover:bg-hover',
                title: title, 'aria-label': title + ' ' + domain
            }, dom('i', {class: 'fas ' + icon, 'aria-hidden': 'true'}));
        }

        // The name in the first cell is the row's button: a screen reader
        // walks the list as a table, with the row's actions beside the name
        // and not inside a row that was itself a button (P13). A click
        // anywhere else on the row still opens the certificate, for the
        // mouse: that is the row's data-click, and a control in it wins.
        function nameButton(title) {
            return dom('button', {
                type: 'button', 'data-click': 'openCertRow', 'data-pass': 'el',
                class: 'block max-w-full text-left text-sm font-medium text-foreground break-words md:truncate cm-mono hover:underline',
                title: title, 'aria-label': 'View details for ' + title
            }, title);
        }

        // An IP certificate is read by its address (#1130); the name the
        // API and the files go by, ip-<dashed>, sits under it.
        function ipHint(cert) {
            return cert.ip_address
                ? dom('div', {class: 'mt-1 flex items-center text-xs text-muted min-w-0'}, [
                    dom('span', {class: 'inline-flex items-center px-2 py-0.5 mr-1.5 rounded-full text-xs font-medium bg-blue-500/10 text-info-fg ring-1 ring-inset ring-blue-500/20 shrink-0'}, 'IP'),
                    dom('span', {class: 'truncate cm-mono', title: cert.domain}, cert.domain)
                ])
                : null;
        }

        // The CA the row names: External, the CA (after "Renewal: " for an
        // imported certificate), or nothing when it was not recorded.
        function caLabel(cert) {
            if (cert.external === true) return dom('span', {title: EXTERNAL_TITLE}, 'External');
            var name = caName(cert.ca_provider);
            return name && cert.imported_at ? 'Renewal: ' + name : name;
        }

        function providerCellOrDash(cert) {
            return providerName(cert.dns_provider) ? providerCellNode(cert.dns_provider, providerName(cert.dns_provider)) : '\u2014';
        }

        function missingRow(cert) {
            var title = cert.ip_address || cert.domain;
            var caCell = caLabel(cert) ? dom('span', null, caLabel(cert)) : caNotRecordedNode();
            return dom('tr', {'data-row-domain': cert.domain, class: 'hover:bg-gray-50 dark:hover:bg-gray-700/50 cursor-pointer', 'data-click': 'openCertRow', 'data-pass': 'el'}, [
                dom('td', {class: 'px-6 py-4 md:max-w-0'}, [nameButton(title), ipHint(cert)]),
                dom('td', {class: 'px-4 py-4 whitespace-nowrap'}, CertMate.statusBadgeNode('danger', 'fa-times-circle', 'Not Found')),
                dom('td', {class: 'px-4 py-4 whitespace-nowrap hidden md:table-cell text-sm text-muted'}, '\u2014'),
                dom('td', {class: 'px-4 py-4 whitespace-nowrap hidden lg:table-cell text-sm text-muted'}, providerCellOrDash(cert)),
                dom('td', {class: 'px-4 py-4 whitespace-nowrap hidden lg:table-cell text-sm text-muted'}, caCell),
                dom('td', {class: 'px-4 py-4 whitespace-nowrap hidden lg:table-cell'}, '\u2014'),
                dom('td', {class: 'px-4 py-4 whitespace-nowrap text-right'},
                    dom('div', {class: 'flex items-center justify-end gap-1'},
                        roleAtLeast('admin') ? actionBtn('delete', cert.domain, 'red', 'Remove from list', 'fa-trash-alt') : null))
            ]);
        }

        function certificateRow(cert, i) {
            var external = cert.external === true;
            var caCell = caLabel(cert) ? dom('span', null, caLabel(cert)) : caNotRecordedNode();
            var domainAlias = cert.domain_alias || '';
            var title = cert.ip_address || cert.domain;

            var daysKnown = cert.days_until_expiry !== null && cert.days_until_expiry !== undefined;
            var isExpired = hasExpired(cert);
            var isExpiringSoon = !isExpired && isExpiring(cert);
            var isOverdueRow = isExpiringSoon && isOverdue(cert);
            // The tone and icon of the row's status badge (CertMate.statusBadgeNode).
            var statusTone, statusIcon, statusText, healthClass;
            var keylessRow = lostItsKey(cert);
            if (keylessRow) {
                statusTone = isExpired ? 'danger' : 'warning';
                statusIcon = 'fa-key'; statusText = 'Needs reissue';
                healthClass = isExpired ? 'health-expired' : 'health-warning';
            } else if (isExpired) {
                statusTone = 'danger'; statusIcon = 'fa-times-circle'; statusText = 'Expired'; healthClass = 'health-expired';
            } else if (isOverdueRow) {
                // Overdue is red and Due amber (P25): they shared the amber "Expiring".
                statusTone = 'danger'; statusIcon = 'fa-circle-exclamation'; statusText = 'Overdue'; healthClass = 'health-expired';
            } else if (isExpiringSoon) {
                statusTone = 'warning'; statusIcon = 'fa-exclamation-triangle'; statusText = 'Due'; healthClass = 'health-warning';
            } else {
                statusTone = 'success'; statusIcon = 'fa-check-circle'; statusText = 'Valid'; healthClass = 'health-valid';
            }

            var expiryDate = new Date(cert.expiry_date);
            var expiryStr = CertMate.formatDate(expiryDate);
            // The day counter is the focal value (large, status-coloured); the
            // absolute date drops to a smaller secondary line. Status colour is
            // carried onto the counter itself — green for healthy so the colour
            // encodes the state, not just the expired/expiring alarm cases.
            var daysClass = (isExpired || isOverdueRow) ? 'text-danger-fg' : isExpiringSoon ? 'text-warning-fg' : 'text-success-fg';
            // Why this state, with this many days left (P23): the date the
            // renewal is due and how it sits in the lifetime, on hover.
            var statusTitle = keylessRow ? LOST_KEY_TITLE
                : external ? statusText + ': not renewed by CertMate, replace it before ' + expiryStr + '.'
                : statusReason(cert, statusText);
            // One sentence, one implementation (#938). This used to compute it
            // here from `days_until_expiry`, and the "less than a day ago" case
            // it carried could never fire: a day count is -1 for anything
            // expired within 24 hours, never 0.
            var daysText = CertMate.lifetimePhrase(cert);

            // Inline subtle glyph instead of a rounded blue panel — the
            // rounded panel read like an interactive control to users
            // (issue #100) but it had no handler. The whole row is the
            // affordance for opening the detail panel.
            //
            // Role-aware controls: hide buttons the user would just 403 on.
            // Server still enforces; this is UX-only.
            //
            // Domain alias indicator (#122): when cert.domain_alias is set,
            // render a small "Alias: …" hint under the domain name so users
            // can spot rows that go through the CNAME-delegation flow.
            var rowTags = Array.isArray(cert.tags) ? cert.tags : [];
            var tagHint = rowTags.length
                ? dom('div', {class: 'mt-1 flex flex-wrap gap-1'}, tagChipNodes(rowTags))
                : null;
            var aliasHint = domainAlias
                ? dom('div', {class: 'mt-1 flex items-center text-xs text-info-fg min-w-0'}, [
                    dom('i', {class: 'fas fa-link mr-1 text-blue-500 shrink-0', 'aria-hidden': 'true'}),
                    dom('span', {class: 'truncate', title: domainAlias}, 'DNS-01 Alias: ' + domainAlias)
                ])
                : null;
            // A renewal that failed is said on the certificate's own row, which
            // keeps its expiry and its CA (P38): the cause under the name, the
            // whole error and the hint on hover, a chip beside the status.
            // Below md the cause wraps anywhere: certbot's error carries
            // tokens without spaces (NewConnectionError("HTTPSConnection(...)
            // that break-words would leave whole, widening the column past
            // the screen.
            var renewalFailed = lastRenewalFailure(cert);
            var renewalFailedHint = renewalFailed
                ? dom('div', {class: 'mt-1 flex items-start text-xs text-danger-fg min-w-0', 'data-renewal-failed': true}, [
                    dom('i', {class: 'fas fa-circle-exclamation mr-1 mt-0.5 shrink-0', 'aria-hidden': 'true'}),
                    dom('span', {
                        class: 'min-w-0 [overflow-wrap:anywhere] md:truncate',
                        title: (renewalFailed.error || '') + (renewalFailed.hint ? '\n\n' + renewalFailed.hint : '')
                    }, 'Renewal failed: ' + failureCause(renewalFailed.error))
                ])
                : null;
            // The how is in the detail panel; the row says only that staging is there.
            var stagingHint = renewalFailed &&
                    stagingWouldHelp(cert.ca_provider, cert.staging, renewalFailed.ca_failure)
                ? dom('div', {class: 'mt-1 text-xs text-label', 'data-staging-hint': true}, STAGING_HINT_SHORT +
                    (roleAtLeast('operator') ? ': its details say how' : ': its details say more'))
                : null;
            var renewalFailedChip = renewalFailed
                ? dom('div', {class: 'mt-1'},
                    dom('span', {class: 'inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium bg-red-500/10 text-danger-fg ring-1 ring-inset ring-red-500/20'}, [
                        dom('i', {class: 'fas fa-circle-exclamation mr-1', 'aria-hidden': 'true'}),
                        'Renewal failed'
                    ]))
                : null;
            // R-5 mobile card layout: surface the three desktop-only columns
            // (Expires / Provider / Deployment) as stacked rows inside the
            // Domain cell when below md (768 px). The table semantics are
            // preserved — the dedicated columns still render at md+ via
            // their `hidden md:table-cell` / `hidden lg:table-cell` rules,
            // so we never double-render on tablet+. The border-top on the
            // wrapper gives a visual seam between the domain identity and
            // the meta block, reading as a card on phones without breaking
            // the table on bigger screens.
            var mobileExpiryLine = (daysKnown && cert.expiry_date)
                ? dom('div', {class: 'md:hidden flex items-center text-xs'}, [
                    dom('i', {class: 'fas fa-clock mr-1.5 w-3 shrink-0 text-muted', 'aria-hidden': 'true'}),
                    dom('span', null, [
                        dom('span', {class: 'font-semibold ' + daysClass}, daysText),
                        dom('span', {class: 'text-muted'}, ' · ' + expiryStr)
                    ])
                ])
                : null;
            var mobileProviderLine = providerName(cert.dns_provider)
                ? dom('div', {class: 'flex items-center text-xs text-muted'}, providerCellNode(cert.dns_provider, providerName(cert.dns_provider)))
                : null;
            // Only when known: the meta block is a summary, and a row of
            // em-dashes on a phone is noise. The detail panel is where an
            // unanswered field still gets said out loud.
            var mobileCaLine = caLabel(cert)
                ? dom('div', {class: 'flex items-center text-xs text-muted'}, [
                    dom('i', {class: 'fas fa-shield-alt mr-1.5 w-3 shrink-0', 'aria-hidden': 'true'}),
                    dom('span', null, caLabel(cert))
                ])
                : null;
            var mobileDeploymentLine = dom('div', {class: 'flex items-start text-xs text-muted'}, [
                dom('i', {class: 'fas fa-rocket mr-1.5 mt-0.5 w-3 shrink-0', 'aria-hidden': 'true'}),
                dom('div', {class: 'flex-1 min-w-0'}, deploymentBadgesNode(cert))
            ]);
            var mobileMeta = dom('div', {class: 'lg:hidden mt-2 pt-2 border-t border-gray-100 dark:border-gray-700/50 space-y-1'},
                [mobileExpiryLine, mobileProviderLine, mobileCaLine, mobileDeploymentLine]);
            var lockColor = (isExpired || isOverdueRow) ? 'text-red-400' : (isExpiringSoon || keylessRow) ? 'text-yellow-400' : 'text-green-500';
            // An expired cert is no longer trusted; a closed padlock (the
            // "secure connection" glyph) is a visual paradox there. Show an
            // open padlock for expired so the icon matches the state.
            // A certificate with no key gets a key glyph, not a padlock: it
            // secures nothing until it is reissued.
            var lockIcon = keylessRow ? 'fa-key' : isExpired ? 'fa-lock-open' : 'fa-lock';
            var isOperator = roleAtLeast('operator');
            return dom('tr', {
                'data-row-domain': cert.domain,
                class: healthClass + ' row-enter hover:bg-blue-50/40 dark:hover:bg-blue-900/10 transition-colors duration-150 cursor-pointer',
                style: 'animation-delay:' + (Math.min(i, 10) * 30) + 'ms',
                'data-click': 'openCertRow', 'data-pass': 'el'
            }, [
                dom('td', {class: 'px-6 py-4 md:max-w-0'},
                    dom('div', {class: 'flex items-center min-w-0'}, [
                        dom('i', {class: 'fas ' + lockIcon + ' ' + lockColor + ' mr-2 text-sm shrink-0', 'aria-hidden': 'true'}),
                        dom('div', {class: 'min-w-0'}, [
                            nameButton(title),
                            dom('div', {class: 'mt-1', 'data-key-badge': true}, CertMate.statusBadgeNode.apply(CertMate, certificateKeyBadgeParts(cert))),
                            ipHint(cert),
                            aliasHint,
                            renewalFailedHint,
                            stagingHint,
                            tagHint,
                            mobileMeta
                        ])
                    ])),
                dom('td', {class: 'px-4 py-4 whitespace-nowrap'}, [
                    CertMate.statusBadgeNode(statusTone, statusIcon, statusText, statusTitle),
                    renewalFailedChip
                ]),
                dom('td', {class: 'px-4 py-4 whitespace-nowrap hidden md:table-cell'}, [
                    dom('div', {class: 'text-sm font-semibold ' + daysClass}, daysText),
                    dom('div', {class: 'text-xs text-muted mt-0.5'}, external ? 'Replace by ' + expiryStr : expiryStr)
                ]),
                dom('td', {class: 'px-4 py-4 whitespace-nowrap hidden lg:table-cell text-sm text-muted'}, providerCellOrDash(cert)),
                dom('td', {class: 'px-4 py-4 whitespace-nowrap hidden lg:table-cell text-sm text-muted'}, caCell),
                dom('td', {class: 'px-4 py-4 whitespace-nowrap hidden lg:table-cell'}, deploymentBadgesNode(cert)),
                dom('td', {class: 'px-4 py-4 whitespace-nowrap text-right hidden md:table-cell'},
                    dom('div', {class: 'flex items-center justify-end gap-1'}, [
                        isOperator ? (external ? actionBtn('replace', cert.domain, 'green', 'Replace certificate', 'fa-file-arrow-up') : actionBtn('renew', cert.domain, 'green', 'Renew', 'fa-sync-alt')) : null,
                        actionBtn('download', cert.domain, 'blue', 'Download', 'fa-download'),
                        dom('button', {
                            type: 'button',
                            'data-more-domain': cert.domain,
                            'data-autorenew': cert.auto_renew !== false ? 'true' : 'false',
                            'data-external': external ? '1' : '0',
                            'data-op': isOperator ? '1' : '0',
                            'data-admin': roleAtLeast('admin') ? '1' : '0',
                            class: 'inline-flex items-center justify-center min-w-8 min-h-8 p-2 text-gray-500 dark:text-gray-300 hover:text-gray-700 dark:hover:text-gray-100 rounded hover:bg-hover',
                            title: 'More actions',
                            'aria-label': 'More actions for ' + cert.domain,
                            'aria-haspopup': 'menu',
                            'aria-expanded': 'false'
                        }, dom('i', {class: 'fas fa-ellipsis-vertical', 'aria-hidden': 'true'}))
                    ]))
            ]);
        }

        container.replaceChildren(CertMate.fragment(visibleCertificates.map(function (cert, i) {
            return cert.exists ? certificateRow(cert, i) : missingRow(cert);
        })));

        // A tag on a row filters the list; it must not also open the detail panel.
        container.querySelectorAll('[data-tag-chip]').forEach(function (chip) {
            chip.addEventListener('click', function (event) {
                event.stopPropagation();
                setTagFilter(chip.getAttribute('data-tag-chip'));
            });
        });

        // Attach event listeners for cert action buttons
        container.querySelectorAll('button[data-action]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var domain = btn.dataset.domain;
                switch (btn.dataset.action) {
                    case 'renew': renewCertificate(domain); break;
                    case 'replace': openCertDetail(domain); openReplaceCertificate(domain); break;
                    case 'force-renew': renewCertificate(domain, true); break;
                    case 'download': downloadCertificate(domain); break;
                    case 'curl': copyCurlCommand(domain); break;
                    case 'toggle-auto-renew':
                        toggleAutoRenew(domain, btn.dataset.autoRenew === 'true');
                        break;
                    case 'delete': deleteCertificate(domain); break;
                }
            });
        });

        // "More actions" overflow menu (force-renew, API, auto-renew, delete).
        container.querySelectorAll('button[data-more-domain]').forEach(function (btn) {
            btn.addEventListener('click', function (e) { e.stopPropagation(); openRowMenu(btn); });
        });

        // Re-attach any optimistic Issuing/Failed rows on top: a full rebuild
        // here (loadCertificates or a filter pass) would otherwise drop them.
        renderPendingRows();
    }

    // Row "More actions" overflow menu. Secondary cert actions live here so the
    // row shows only the daily-use Renew + Download inline. Appended to <body>
    // (position:fixed) so the table's overflow-hidden / overflow-x-auto wrappers
    // don't clip it.
    var _rowMenu = null;
    var _rowMenuButton = null;
    // `refocus`: give focus back to the button that opened the menu (Escape,
    // Tab), so a keyboard user stays on the row instead of on the page body.
    function closeRowMenu(refocus) {
        if (!_rowMenu) return;
        _rowMenu.remove();
        _rowMenu = null;
        document.removeEventListener('click', _rowMenuAway, true);
        document.removeEventListener('keydown', _rowMenuKey, true);
        if (_rowMenuButton) {
            _rowMenuButton.setAttribute('aria-expanded', 'false');
            if (refocus === true && _rowMenuButton.isConnected) _rowMenuButton.focus();
        }
        _rowMenuButton = null;
    }
    function _rowMenuAway(e) {
        if (_rowMenu && !_rowMenu.contains(e.target) && !e.target.closest('[data-more-domain]')) closeRowMenu();
    }
    // A role="menu" answers the arrow keys, Home and End (roving focus over its
    // items, wrapping at either end). Escape closes it on its button; Tab closes
    // it on its button too and then moves on from there, as Tab from the button would.
    function _rowMenuKey(e) {
        if (!_rowMenu) return;
        if (e.key === 'Escape') { e.preventDefault(); closeRowMenu(true); return; }
        if (e.key === 'Tab') { closeRowMenu(true); return; }
        var items = Array.prototype.slice.call(_rowMenu.querySelectorAll('[role="menuitem"]'));
        if (!items.length) return;
        var at = items.indexOf(document.activeElement);
        var next = null;
        if (e.key === 'ArrowDown') next = at < 0 ? 0 : (at + 1) % items.length;
        else if (e.key === 'ArrowUp') next = at < 0 ? items.length - 1 : (at - 1 + items.length) % items.length;
        else if (e.key === 'Home') next = 0;
        else if (e.key === 'End') next = items.length - 1;
        if (next === null) return;
        e.preventDefault();
        items[next].focus();
    }
    function _menuItem(icon, label, danger) {
        return dom('button', {
            type: 'button', role: 'menuitem',
            class: 'w-full flex items-center gap-2 px-3 py-2 text-left ' +
                (danger ? 'text-danger-fg hover:bg-red-50 dark:hover:bg-red-900/20' : 'text-foreground hover:bg-hover')
        }, [dom('i', {class: 'fas ' + icon + ' w-4 ' + (danger ? '' : 'text-muted'), 'aria-hidden': 'true'}), label]);
    }
    function openRowMenu(btn) {
        closeRowMenu();
        var domain = btn.getAttribute('data-more-domain');
        var autoOn = btn.getAttribute('data-autorenew') === 'true';
        var isOp = btn.getAttribute('data-op') === '1';
        var isAdmin = btn.getAttribute('data-admin') === '1';
        // Nothing renews an external certificate: no renewal to force and no
        // switch to turn, and its replacement is in their place.
        var external = btn.getAttribute('data-external') === '1';
        var actions = [];
        if (isOp && external) actions.push({ nodes: [_menuItem('fa-file-arrow-up', 'Replace certificate')], fn: function () { openCertDetail(domain); openReplaceCertificate(domain); } });
        if (isOp && !external) actions.push({ nodes: [_menuItem('fa-bolt', 'Force renew')], fn: function () { renewCertificate(domain, true); } });
        actions.push({ nodes: [_menuItem('fa-code', 'Copy API command')], fn: function () { copyCurlCommand(domain); } });
        if (isOp && !external) actions.push({ nodes: [_menuItem(autoOn ? 'fa-toggle-on' : 'fa-toggle-off', autoOn ? 'Disable auto-renew' : 'Enable auto-renew')], fn: function () { toggleAutoRenew(domain, autoOn); } });
        if (isAdmin) actions.push({ nodes: [dom('div', {class: 'my-1 border-t border-border'}), _menuItem('fa-trash-can', 'Delete certificate', true)], fn: function () { deleteCertificate(domain); } });
        if (!actions.length) return;
        var menu = document.createElement('div');
        menu.className = 'fixed w-52 py-1 bg-surface border border-border rounded-lg shadow-xl text-sm';
        menu.style.zIndex = '60';
        menu.setAttribute('role', 'menu');
        menu.replaceChildren(CertMate.fragment(actions.map(function (a) { return a.nodes; })));
        document.body.appendChild(menu);
        var r = btn.getBoundingClientRect();
        var top = r.bottom + 4;
        var left = r.right - menu.offsetWidth;
        if (top + menu.offsetHeight > window.innerHeight - 8) top = Math.max(8, r.top - menu.offsetHeight - 4);
        if (left < 8) left = 8;
        menu.style.top = top + 'px';
        menu.style.left = left + 'px';
        var items = menu.querySelectorAll('button[role="menuitem"]');
        items.forEach(function (b, i) {
            b.addEventListener('click', function () { closeRowMenu(); actions[i].fn(); });
        });
        _rowMenu = menu;
        _rowMenuButton = btn;
        btn.setAttribute('aria-expanded', 'true');
        // The click listener waits a tick so the click that opened the menu does
        // not close it; the keys are the menu's at once.
        document.addEventListener('keydown', _rowMenuKey, true);
        setTimeout(function () {
            if (_rowMenu === menu) document.addEventListener('click', _rowMenuAway, true);
        }, 0);
        if (items[0]) items[0].focus();
    }

    // Whether deploy hooks are on, read from /api/deploy/config: admin only,
    // like the Run button that needs it. Asked once per page, when an admin
    // first opens a certificate. null until it answers, and after a failed
    // request, which leaves the button offered: the run then says what it found.
    var _deployHooksOn = null;
    var _deployHooksAsked = null;
    var DEPLOY_HOOKS_OFF_TITLE = 'Deploy hooks are off: turn them on in Settings → Deploy';
    function loadDeployHooksState() {
        if (!_deployHooksAsked) {
            _deployHooksAsked = fetch('/api/deploy/config', { credentials: 'same-origin' })
                .then(function (r) { return r.ok ? r.json() : null; })
                .then(function (config) { _deployHooksOn = config ? config.enabled === true : null; })
                .catch(function () { _deployHooksOn = null; });
        }
        return _deployHooksAsked;
    }
    function applyDeployHooksState() {
        document.querySelectorAll('#certDetailPanel [data-run-deploy-hooks]').forEach(function (button) {
            var off = _deployHooksOn === false;
            button.disabled = off;
            button.title = off ? DEPLOY_HOOKS_OFF_TITLE : 'Run deploy hooks now';
        });
    }
    // "Run deploy hooks now", not offered while deploy hooks are off: it used to
    // be confirmed with "All enabled hooks will execute" and then run nothing.
    function runDeployHooksButtonHtml(domain) {
        var off = _deployHooksOn === false;
        return '<button type="button" data-run-deploy-hooks' + CertMate.does('click', 'runDeployHooks', [domain]) +
            'title="' + (off ? DEPLOY_HOOKS_OFF_TITLE : 'Run deploy hooks now') + '" aria-label="Run deploy hooks now"' +
            (off ? ' disabled' : '') + ' class="cm-text-btn">' +
            '<i class="fas fa-fw fa-play" aria-hidden="true"></i><span>Run deploy hooks</span></button>';
    }

    // Certificate detail slide-out panel
    // B3: skeleton mirror of the detail panel layout. Shown briefly while
    // the panel slides in, so the user never sees an empty card or the
    // previous cert's contents while the new HTML is rendering. Mirrors
    // the populated structure (status block, expiry box, action list).
    function certDetailSkeletonNode() {
        function bar(size) { return dom('div', {class: 'skeleton ' + size}); }
        function pair(label, value) { return dom('div', {class: 'flex justify-between'}, [bar('h-3 ' + label), bar('h-3 ' + value)]); }
        return dom('div', {class: 'space-y-6 animate-pulse', 'aria-hidden': 'true'}, [
            // Status block
            dom('div', {class: 'space-y-2'}, [bar('h-3 w-16'), bar('h-6 w-32')]),
            // Definition list (Issuer, SANs, Provider, ...)
            dom('div', {class: 'space-y-3'}, [pair('w-20', 'w-36'), pair('w-16', 'w-40'), pair('w-24', 'w-32'), pair('w-20', 'w-28')]),
            // Action buttons stack
            dom('div', {class: 'space-y-2 pt-4'}, [bar('h-9 w-full rounded-md'), bar('h-9 w-full rounded-md'), bar('h-9 w-full rounded-md')])
        ]);
    }

    // Element focused before the detail modal opened, so focus can be
    // restored to the triggering row when it closes.
    var _lastDetailFocus = null;
    // The close fades for 200 ms before it hides the dialog. This is that
    // pending hide, so that opening the dialog again in the meantime can call
    // it off: Escape gives the focus back to the row, and Enter is then enough
    // to reopen while the fade is still running.
    var _detailHideTimer = null;

    // Inline auto-renew toggle for the detail modal (replaces the old text row +
    // separate "Disable Auto-Renew" button). role="switch" for a11y; the click
    // routes through toggleAutoRenew, which confirms, persists, and reloads.
    function autoRenewSwitchHtml(domain, on) {
        return '<button type="button" role="switch" aria-checked="' + (on ? 'true' : 'false') + '" ' +
            'aria-label="Auto-renew" title="' + (on ? 'Auto-renew on — click to disable' : 'Auto-renew off — click to enable') + '" ' +
            CertMate.does('click', 'toggleAutoRenew', [domain, !!on]) +
            'class="relative inline-flex h-6 w-11 items-center rounded-full transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 ' + (on ? 'bg-green-500' : 'bg-gray-300 dark:bg-gray-600') + '">' +
            '<span class="inline-block h-5 w-5 transform rounded-full bg-white shadow transition-transform ' + (on ? 'translate-x-5' : 'translate-x-1') + '"></span>' +
            '</button>';
    }

    // Copy the detail modal's domain (the header value) to the clipboard.
    window.copyDetailDomain = function () {
        var el = document.getElementById('detailDomain');
        if (!el || !navigator.clipboard) return;
        navigator.clipboard.writeText(el.textContent.trim()).then(function () {
            if (CertMate.toast) CertMate.toast('Domain copied to clipboard', 'info');
        });
    };

    // ---- Notes and tags in the detail panel (#1043) -----------------------
    // Read-only for a viewer; an operator gets an Edit control, because the
    // PATCH behind it needs that role. The note is text, not HTML: it goes in
    // through textContent-safe escaping and keeps its line breaks with CSS.
    function labelsSectionNode(cert) {
        var tags = Array.isArray(cert.tags) ? cert.tags : [];
        var notes = cert.notes || '';
        var canEdit = roleAtLeast('operator');
        var body = (tags.length || notes)
            ? [tags.length ? dom('div', {class: 'flex flex-wrap gap-1 mb-2'}, tagChipNodes(tags)) : null,
               notes ? dom('p', {class: 'text-sm text-foreground whitespace-pre-wrap break-words'}, notes) : null]
            : dom('span', {class: 'text-sm text-muted'}, canEdit ? 'Nothing recorded yet.' : 'Nothing recorded.');
        return CertMate.fragment([
            dom('div', {class: 'flex items-center justify-between mb-3'}, [
                dom('h3', {class: 'text-xs font-semibold text-muted uppercase tracking-wider'}, 'Notes & tags'),
                canEdit ? dom('button', {type: 'button', 'data-labels-edit': cert.domain, 'aria-label': 'Edit notes and tags', class: '-my-2 -mr-2 inline-flex items-center justify-center min-w-11 min-h-11 md:min-w-8 md:min-h-8 px-2 rounded-lg text-xs text-info-fg hover:underline'}, 'Edit') : null
            ]),
            body
        ]);
    }
    // The same section as markup, for the detail panel's template.
    function labelsSectionHtml(cert) {
        return htmlOf(labelsSectionNode(cert));
    }

    function wireLabelsSection(domain) {
        var section = document.getElementById('certLabelsSection');
        if (!section) return;
        var edit = section.querySelector('[data-labels-edit]');
        if (edit) edit.addEventListener('click', function () { startEditLabels(domain); });
        section.querySelectorAll('[data-tag-chip]').forEach(function (chip) {
            chip.addEventListener('click', function () {
                closeCertDetail();
                setTagFilter(chip.getAttribute('data-tag-chip'));
            });
        });
    }

    function startEditLabels(domain) {
        var cert = allCertificates.find(function (c) { return c.domain === domain; });
        var section = document.getElementById('certLabelsSection');
        if (!cert || !section) return;
        section.innerHTML = '<h3 class="text-xs font-semibold text-muted uppercase tracking-wider mb-3">Notes &amp; tags</h3>' +
            '<label for="certLabelTags" class="block text-xs font-medium text-muted mb-1">Tags</label>' +
            '<input id="certLabelTags" type="text" maxlength="700" autocomplete="off" class="w-full px-3 py-2 border border-border rounded-md bg-input text-foreground text-sm" ' +
            'placeholder="production, customer-x, load-balancer" value="' + escapeHtml((cert.tags || []).join(', ')) + '">' +
            '<p class="mt-1 text-xs text-muted">Comma-separated. Up to 20 tags of letters, digits, . _ - : / (max 32 characters each).</p>' +
            '<label for="certLabelNotes" class="block text-xs font-medium text-muted mt-3 mb-1">Notes</label>' +
            '<textarea id="certLabelNotes" rows="3" maxlength="2000" class="w-full px-3 py-2 border border-border rounded-md bg-input text-foreground text-sm" ' +
            'placeholder="Where it is installed, which ticket it was issued for, who owns it">' + escapeHtml(cert.notes || '') + '</textarea>' +
            '<div class="mt-3 flex items-center gap-2">' +
            '<button type="button" data-labels-save class="btn btn-primary">Save</button>' +
            '<button type="button" data-labels-cancel class="btn btn-secondary">Cancel</button>' +
            '</div>';
        section.querySelector('[data-labels-save]').addEventListener('click', function () { saveLabels(domain); });
        section.querySelector('[data-labels-cancel]').addEventListener('click', function () {
            section.replaceChildren(labelsSectionNode(cert));
            wireLabelsSection(domain);
        });
        document.getElementById('certLabelTags').focus();
    }

    function saveLabels(domain) {
        var cert = allCertificates.find(function (c) { return c.domain === domain; });
        if (!cert) return;
        var tags = document.getElementById('certLabelTags').value.split(',')
            .map(function (t) { return t.trim(); })
            .filter(function (t) { return t; });
        var notes = document.getElementById('certLabelNotes').value;
        fetch('/api/certificates/' + encodeURIComponent(domain), {
            method: 'PATCH',
            headers: API_HEADERS,
            credentials: 'same-origin',
            body: JSON.stringify({ tags: tags, notes: notes })
        }).then(function (r) {
            return r.json().then(function (body) { return { ok: r.ok, body: body }; });
        }).then(function (res) {
            if (!res.ok) {
                showMessage((res.body && res.body.error) || 'Could not save notes and tags', 'error');
                return;
            }
            cert.tags = res.body.tags || [];
            cert.notes = res.body.notes || null;
            var section = document.getElementById('certLabelsSection');
            if (section) {
                section.replaceChildren(labelsSectionNode(cert));
                wireLabelsSection(domain);
            }
            renderTagFilterBar();
            filterCertificates();
            showMessage('Notes and tags saved', 'success');
        }).catch(function (error) {
            showMessage('Could not save notes and tags: ' + error.message, 'error');
        });
    }

    function openCertDetail(domain) {
        var cert = allCertificates.find(function (c) { return c.domain === domain; });
        if (!cert) return;

        var panel = document.getElementById('certDetailPanel');
        var overlay = document.getElementById('certDetailOverlay');
        var content = document.getElementById('certDetailContent');
        document.getElementById('detailDomain').textContent = cert.domain;
        // Paint skeleton placeholders before the real content lands. Without
        // this, opening cert B right after closing cert A briefly showed A's
        // stale HTML, and on slow devices the panel could slide in over an
        // empty white card. The skeleton matches the populated layout so the
        // transition reads as "loading detail" rather than "broken".
        content.replaceChildren(certDetailSkeletonNode());

        var safeDomain = escapeHtml(cert.domain);
        var providerLabel = providerDisplayName(cert.dns_provider);
        var safeDomainAlias = escapeHtml(cert.domain_alias || '');
        var aliasProviderLabel = providerDisplayName(cert.alias_dns_provider);
        var external = cert.external === true;
        var caDetailLabel = caDisplayName(cert.ca_provider);
        // The account is named when it tells something: not for the one
        // 'default' account of a CA (or a flat, account-less CA config).
        if (caDetailLabel && cert.ca_account_id && !caOnlyDefaultAccount(cert.ca_provider, cert.ca_account_id)) {
            caDetailLabel += ', account ' + escapeHtml(caAccountName(cert.ca_provider, cert.ca_account_id));
        }
        if (caDetailLabel && cert.imported_at) caDetailLabel = 'Renewal: ' + caDetailLabel;
        var sanDomains = Array.isArray(cert.san_domains) ? cert.san_domains : [];
        var sanDomainsHtml = sanDomains.map(function (san) {
            return '<div class="break-all">' + escapeHtml(san) + '</div>';
        }).join('');

        // Provider cells render the brand logo (or monogram) inline next to the
        // name (right-aligned in the detail grid), matching the table column
        // and DNS selector for consistency.
        var providerCell = providerCellHtml(cert.dns_provider, providerLabel, 'justify-end');
        var aliasProviderCell = providerCellHtml(cert.alias_dns_provider, aliasProviderLabel, 'justify-end');

        if (!cert.exists) {
            content.innerHTML = '<div class="text-center py-8"><i aria-hidden="true" class="fas fa-exclamation-triangle text-red-400 text-3xl mb-3"></i>' +
                '<p class="text-muted mb-6">Certificate not found on disk.</p>' +
                (roleAtLeast('admin')
                    ? '<button type="button"' + CertMate.does('click', 'deleteCertificate', [cert.domain]) + 'class="inline-flex items-center px-4 py-2 border border-danger-line shadow-sm text-sm font-medium rounded-md text-danger-fg bg-danger-surface hover:bg-red-100 dark:hover:bg-red-900/40"><i aria-hidden="true" class="fas fa-trash-alt mr-2"></i>Remove from List</button>'
                    : '<p class="text-xs text-muted">Ask an admin to remove this entry.</p>') +
                '</div>';
        } else {
            var daysKnown2 = cert.days_until_expiry !== null && cert.days_until_expiry !== undefined;
            var isExpired = hasExpired(cert);
            var isExpiringSoon = !isExpired && isExpiring(cert);
            var isOverdueDetail = isExpiringSoon && isOverdue(cert);
            var expiryDate = new Date(cert.expiry_date);
            var statusClass, statusText;
            var keylessDetail = lostItsKey(cert);
            // The row chip's words (P25): Overdue in red, Due in amber.
            if (keylessDetail) { statusClass = isExpired ? 'text-danger-fg' : 'text-warning-fg'; statusText = 'Needs reissue'; }
            else if (isExpired) { statusClass = 'text-danger-fg'; statusText = 'Expired'; }
            else if (isOverdueDetail) { statusClass = 'text-danger-fg'; statusText = 'Overdue'; }
            else if (isExpiringSoon) { statusClass = 'text-warning-fg'; statusText = 'Due'; }
            else { statusClass = 'text-success-fg'; statusText = 'Valid'; }
            // When it was issued and how long it lives (P23): what decides
            // whether four days left is Valid or Overdue.
            var issuedAt = cert.not_before ? new Date(cert.not_before) : null;
            // expires_at carries its Z; expiry_date is read as local time.
            var lifeSeconds = issuedAt ? (new Date(cert.expires_at || cert.expiry_date).getTime() - issuedAt.getTime()) / 1000 : NaN;
            var issuedLine = (issuedAt && !isNaN(issuedAt.getTime()) && lifeSeconds > 0)
                ? 'Issued ' + CertMate.formatDate(issuedAt) + ' \u00b7 ' + spanText(lifeSeconds) + ' lifetime'
                : '';
            var ruleLine = renewalReason(cert);
            if (ruleLine) ruleLine = ruleLine.charAt(0).toUpperCase() + ruleLine.slice(1) + '.';

            // One sentence, one implementation (#938). This used to compute it
            // here from `days_until_expiry`, and the "less than a day ago" case
            // it carried could never fire: a day count is -1 for anything
            // expired within 24 hours, never 0.
            var daysText = CertMate.lifetimePhrase(cert);
            var expiryStr = CertMate.formatDate(expiryDate);
            var bannerBg = (isExpired || isOverdueDetail) ? 'bg-danger-surface' : (isExpiringSoon || keylessDetail) ? 'bg-warning-surface' : 'bg-success-surface';
            var bannerIcon = keylessDetail ? 'fa-key' : isExpired ? 'fa-circle-xmark' : isOverdueDetail ? 'fa-circle-exclamation' : isExpiringSoon ? 'fa-triangle-exclamation' : 'fa-circle-check';
            var autoOn = cert.auto_renew !== false;

            // Quick-action button: its icon and its word (`label`, a part of
            // `title`). The word is what a touch browser shows, which never shows
            // a title; title and aria-label keep the full name.
            // `action` and `args` name what the button does (see CertMate.actions).
            function actIcon(action, args, icon, title, label, pass, more) {
                return '<button type="button"' + CertMate.does('click', action, args, pass) + 'title="' + title + '" aria-label="' + title + '" ' +
                    (more || '') + 'class="cm-text-btn">' +
                    '<i class="fas fa-fw ' + icon + '" aria-hidden="true"></i><span>' + label + '</span></button>';
            }
            // Link variant of actIcon (same chrome) for controls that navigate.
            function actLink(href, icon, title, label) {
                return '<a href="' + href + '" title="' + title + '" aria-label="' + title + '" class="cm-text-btn">' +
                    '<i class="fas fa-fw ' + icon + '" aria-hidden="true"></i><span>' + label + '</span></a>';
            }
            // Danger variant: red at rest, for the destructive delete, on a line
            // of its own below the other actions. (deleteCertificate still confirms first.)
            function actIconDanger(action, args, icon, title, label) {
                return '<button type="button"' + CertMate.does('click', action, args) + 'title="' + title + '" aria-label="' + title + '" ' +
                    'class="inline-flex items-center justify-center gap-1.5 h-10 px-3 rounded-lg border border-danger-line text-sm font-medium text-danger-fg whitespace-nowrap hover:bg-red-50 dark:hover:bg-red-900/30 transition">' +
                    '<i class="fas fa-fw ' + icon + '" aria-hidden="true"></i><span>' + label + '</span></button>';
            }
            function detailRow(label, valueHtml) {
                return '<div class="flex items-start justify-between gap-4 py-2.5"><dt class="text-sm text-muted flex-shrink-0">' + label + '</dt>' +
                    '<dd class="text-sm font-medium text-right text-foreground min-w-0">' + valueHtml + '</dd></div>';
            }

            content.innerHTML =
                '<div class="space-y-5">' +
                // Status banner: status word + days + date, integrated and at one
                // weight (the day count and the calendar date are the same datum).
                // A failed renewal is told under the row, across the banner's
                // width: beside the Auto-renew switch, at 390 px, its column
                // was some 90 px wide and the cause ran to twenty lines.
                '<div class="p-4 rounded-lg ' + bannerBg + '">' +
                '<div class="flex items-center gap-3">' +
                '<i aria-hidden="true" class="fas ' + bannerIcon + ' text-2xl ' + statusClass + ' flex-shrink-0"></i>' +
                '<div class="min-w-0 flex-1">' +
                '<div class="text-lg font-semibold ' + statusClass + '">' + statusText + (daysKnown2 ? ' · ' + daysText : '') + '</div>' +
                (cert.expiry_date ? '<div class="text-sm ' + statusClass + ' opacity-80">' + (isExpired ? 'Expired ' : 'Expires ') + expiryStr + '</div>' : '') +
                (issuedLine ? '<div class="text-sm ' + statusClass + ' opacity-80" data-issued-line>' + issuedLine + '</div>' : '') +
                (ruleLine && !isExpired && !keylessDetail ? '<div class="text-xs ' + statusClass + ' mt-1" data-renewal-rule>' + escapeHtml(ruleLine) + '</div>' : '') +
                (keylessDetail ? '<div class="text-sm ' + statusClass + ' mt-1">' + LOST_KEY_TITLE + ' Use Edit &amp; Reissue, or Reissue all on the dashboard.</div>' : '') +
                (external ? '<div class="text-sm ' + statusClass + ' mt-1">Not renewed by CertMate: upload its replacement before it expires.</div>' : '') +
                '</div>' +
                // Auto-Renew moved into the banner's empty right side (point 1).
                // An external certificate has no switch to turn: it says what it is.
                '<div class="flex-shrink-0 flex items-center gap-2">' +
                (external
                    ? '<span data-external-badge class="inline-flex items-center px-2 py-0.5 rounded-full text-xs font-semibold bg-surface-2 text-label ring-1 ring-inset ring-border" title="' + EXTERNAL_TITLE + '">External</span>'
                    : '<span class="text-[11px] font-semibold uppercase tracking-wide ' + statusClass + ' opacity-80">Auto-renew</span>' +
                      (roleAtLeast('operator')
                          ? autoRenewSwitchHtml(cert.domain, autoOn)
                          : '<span class="text-xs font-semibold ' + (autoOn ? 'text-success-fg' : 'text-warning-fg') + '">' + (autoOn ? 'On' : 'Off') + '</span>')) +
                '</div>' +
                '</div>' +
                lastRenewalFailureHtml(cert) +
                '</div>' +
                // Details
                '<dl class="divide-y divide-border">' +
                (cert.ip_address ? detailRow('IP address', '<span class="font-mono break-all">' + escapeHtml(cert.ip_address) + '</span>') : '') +
                // A certificate named apart from the host it is served at (#854).
                (cert.host && cert.host !== cert.domain && !cert.ip_address ? detailRow('Host', '<span class="font-mono break-all">' + escapeHtml(cert.host) + '</span>') : '') +
                detailRow('Public key', certificateKeyBadge(cert)) +
                (providerLabel ? detailRow('DNS Provider', providerCell) : '') +
                // Always rendered, unlike the row above it. The panel is where
                // an operator goes to ask "what is this certificate", and
                // "not recorded" is an answer; silence would read as "public,
                // like everything else".
                (external
                    ? detailRow('Renewal', '<span class="text-muted" title="' + EXTERNAL_TITLE + '">Not by CertMate: replaced by upload</span>') +
                      (cert.replaced_at ? detailRow('Replaced', escapeHtml(CertMate.formatDateTime(cert.replaced_at))) : '')
                    : detailRow('Issuing CA', caDetailLabel || CA_NOT_RECORDED) +
                      detailRow('Renews', renewsAtHtml(cert)) +
                      detailRow('CA renewal window', renewalWindowHtml(cert.renewal_info)) +
                      detailRow('ACME profile', acmeProfileHtml(cert))) +
                (sanDomains.length ? detailRow('SANs', '<div class="text-right">' + sanDomainsHtml + '</div>') : '') +
                (safeDomainAlias ? detailRow('DNS-01 Alias', '<span class="break-all text-info-fg">' + safeDomainAlias + '</span>') : '') +
                (safeDomainAlias && aliasProviderLabel ? detailRow('Alias Provider', aliasProviderCell) : '') +
                '</dl>' +
                // Notes and tags (#1043): what CertMate cannot know by itself.
                '<div id="certLabelsSection" class="pt-4 border-t border-border">' + labelsSectionHtml(cert) + '</div>' +
                // Deployment, then Actions: every control says what it does in a
                // word, so each section takes the panel's width. The chips have a
                // line of their own, so their words changing when a probe answers
                // moves none of the buttons.
                '<div class="grid grid-cols-1 gap-y-4 pt-4 border-t border-border">' +
                '<div>' +
                '<h3 class="text-xs font-semibold text-muted uppercase tracking-wider mb-3">Deployment</h3>' +
                '<div class="flex flex-wrap items-center gap-2 mb-2">' + deploymentBadgesHtml(cert, true) + '</div>' +
                '<div class="flex flex-wrap items-center gap-2">' +
                actIcon('checkDeploymentStatusNow', [cert.domain], 'fa-tower-broadcast', 'Check deployment now', 'Check', 'el') +
                actLink('/settings#deploy', 'fa-rocket', 'View / edit deploy hooks', 'Deploy hooks') +
                (roleAtLeast('admin') ? runDeployHooksButtonHtml(cert.domain) : '') +
                '</div>' +
                (safeDomainAlias ? '<button type="button"' + CertMate.does('click', 'checkDnsAliasForCertificate', [cert.domain]) + 'class="mt-2 w-full inline-flex items-center justify-center px-3 py-1.5 text-xs border border-info-line rounded-lg text-info-fg bg-info-surface hover:bg-blue-100 dark:hover:bg-blue-900/50"><i aria-hidden="true" class="fas fa-search mr-1.5"></i>Check DNS-01 Alias</button>' : '') +
                '<div id="cert_dns_alias_check_result" class="hidden mt-2"></div>' +
                '</div>' +
                '<div>' +
                '<h3 class="text-xs font-semibold text-muted uppercase tracking-wider mb-3">Actions</h3>' +
                '<div class="flex flex-wrap items-center gap-2">' +
                (roleAtLeast('operator') && external
                    ? actIcon('openReplaceCertificate', [cert.domain], 'fa-file-arrow-up', 'Replace certificate', 'Replace')
                    : '') +
                (roleAtLeast('operator') && !external
                    ? actIcon('renewCertificate', [cert.domain], 'fa-sync-alt', 'Renew certificate', 'Renew') +
                      actIcon('renewCertificate', [cert.domain, true], 'fa-bolt', 'Force renew', 'Force renew') +
                      actIcon('startEditReissue', [cert.domain], 'fa-pen', 'Edit & reissue', 'Edit &amp; reissue') +
                      (cert.pending_reissue
                          ? actIcon('discardPendingReissue', [cert.domain], 'fa-clock-rotate-left', 'Discard the changes waiting for the next renewal', 'Discard pending changes')
                          : '')
                    : '') +
                actIcon('downloadCertificate', [cert.domain], 'fa-download', 'Download certificate', 'Download') +
                actIcon('copyCurlCommand', [cert.domain], 'fa-code', 'Show API command', 'API command') +
                '</div>' +
                (cert.pending_reissue
                    ? '<p class="mt-3 text-sm text-warning-fg" data-pending-reissue><i aria-hidden="true" class="fas fa-clock mr-1"></i>' +
                      'Changes are saved and waiting: the next renewal reissues with ' +
                      escapeHtml([cert.host || cert.domain].concat(cert.pending_reissue.san_domains || []).join(', ')) + '.</p>'
                    : '') +
                (roleAtLeast('admin')
                    ? '<div class="mt-4 pt-4 border-t border-border">' +
                      actIconDanger('deleteCertificate', [cert.domain], 'fa-trash-alt', 'Delete certificate', 'Delete') +
                      '</div>'
                    : '') +
                '</div>' +
                '</div>' +
                (external && roleAtLeast('operator') ? replaceSectionHtml(cert) : '') +
                '</div>';
        }

        if (cert.exists) wireLabelsSection(cert.domain);
        if (cert.exists && roleAtLeast('admin')) loadDeployHooksState().then(applyDeployHooksState);
        if (cert.exists && external && roleAtLeast('operator')) replacePicker(content);

        // Reveal the backdrop and modal, then animate the card in (scale +
        // fade) on the next frame so the transition actually plays. Focus moves
        // to the close button and is restored to the triggering row on close.
        _lastDetailFocus = document.activeElement;
        clearTimeout(_detailHideTimer);
        panel.removeAttribute('data-closing');
        overlay.classList.remove('hidden');
        panel.classList.remove('hidden');
        panel.classList.add('flex');
        CertMate.lockScroll();
        var card = document.getElementById('certDetailCard');
        requestAnimationFrame(function () {
            if (card) card.classList.remove('opacity-0', 'scale-95');
        });
        var closeBtn = panel.querySelector('[data-detail-close]');
        if (closeBtn) closeBtn.focus();
    }

    // Draw the open panel again from the list just loaded, when it is the
    // panel of *domain*: a renewal started from it ended, and the panel must
    // not keep saying what it said before (P37). Focus goes back where it
    // was when the panel was first opened, not to a button now replaced.
    function refreshOpenDetail(domain) {
        var panel = document.getElementById('certDetailPanel');
        if (!panel || panel.classList.contains('hidden')) return;
        if (document.getElementById('detailDomain').textContent !== domain) return;
        var focusBefore = _lastDetailFocus;
        openCertDetail(domain);
        _lastDetailFocus = focusBefore;
    }

    function closeCertDetail() {
        var panel = document.getElementById('certDetailPanel');
        if (!panel || panel.classList.contains('hidden')) return;
        CertMate.unlockScroll();
        var overlay = document.getElementById('certDetailOverlay');
        var content = document.getElementById('certDetailContent');
        var card = document.getElementById('certDetailCard');
        if (card) card.classList.add('opacity-0', 'scale-95');
        // Not a focus trap from here on: a Tab during the 200 ms fade pulled
        // focus back into the panel that was going away.
        panel.setAttribute('data-closing', '');
        // One pending hide at a time: a second close inside the fade (Escape,
        // then the backdrop) would otherwise leave a timer nobody remembers.
        clearTimeout(_detailHideTimer);
        _detailHideTimer = setTimeout(function () {
            overlay.classList.add('hidden');
            panel.classList.add('hidden');
            panel.classList.remove('flex');
            // Clear after the close transition so the next open starts from a
            // blank surface — prevents the previous cert's details from
            // flashing visible for a frame when opening cert B right after
            // closing cert A.
            if (content) content.replaceChildren();
        }, 200);
        if (_lastDetailFocus && _lastDetailFocus.focus) _lastDetailFocus.focus();
    }

    // Close detail modal on Escape key — but only when nothing is layered on
    // top of it. A confirm/prompt opened from inside the panel owns the Escape
    // that dismisses it; without this guard the same keypress also tore down
    // the panel underneath, losing the cert the user was looking at.
    document.addEventListener('keydown', function (e) {
        if (e.key !== 'Escape') return;
        if (CertMate.anyDialogOpen && CertMate.anyDialogOpen()) return;
        // The shortcuts overlay owns its Escape (shortcuts.js prevents the
        // default when it closes it); either listener may run first.
        var shortcuts = document.getElementById('shortcutOverlay');
        if (e.defaultPrevented || (shortcuts && !shortcuts.classList.contains('hidden'))) return;
        closeCertDetail();
    });

    // Debug console functions
    function toggleDebugConsole() {
        var el = document.getElementById('debugConsole');
        el.classList.toggle('hidden');
    }

    function clearDebugConsole() {
        document.getElementById('debugOutput').innerHTML = '<div class="text-gray-500">Debug console cleared. Run the "Check all deployments" action to see deployment check logs...</div>';
    }

    function addDebugLog(message, type) {
        type = type || 'info';
        var output = document.getElementById('debugOutput');
        var timestamp = CertMate.formatTime(new Date());
        var colors = {
            info: 'text-green-400',
            warn: 'text-yellow-400',
            error: 'text-red-400',
            success: 'text-blue-400'
        };

        var logEntry = document.createElement('div');
        logEntry.className = (colors[type] || colors.info) + ' mb-1';
        var timeSpan = document.createElement('span');
        timeSpan.className = 'text-gray-500';
        timeSpan.textContent = '[' + timestamp + ']';
        logEntry.appendChild(timeSpan);
        logEntry.appendChild(document.createTextNode(' ' + message));

        output.appendChild(logEntry);
        output.scrollTop = output.scrollHeight;

        // Keep only last 100 entries
        while (output.children.length > 100) {
            output.removeChild(output.firstChild);
        }
    }

    // Cache management functions
    function showCacheStats() {
        var stats = deploymentCache.getStatus();
        var ttlMinutes = Math.round(stats.ttl / 60);
        var ttlHours = Math.round(stats.ttl / 3600);

        var ttlDisplay = stats.ttl + 's';
        if (ttlHours >= 1) {
            ttlDisplay = ttlHours + 'h';
        } else if (ttlMinutes >= 1) {
            ttlDisplay = ttlMinutes + 'm';
        }

        addDebugLog('=== CACHE STATISTICS ===', 'info');
        addDebugLog('Total entries: ' + stats.totalEntries, 'info');
        addDebugLog('TTL: ' + ttlDisplay + ' (' + stats.ttl + ' seconds)', 'info');

        if (stats.entries.length > 0) {
            addDebugLog('Recent entries:', 'info');
            stats.entries.slice(0, 5).forEach(function (entry) {
                addDebugLog('  ' + entry.domain + ': ' + entry.status + ' (' + entry.remaining + 's remaining)', 'info');
            });
            if (stats.entries.length > 5) {
                addDebugLog('  ... and ' + (stats.entries.length - 5) + ' more entries', 'info');
            }
        } else {
            addDebugLog('No cached entries', 'warn');
        }
        addDebugLog('========================', 'info');
    }

    function invalidateAllCache() {
        CertMate.confirm('Clear all cached deployment status data? This will force a fresh check for all certificates.', 'Clear Cache', { danger: false }).then(function (confirmed) {
            if (!confirmed) return;
            deploymentCache.clear();
            addDebugLog('All cache entries cleared by user request', 'warn');
            updateCacheInfo();

            // Ensure allCertificates is an array before checking
            if (Array.isArray(allCertificates) && allCertificates.length > 0) {
                addDebugLog('Re-checking all certificates after cache clear...', 'info');
                setTimeout(function () {
                    var existingCerts = allCertificates.filter(function (cert) { return cert.exists; });
                    existingCerts.forEach(function (cert) { checkDeploymentStatus(cert.domain); });
                }, 1000);
            }
        });
    }

    function updateCacheInfo() {
        var stats = deploymentCache.getStatus();
        var ttlMinutes = Math.round(stats.ttl / 60);
        var infoElement = document.getElementById('debug-cache-info');

        if (infoElement) {
            var ttlDisplay = stats.ttl + 's';
            if (ttlMinutes >= 1) {
                ttlDisplay = ttlMinutes + 'm';
            }
            infoElement.textContent = stats.totalEntries + ' entries, TTL ' + ttlDisplay;
        }
    }

    // Update cache info periodically
    setInterval(updateCacheInfo, 10000);

    // Update deployment statistics with better counting
    function updateDeploymentStats() {
        // Ensure allCertificates is an array
        if (!Array.isArray(allCertificates)) {
            allCertificates = [];
        }

        var deployedCount = allCertificates.filter(function (cert) {
            if (!cert.exists) return false;
            // Read the authoritative backend verdict straight from the cache the
            // badges themselves render from, rather than scraping badge text from
            // the DOM (#324). This mirrors deploymentStatusDisplay's "Deployed"
            // condition for the backend role and avoids depending on a DOM id
            // (the badge renders in up to three places, so an id can't be unique).
            var cached = deploymentCache.get(cert.domain);
            return !!(cached && cached.deployed && cached.certificate_match === true);
        }).length;

        var deploymentCountElement = document.getElementById('deploymentCount');
        if (deploymentCountElement) {
            deploymentCountElement.textContent = deployedCount;
        }

        addDebugLog('Statistics updated: ' + deployedCount + ' certificates actively deployed', 'success');
    }

    // Run deployment-status checks for a list of certs in small batches (3 at a
    // time) so we never open more than that many parallel requests at once
    // (browsers cap ~6 connections/host on HTTP/1.1). Pauses 500ms between
    // batches and calls updateDeploymentStats() once everything settles. Cached
    // certs are still skipped inside checkDeploymentStatus(). Returns a Promise
    // that resolves when all batches are done.
    //
    // options.onProgress(completed, total) — optional, called after each cert
    // settles (resolve OR reject), used by the manual "Check all" button to
    // render live progress.
    function runDeploymentChecks(certs, options) {
        options = options || {};
        var onProgress = options.onProgress;

        if (!Array.isArray(certs) || certs.length === 0) {
            return Promise.resolve();
        }

        var completed = 0;
        var total = certs.length;

        function reportProgress() {
            completed++;
            if (onProgress) {
                onProgress(completed, total);
            }
        }

        // Check certificates in batches to avoid overwhelming the server.
        var batchSize = 3;
        var batches = [];
        for (var i = 0; i < certs.length; i += batchSize) {
            batches.push(certs.slice(i, i + batchSize));
        }

        var batchIndex = 0;
        return new Promise(function (resolve) {
            function processBatch() {
                if (options.shouldContinue && !options.shouldContinue()) {
                    resolve();
                    return;
                }
                if (batchIndex >= batches.length) {
                    updateDeploymentStats();
                    resolve();
                    return;
                }

                var batch = batches[batchIndex];
                var batchPromises = batch.map(function (cert) {
                    return checkDeploymentStatus(cert.domain).then(reportProgress, reportProgress);
                });

                Promise.all(batchPromises).then(function () {
                    batchIndex++;
                    if (batchIndex < batches.length) {
                        setTimeout(processBatch, 500);
                    } else {
                        // last batch settled; recurse once to hit the terminal (stats + resolve) branch
                        processBatch();
                    }
                });
            }

            processBatch();
        });
    }

    // Check deployment status for all certificates (manual "Check all" button)
    function checkAllDeploymentStatuses(button) {
        // The button is passed by the delegated dispatcher (data-pass="el").
        // It used to resolve the trigger from the event, but the single
        // listener lives on `document`, so it resolved to the document and
        // every button.* write was a silent no-op: no spinner, no disable,
        // and the user re-clicked.
        // A sweep already running: a second press does not start another.
        if (button && button.getAttribute('aria-busy') === 'true') return;
        var restoreLabel = button ? CertMate.keepContent(button) : null;
        var originalLabel = button ? button.getAttribute('aria-label') : null;
        var originalTitle = button ? button.getAttribute('title') : null;
        if (button) {
            // Only the icon turns into the spinner: the button keeps its word
            // and its width, so the buttons beside it stay where they are.
            // Marked busy rather than disabled: disabling the focused button
            // dropped focus to the page body for the whole sweep (UX audit P33).
            var busyIcon = button.querySelector('i');
            if (busyIcon) busyIcon.className = 'fas fa-fw fa-spinner fa-spin';
            button.setAttribute('aria-disabled', 'true');
            button.setAttribute('aria-busy', 'true');
        }

        var restoreButton = function () {
            if (button) {
                restoreLabel();
                button.removeAttribute('aria-disabled');
                button.removeAttribute('aria-busy');
                if (originalLabel !== null) button.setAttribute('aria-label', originalLabel);
                if (originalTitle !== null) button.setAttribute('title', originalTitle);
            }
        };

        // Ensure allCertificates is an array
        if (!Array.isArray(allCertificates)) {
            allCertificates = [];
        }

        var certificatesToCheck = allCertificates.filter(function (cert) { return cert.exists; });

        if (certificatesToCheck.length === 0) {
            showMessage('No certificates found to check', 'info');
            restoreButton();
            return;
        }

        runDeploymentChecks(certificatesToCheck, {
            onProgress: function (completed, totalCount) {
                if (!button) return;
                var percentage = Math.round((completed / totalCount) * 100);
                // Progress on the 40x40 icon button: keep the spinner, put the
                // count where it fits (title + aria-label), not inside the button.
                button.setAttribute('aria-label', 'Checking deployments ' + completed + '/' + totalCount + ' (' + percentage + '%)');
                button.title = 'Checking... ' + completed + '/' + totalCount + ' (' + percentage + '%)';
            }
        }).then(function () {
            showMessage('Deployment status updated for ' + certificatesToCheck.length + ' certificates', 'success');
            restoreButton();
        });
    }

    // Check deployment status for a specific domain
    function checkDeploymentStatus(domain, triggerButton, forceRefresh) {
        var restoreButton = function () {
            if (!triggerButton) {
                return;
            }
            triggerButton.disabled = false;
            if (checkContent.has(triggerButton)) {
                checkContent.get(triggerButton)();
                checkContent.delete(triggerButton);
            }
        };

        if (triggerButton) {
            if (triggerButton.hasChildNodes()) checkContent.set(triggerButton, CertMate.keepContent(triggerButton));
            else checkContent.delete(triggerButton);
            triggerButton.disabled = true;
            // The icon turns into the spinner and the word stays: the button
            // keeps its width while the check runs.
            var busyIcon = triggerButton.querySelector('i');
            if (busyIcon) busyIcon.className = 'fas fa-fw fa-spinner fa-spin';
            else triggerButton.innerHTML = '<i aria-hidden="true" class="fas fa-spinner fa-spin mr-2"></i>Checking...';
        }

        var statusElements = Array.prototype.filter.call(
            document.querySelectorAll('[data-deployment-domain]'),
            function (el) {
                return el.getAttribute('data-deployment-domain') === domain;
            }
        );

        if (!statusElements.length) {
            restoreButton();
            return Promise.resolve();
        }

        // Check cache first
        var cachedResult = forceRefresh ? null : deploymentCache.get(domain);
        if (cachedResult) {
            updateDeploymentUI(domain, cachedResult);
            restoreButton();
            return Promise.resolve();
        }

        // Update UI to show checking state
        statusElements.forEach(function (statusElement) {
            setDeploymentChipState(statusElement, 'fa-spinner fa-spin', 'bg-info-surface text-info-fg', 'Checking deployment', 'Checking');
        });

        var deploymentUrl = '/api/certificates/' + encodeURIComponent(domain) + '/deployment-status';
        if (forceRefresh) {
            deploymentUrl += '?refresh=1';
        }

        return fetch(deploymentUrl, {
            method: 'GET',
            headers: API_HEADERS
        }).then(function (response) {
            if (response.ok) {
                return response.json().then(function (result) {
                    if (result && result.reachable === false) {
                        if (!result.protocol || result.protocol === 'https-tls') {
                            return checkDeploymentViaBrowser(result.probe_host || servedHost(domain), result.port).then(function (browserResult) {
                                if (browserResult) {
                                    queueBrowserDeploymentReport(domain, browserResult);
                                    result.browser = browserResult;
                                }
                                deploymentCache.set(domain, result);
                                updateDeploymentUI(domain, result);
                            });
                        }
                        result.browser = null;
                    }

                    deploymentCache.set(domain, result);
                    updateDeploymentUI(domain, result);
                });
            }
            throw new Error('API failed');
        }).catch(function (apiError) {
            // Fallback to browser-based certificate check
            return checkDeploymentViaBrowser(servedHost(domain), null).then(function (result) {
                if (!result) {
                    result = {
                        deployed: false,
                        reachable: false,
                        certificate_match: false,
                        method: 'unavailable',
                        error: 'all_methods_failed',
                        timestamp: new Date().toISOString()
                    };
                }
                if (result.reachable) {
                    queueBrowserDeploymentReport(domain, result);
                }
                // Keep the server-side result as the primary status. The browser
                // probe is supplemental and may be useful for diagnostics, but it
                // should not replace the backend's deployed/reachable verdict.
                deploymentCache.set(domain, {
                    deployed: false,
                    reachable: false,
                    certificate_match: false,
                    method: 'browser-fallback',
                    error: 'backend-unavailable',
                    timestamp: result.timestamp || new Date().toISOString(),
                    browser: result
                });
                updateDeploymentUI(domain, deploymentCache.get(domain));
            });
        }).catch(function () {
            statusElements.forEach(function (statusElement) {
                setDeploymentChipState(statusElement, 'fa-question', 'bg-surface-2 text-muted', 'Deployment check failed', 'Check failed');
            });
        }).finally(function () {
            restoreButton();
        });
    }

    // Where the certificate named `domain` is served: `host` since API
    // contract 2.59 (#854), the address of an IP certificate before it, and
    // the name otherwise.
    function servedHost(domain) {
        var cert = allCertificates.find(function (c) { return c.domain === domain; });
        return (cert && (cert.host || cert.ip_address)) || domain;
    }

    // Browser-based certificate check fallback, at `host`: where the server
    // probed when it answered, where the certificate is served otherwise.
    function checkDeploymentViaBrowser(host, port) {
        var controller = new AbortController();
        var timeoutId = setTimeout(function () { controller.abort(); }, 10000);

        var url = port ? 'https://' + host + ':' + port : 'https://' + host;

        return fetch(url, {
            method: 'HEAD',
            mode: 'no-cors',
            signal: controller.signal
        }).then(function () {
            clearTimeout(timeoutId);
            return {
                deployed: true,
                reachable: true,
                certificate_match: null,
                method: 'browser-fallback',
                timestamp: new Date().toISOString()
            };
        }).catch(function (browserError) {
            clearTimeout(timeoutId);
            if (browserError.name === 'AbortError') {
                return {
                    deployed: false,
                    reachable: false,
                    certificate_match: false,
                    method: 'browser-fallback',
                    error: 'timeout',
                    timestamp: new Date().toISOString()
                };
            }
            // Any other failure is the browser's own answer too: it tried and
            // could not connect. It used to be dropped (null), and the chip
            // said "Not Checked" as if no probe had run.
            return {
                deployed: false,
                reachable: false,
                certificate_match: false,
                method: 'browser-fallback',
                error: 'network',
                timestamp: new Date().toISOString()
            };
        });
    }


    // Update deployment UI based on check result
    function updateDeploymentUI(domain, result) {
        var backendResult = result || null;
        var browserResult = result && result.browser ? result.browser : null;

        ['backend', 'browser'].forEach(function (role) {
            var roleResult = role === 'browser' ? browserResult : backendResult;
            var display = deploymentStatusDisplay(role, roleResult);
            Array.prototype.filter.call(
                document.querySelectorAll('[data-deployment-domain][data-deployment-role="' + role + '"]'),
                function (el) {
                    return el.getAttribute('data-deployment-domain') === domain;
                }
            ).forEach(function (statusElement) {
                // Re-render through the SAME chip helpers the initial paint uses
                // so a completed probe updates the icon + colour in place instead
                // of replacing the chip with stale "Role: Status" text.
                var detail = statusElement.getAttribute('data-deployment-variant') === 'square';
                statusElement.className = detail ? deploymentSquareClass(display) : deploymentChipClass(display);
                statusElement.replaceChildren.apply(statusElement, deploymentChipNodes(display, detail).filter(Boolean));
                var title = display.text;
                if (roleResult && roleResult.method) {
                    title += ' via ' + roleResult.method;
                    if (roleResult.timestamp) {
                        title += ' at ' + roleResult.timestamp;
                    }
                }
                // Keep the diagnostic reason on the post-probe tooltip too, so
                // the explanation survives a live "Check deployment now" (#381).
                if (roleResult && roleResult.mismatch_reason) {
                    title += ' — ' + roleResult.mismatch_reason;
                }
                statusElement.title = title;
                statusElement.setAttribute('aria-label', title);
            });
        });
    }

    // --- Certificates that lost their private key (#966) -------------------
    // Restoring a share-safe backup brings certificates back without a key.
    // Renewal refuses them (REISSUE_REQUIRED), and the list reports them as
    // `reissue_required`. The server paces the reissue (a few per call, two at
    // a time), so the banner says what was queued and what is left rather
    // than promising all of them at once.
    function renderKeylessBanner(certificates) {
        var banner = document.getElementById('keylessBanner');
        if (!banner) return;
        var keyless = certificates.filter(function (cert) { return cert.reissue_required === true; });
        if (keyless.length === 0) {
            banner.classList.add('hidden');
            banner.replaceChildren();
            return;
        }
        var names = keyless.slice(0, 5).map(function (cert) { return escapeHtml(cert.domain); }).join(', ') +
            (keyless.length > 5 ? ' and ' + (keyless.length - 5) + ' more' : '');
        var action = roleAtLeast('operator')
            ? '<button type="button" id="reissueKeylessBtn" data-click="reissueKeyless" class="shrink-0 px-3 py-1 border border-warning-line rounded-md text-xs font-medium hover:bg-amber-100 dark:hover:bg-amber-900/40 disabled:opacity-50">Reissue all</button>'
            : '<span class="shrink-0 text-xs">An operator can reissue them.</span>';
        banner.innerHTML =
            '<div class="flex items-center justify-between gap-4 p-3 rounded-md bg-warning-surface border border-warning-line text-sm text-warning-fg">' +
            '<span><i aria-hidden="true" class="fas fa-key mr-2"></i><strong>' + keyless.length + ' certificate' + (keyless.length === 1 ? '' : 's') +
            ' ha' + (keyless.length === 1 ? 's' : 've') + ' no private key</strong> (' + names + '), ' +
            'as a share-safe backup restores them. They cannot be renewed, only reissued, and a reissue creates a new key that deploy hooks will ship.</span>' +
            action + '</div>';
        banner.classList.remove('hidden');
    }

    // Drops the edit a deferred Edit & Reissue saved for the next renewal.
    function discardPendingReissue(domain) {
        fetch('/api/certificates/' + encodeURIComponent(domain) + '/pending-reissue', {
            method: 'DELETE',
            headers: API_HEADERS,
            credentials: 'same-origin'
        }).then(function (response) {
            return response.json().then(function (body) {
                if (response.ok) showMessage('Pending changes discarded for ' + domain + '.', 'success');
                else showMessage(body.error || ('Could not discard the pending changes (HTTP ' + response.status + ')'), 'error');
            });
        }).catch(function (error) {
            showMessage('Could not discard the pending changes: ' + error.message, 'error');
        }).finally(function () {
            loadCertificates().then(function () { refreshOpenDetail(domain); });
        });
    }

    function reissueKeyless() {
        var btn = document.getElementById('reissueKeylessBtn');
        if (btn) btn.disabled = true;
        fetch('/api/certificates/reissue-keyless', {
            method: 'POST',
            headers: API_HEADERS,
            credentials: 'same-origin',
            body: JSON.stringify({})
        }).then(function (response) {
            return response.json().then(function (body) { return { status: response.status, body: body }; });
        }).then(function (res) {
            var body = res.body || {};
            if (res.status !== 200 && res.status !== 202) {
                showMessage(body.error || body.message || ('Reissue failed (HTTP ' + res.status + ')'), 'error');
                return;
            }
            var queued = (body.queued || []).length;
            var remaining = (body.remaining || []).length;
            var refused = (body.refused || []).length;
            var parts = [queued + ' reissue' + (queued === 1 ? '' : 's') + ' queued'];
            if (remaining) parts.push(remaining + ' still to do: run it again once these finish');
            if (refused) parts.push(refused + ' cannot be reissued from their recorded configuration');
            showMessage(parts.join('; ') + '.', refused ? 'warning' : 'success');
        }).catch(function (error) {
            showMessage('Reissue failed: ' + error.message, 'error');
        }).finally(function () {
            if (btn) btn.disabled = false;
            loadCertificates();
        });
    }

    // One listing at a time per tab (#1463). On an estate of 2,000
    // certificates a listing takes seconds to minutes, and the page asks for
    // one after every action, every SSE event and every click on refresh:
    // overlapping listings each took the full time and, together, every
    // gunicorn thread, so /health stopped answering. A call made while a
    // listing is in flight does not start another; it shares the one listing
    // queued behind it, which starts when the current one ends. Queued rather
    // than reused, because the call usually follows a change (a renewal, a
    // deletion) that the listing already in flight may have read too early.
    var listingInFlight = null;
    var listingQueued = null;

    function loadCertificates() {
        if (listingInFlight) {
            if (!listingQueued) {
                // On either outcome: a listing that failed must not leave
                // the queued one waiting forever.
                var next = function () {
                    listingQueued = null;
                    return loadCertificates();
                };
                listingQueued = listingInFlight.then(next, next);
            }
            return listingQueued;
        }
        listingInFlight = fetchCertificateListing().finally(function () {
            listingInFlight = null;
        });
        return listingInFlight;
    }

    // Load certificates with deployment status
    function fetchCertificateListing() {
        addDebugLog('Loading certificates from API...', 'info');

        return fetch('/api/certificates', {
            headers: API_HEADERS
        }).then(function (response) {
            if (response.status === 401) {
                // The session ended: a logout in another tab, or a restart
                // (sessions are kept in memory). The login page, and back here
                // after, as CertMate.api does. Rendering the failure instead
                // drew "Welcome to CertMate, 0 certificates" (UX audit,
                // 2026-11-17), as if every certificate were gone.
                window.location.href = '/login?next=' +
                    encodeURIComponent(window.location.pathname + window.location.search);
                var signedOut = new Error('HTTP 401: signed out');
                signedOut.signedOut = true;
                throw signedOut;
            }
            if (!response.ok) {
                throw new Error('HTTP ' + response.status + ': ' + response.statusText);
            }
            return response.json();
        }).then(function (certificates) {
            // Check if the response is an error object
            if (certificates && certificates.error) {
                throw new Error('API Error: ' + certificates.error + ' (' + (certificates.code || 'unknown') + ')');
            }

            // Ensure certificates is an array
            if (!Array.isArray(certificates)) {
                addDebugLog('API returned invalid response: ' + JSON.stringify(certificates), 'error');
                throw new Error('Invalid API response: expected array of certificates');
            }

            addDebugLog('Loaded ' + certificates.length + ' certificates successfully', 'success');

            allCertificates = certificates;
            listingLoaded = true;
            updateStats(certificates);
            // The bell counts from this list, as it is drawn (P53): it used to
            // fetch the same list again four seconds after the page loaded.
            if (typeof window._updateNotifBadge === 'function') window._updateNotifBadge(certificates);
            renderTagFilterBar();
            filterCertificates();
            renderKeylessBanner(certificates);

        }).catch(function (error) {
            addDebugLog('Failed to load certificates: ' + error.message, 'error');
            if (error.signedOut) return;

            var forbidden = error.message.indexOf('403') !== -1 || error.message.indexOf('Forbidden') !== -1;
            if (listingLoaded) {
                // Keep the list on screen: an empty one reads as "every
                // certificate is gone", and these are the last ones loaded.
                showMessage(forbidden ? 'Access denied. Please check your permissions.'
                    : 'Could not refresh the certificate list (' + error.message + '). ' +
                      'It shows the last successful load.', 'error');
                return;
            }
            renderListingFailed(error);
            showMessage(forbidden ? 'Access denied. Please check your permissions.'
                : 'Failed to load certificates. Please try again.', 'error');
        });
    }

    // Set by the first listing that succeeds: until then a failure has no list
    // to keep, and says so instead of drawing the first-run welcome.
    var listingLoaded = false;

    function renderListingFailed(error) {
        var container = document.getElementById('certificatesList');
        document.querySelector('#certificatesTable thead').style.display = 'none';
        container.innerHTML = '<tr data-empty-state data-listing-failed><td colspan="7">' +
            '<div class="px-6 py-12 text-center">' +
            '<h3 class="tracking-[-0.02em] text-lg font-medium text-foreground mb-2">The certificate list could not be loaded</h3>' +
            '<p class="text-muted mb-6">' + escapeHtml(error.message) + '</p>' +
            '<button type="button" data-click="loadCertificates" class="inline-flex items-center px-4 py-2 border border-border ' +
            'shadow-sm text-sm font-medium rounded-md text-label bg-input hover:bg-hover">' +
            '<i class="fas fa-arrows-rotate mr-2" aria-hidden="true"></i>Try again</button>' +
            '</div></td></tr>';
    }

    // Listen for cache settings updates from the settings page. The settings
    // page writes to localStorage; the browser `storage` event fires in OTHER
    // tabs than the writer, which is exactly the cross-tab signalling intent
    // here (no polling needed).
    function setupCacheSettingsListener() {
        // Track the last-seen values so we only react to genuine changes.
        var lastUpdate = localStorage.getItem('cache-settings-updated');
        var lastClearSignal = localStorage.getItem('clear-deployment-cache');

        function handleSettingsUpdate(value) {
            if (value && value !== lastUpdate) {
                deploymentCache.loadSettings();
                addDebugLog('Cache settings updated from settings page', 'info');
                lastUpdate = value;
            }
        }

        function handleClearSignal(value) {
            if (value && value !== lastClearSignal) {
                deploymentCache.clear();
                addDebugLog('Deployment cache cleared by admin request', 'warn');
                checkVisibleDeployments();
                lastClearSignal = value;
            }
        }

        // React to writes from other tabs (the settings page).
        window.addEventListener('storage', function (e) {
            if (e.key === 'cache-settings-updated') {
                handleSettingsUpdate(e.newValue);
            } else if (e.key === 'clear-deployment-cache') {
                handleClearSignal(e.newValue);
            }
        });
    }

    // Multi-account support functions
    var providerAccounts = {};
    var accountSelectProvider = '';  // provider the account list was built for
    var caAccounts = {};
    var caAccountSelectProvider = '';
    var configuredCAs = [];
    // Whether /api/web/settings answered, so the CA account picker lists the
    // accounts there are (#1465). Without them a reissue keeps its account.
    var caAccountsLoaded = false;
    var defaultCAProvider = 'letsencrypt';
    var defaultChallengeType = 'dns-01';
    // What the empty dashboard's steps are built from (UX audit P17): read
    // with the settings in loadCAProviders.
    var setupState = { loaded: false, email: '', dnsProvider: '' };
    var defaultCAAccounts = {};
    var globalCAEmail = '';
    var CA_NAMES = {
        letsencrypt: "Let's Encrypt", letsencrypt_staging: "Let's Encrypt (Staging)",
        zerossl: 'ZeroSSL', google: 'Google Trust Services', actalis: 'Actalis',
        digicert: 'DigiCert', sectigo: 'Sectigo', sslcom: 'SSL.com', private_ca: 'Private CA'
    };

    // An account by the name Settings > CA gives it, then its email and, for a
    // private CA, the host of its directory: two accounts on one address stay
    // apart, and the name the operator chose is the one shown.
    function caOnlyDefaultAccount(provider, id) {
        var others = Object.keys(((caAccounts[provider] || {}).accounts) || {}).filter(function (key) {
            return key !== 'default';
        });
        return id === 'default' && others.length === 0;
    }

    function caAccountName(provider, id) {
        var config = caAccounts[provider] || {};
        var account = (config.accounts || {})[id] || (id === 'default' ? config : {});
        return account.name || (id === 'default' ? 'Default account' : id);
    }

    function caAccountLabel(provider, id, config) {
        var accounts = config.accounts || {};
        var account = accounts[id] || (id === 'default' ? config : {});
        var email = account.email ||
            (provider === 'letsencrypt' || provider === 'letsencrypt_staging' ? globalCAEmail : '');
        var details = email ? [email] : [];
        if (provider === 'private_ca' && account.acme_url) {
            try { details.push(new URL(account.acme_url).host); } catch (e) { /* not a URL: no host to show */ }
        }
        var name = account.name || (id === 'default' ? 'Default account' : id);
        return name + (details.length ? ' (' + details.join(', ') + ')' : '');
    }

    // Why the form cannot issue: the global default CA and what its default
    // account lacks, in the words of Settings > CA. '' when that is not why.
    function caNotUsableReason() {
        var config = caAccounts[defaultCAProvider] || {};
        var ids = Object.keys(config.accounts || {});
        var id = defaultCAAccounts[defaultCAProvider] ||
            (ids.indexOf('default') !== -1 ? 'default' : (ids[0] || 'default'));
        var account = (config.accounts || {})[id] || (id === 'default' ? config : {});
        var missing = CertMate.caAccountMissing(defaultCAProvider, account, {email: globalCAEmail});
        if (!missing.length) return '';
        return (CA_NAMES[defaultCAProvider] || defaultCAProvider) + ' needs ' +
            CertMate.caAccountMissingText(missing, 'phrase', 'and') + ': add ' +
            (missing.length === 1 ? 'it' : 'them') + ' in Settings > CA';
    }

    // Whether "Global default" is the option chosen, not a select reading ''
    // because no option matches the certificate's CA, and names a CA that is
    // configured (#1465).
    function globalDefaultChosen() {
        var select = document.getElementById('ca_provider_select');
        var chosen = select.selectedIndex >= 0 ? select.options[select.selectedIndex] : null;
        return !!chosen && chosen.value === '' && !chosen.disabled &&
            configuredCAs.indexOf(defaultCAProvider) !== -1;
    }

    function loadCAProviders() {
        return fetch('/api/web/settings', { headers: API_HEADERS })
            .then(function (response) { if (!response.ok) throw new Error('CA settings unavailable'); return response.json(); })
            .then(function (settings) {
                configuredCAs = CertMate.configuredCAProviders(settings, true);
                caAccounts = settings.ca_providers || {};
                caAccountsLoaded = true;
                defaultCAAccounts = settings.default_ca_accounts || {};
                globalCAEmail = settings.email || '';
                var select = document.getElementById('ca_provider_select');
                var previous = select.value;
                select.replaceChildren();
                var defaultCA = settings.default_ca || 'letsencrypt';
                defaultCAProvider = defaultCA;
                defaultChallengeType = settings.challenge_type || 'dns-01';
                setupState = { loaded: true, email: settings.email || '', dnsProvider: settings.dns_provider || '' };
                if (configuredCAs.indexOf(defaultCA) !== -1) {
                    var config = caAccounts[defaultCA] || {};
                    var ids = Object.keys(config.accounts || {});
                    var id = defaultCAAccounts[defaultCA] ||
                        (ids.indexOf('default') !== -1 ? 'default' : (ids[0] || 'default'));
                    select.add(new Option('Global default: ' + (CA_NAMES[defaultCA] || defaultCA) + ' — ' +
                        caAccountLabel(defaultCA, id, config), ''));
                } else if (configuredCAs.length) {
                    // Shown, never chosen: the default CA cannot issue here.
                    var unusable = new Option('Global default: ' + (CA_NAMES[defaultCA] || defaultCA) +
                        ' (not configured in Settings)', '');
                    unusable.disabled = true;
                    select.add(unusable);
                }
                configuredCAs.forEach(function (id) {
                    select.add(new Option(CA_NAMES[id] || id, id));
                });
                if (!configuredCAs.length) select.add(new Option('Configure a CA in Settings', ''));
                select.value = configuredCAs.indexOf(previous) !== -1 ? previous : '';
                updateCAProviderInfo();
                refreshWelcomeSteps();
            })
            .catch(function () { showMessage('Could not load configured certificate authorities', 'error'); });
    }

    // The empty dashboard's steps, from what setup has actually left to do
    // (UX audit P17). They were fixed text: "Go to Settings and configure
    // your DNS provider", after the wizard had saved one, after it had been
    // finished with HTTP-01, and after Skip, where the email was missing;
    // and the link opened Settings on General. Each step now names its gap
    // and links to the tab where it is closed. No "enable authentication"
    // step: setup turns local login on before this page can be reached.
    function welcomeStepNodes() {
        var steps = [];
        var settingsLink = function (tab, label) {
            return dom('a', {href: '/settings#' + tab, class: 'text-info-fg font-medium hover:underline'}, label);
        };
        if (setupState.loaded) {
            if (!configuredCAs.length) {
                steps.push(setupState.email
                    ? ['Set up your certificate authority in ', settingsLink('ca', 'Settings, CA')]
                    : ['Add the contact email for your certificate authority account, in ',
                        settingsLink('ca', 'Settings, CA')]);
            }
            if (defaultChallengeType === 'dns-01' &&
                    !(setupState.dnsProvider && (providerAccounts[setupState.dnsProvider] || []).length)) {
                var option = setupState.dnsProvider &&
                    document.querySelector('#dns_provider_select option[value="' + CSS.escape(setupState.dnsProvider) + '"]');
                var name = option ? option.textContent.trim() : '';
                steps.push(['Add the credentials of your DNS provider' +
                    (name ? ' (' + name + ')' : '') + ' in ', settingsLink('dns', 'Settings, DNS')]);
            }
        }
        steps.push(['Create your first certificate with the ', dom('strong', null, 'Create Certificate'), ' button below']);
        return steps.map(function (step, i) {
            return dom('li', {class: 'flex items-start'}, [
                dom('span', {class: 'flex-shrink-0 w-6 h-6 flex items-center justify-center bg-primary text-white rounded-full text-xs font-bold mr-3 mt-0.5'}, i + 1),
                dom('span', {class: 'text-label'}, step)
            ]);
        });
    }

    // Settings or DNS accounts read again (after the wizard saved them): the
    // steps on screen follow.
    function refreshWelcomeSteps() {
        var list = document.getElementById('welcomeSteps');
        if (list) list.replaceChildren(CertMate.fragment(welcomeStepNodes()));
    }

    function updateCAAccountSelection() {
        var provider = document.getElementById('ca_provider_select').value || defaultCAProvider;
        var select = document.getElementById('ca_account_id');
        var container = document.getElementById('ca-account-container');
        var previous = provider === caAccountSelectProvider ? select.value : '';
        caAccountSelectProvider = provider;
        select.replaceChildren();
        var config = caAccounts[provider] || {};
        var accounts = config.accounts || {};
        var ids = Object.keys(accounts);
        var defaultId = defaultCAAccounts[provider] ||
            (ids.indexOf('default') !== -1 ? 'default' : (ids[0] || 'default'));
        select.add(new Option('Default for ' + (CA_NAMES[provider] || provider) + ': ' +
            caAccountLabel(provider, defaultId, config), ''));
        Object.keys(config.accounts || {}).forEach(function (id) {
            select.add(new Option(caAccountLabel(provider, id, config) +
                (id === defaultId ? ', default for this CA' : ''), id));
        });
        if (!config.accounts && (config.email || CertMate.caAccountHas(config, 'eab_kid', 'eab_key_id') || config.acme_url)) {
            select.add(new Option(caAccountLabel(provider, 'default', config), 'default'));
        }
        container.classList.toggle('hidden', !configuredCAs.length);
        if (previous) select.value = previous;
    }

    // One request for every provider: /api/dns/accounts answers with a plain
    // list of {provider, account_id, name, ...}, grouped by provider here.
    //
    // The previous version asked seven hardcoded providers one by one and read
    // ``data.accounts`` off a response that has always been a list — so it
    // never found an account, the selector never appeared, and every
    // certificate went to the default account no matter which zone it was
    // for (#563). Providers outside the seven never had a chance at all.
    function loadProviderAccounts() {
        return fetch('/api/dns/accounts', { headers: API_HEADERS })
            .then(function (response) { return response.ok ? response.json() : []; })
            .then(function (data) {
                var list = Array.isArray(data) ? data
                    : (data && Array.isArray(data.accounts) ? data.accounts : []);
                var grouped = {};
                list.forEach(function (account) {
                    if (!account || !account.provider || !account.account_id) return;
                    // Only accounts that can issue are offered (#1469). A fresh
                    // instance carries an empty "default" account per provider;
                    // picking it sent a certificate to a blank credential.
                    if (account.configured === false) return;
                    (grouped[account.provider] = grouped[account.provider] || []).push(account);
                });
                providerAccounts = grouped;
                // The drawer may already be open on a provider: refresh it.
                updateAccountSelection();
                refreshWelcomeSteps();
            })
            .catch(function () { providerAccounts = {}; });
    }

    function updateAccountSelection() {
        var providerSelect = document.getElementById('dns_provider_select');
        var accountContainer = document.getElementById('account-selection-container');
        var accountSelect = document.getElementById('account_select');
        if (!providerSelect || !accountContainer || !accountSelect) return;

        var selectedProvider = providerSelect.value;
        // Only carry a value over when the provider is the same one the list
        // was built for: two providers may share an account_id (Copilot, #574).
        var previous = selectedProvider === accountSelectProvider ? accountSelect.value : '';
        accountSelectProvider = selectedProvider;

        // A single account is the default account: nothing to choose.
        if (selectedProvider && providerAccounts[selectedProvider] && providerAccounts[selectedProvider].length > 1) {
            accountContainer.style.display = 'block';
            accountSelect.innerHTML = '<option value="">Use default account</option>';

            providerAccounts[selectedProvider].forEach(function (account) {
                var option = document.createElement('option');
                option.value = account.account_id;
                option.textContent = account.name || account.account_id;
                accountSelect.appendChild(option);
            });
            // Keep a value set before the list arrived (edit flow, or a fast
            // hand) if it is still one of the options.
            if (previous) accountSelect.value = previous;
        } else {
            accountContainer.style.display = 'none';
            accountSelect.innerHTML = '<option value="">Use default account</option>';
        }
    }

    function updateCAProviderInfo() {
        var caSelect = document.getElementById('ca_provider_select');
        var infoDiv = document.getElementById('ca-provider-info');
        var selectedCA = caSelect.value;

        if (selectedCA) {
            // The glyph's classes and the sentence after it.
            var info;
            switch (selectedCA) {
                case 'letsencrypt':
                    info = ['fas fa-leaf mr-1 text-green-500', ' Free certificates with 90-day validity and automatic renewal'];
                    break;
                case 'letsencrypt_staging':
                    info = ['fas fa-flask mr-1 text-yellow-500', ' Staging environment for testing - certificates are NOT trusted by browsers, but rate limits are generous'];
                    break;
                case 'zerossl':
                    info = ['fas fa-certificate mr-1 text-yellow-500', ' Free certificates with 90-day validity via ZeroSSL (requires EAB)'];
                    break;
                case 'google':
                    info = ['fab fa-google mr-1 text-blue-500', ' Free certificates from Google Trust Services (requires EAB)'];
                    break;
                case 'actalis':
                    info = ['fas fa-certificate mr-1 text-blue-500', ' Free 90-day DV certificates from Actalis, European CA (requires EAB, single domain only)'];
                    break;
                case 'digicert':
                    info = ['fas fa-shield-alt mr-1 text-blue-500', ' Enterprise certificates (requires EAB credentials configured in Settings)'];
                    break;
                case 'sectigo':
                    info = ['fas fa-shield-alt mr-1 text-blue-500', ' Sectigo SCM ACME (requires account directory URL and EAB credentials; prevalidated mode is available for already-authorized names)'];
                    break;
                case 'sslcom':
                    info = ['fas fa-shield-alt mr-1 text-indigo-500', ' Enterprise certificates from SSL.com (requires EAB)'];
                    break;
                case 'private_ca':
                    info = ['fas fa-building mr-1 text-purple-500', ' Internal CA certificates (requires ACME URL configured in Settings)'];
                    break;
                default:
                    // A certificate may still carry a removed/unknown CA in its
                    // metadata (e.g. the discontinued BuyPass). Show a clear note
                    // instead of a blank line.
                    info = ['fas fa-exclamation-triangle mr-1 text-yellow-500', ' This certificate authority is no longer available; reissue with a supported CA'];
                    break;
            }
            infoDiv.replaceChildren(dom('i', {'aria-hidden': 'true', class: info[0]}), info[1]);
            infoDiv.classList.remove('hidden');
        } else if (!configuredCAs.length && caNotUsableReason()) {
            // No CA can issue: say which one needs what, and where to add it.
            var reason = caNotUsableReason();
            var cut = reason.lastIndexOf(': ');
            infoDiv.replaceChildren(
                dom('i', {class: 'fas fa-exclamation-triangle mr-1 text-warning-fg', 'aria-hidden': 'true'}),
                ' ' + reason.slice(0, cut) + ': ',
                dom('a', {href: '/settings#ca', class: 'underline text-primary'}, reason.slice(cut + 2)));
            infoDiv.classList.remove('hidden');
        } else {
            infoDiv.classList.add('hidden');
        }
        toggleDnsProviderVisibility();
        updateCAAccountSelection();
    }

    function toggleDnsProviderVisibility() {
        var select = document.getElementById('challenge_type_select');
        var container = document.getElementById('dns-provider-container');
        if (!container) return;
        var ca = document.getElementById('ca_provider_select');
        var prevalidated = select && select.querySelector('option[value="prevalidated"]');
        if (prevalidated) {
            var allowed = ca && (ca.value || defaultCAProvider) === 'sectigo';
            prevalidated.hidden = !allowed;
            prevalidated.disabled = !allowed;
            if (!allowed && select.value === 'prevalidated') select.value = '';
        }
        // "Use default from settings" ('') is the instance's default: an
        // HTTP-01 default needs no DNS provider either (UX audit P20).
        var challenge = select ? (select.value || defaultChallengeType) : '';
        if (challenge === 'http-01' || challenge === 'prevalidated') {
            container.style.display = 'none';
        } else {
            container.style.display = '';
        }
    }

    function toggleAdvancedOptions() {
        var optionsDiv = document.getElementById('advanced-options');
        var chevron = document.getElementById('advanced-chevron');
        var toggleBtn = document.getElementById('advancedOptionsToggle');

        if (optionsDiv.classList.contains('hidden')) {
            optionsDiv.classList.remove('hidden');
            chevron.classList.add('rotate-180');
            if (toggleBtn) { toggleBtn.setAttribute('aria-expanded', 'true'); }
        } else {
            optionsDiv.classList.add('hidden');
            chevron.classList.remove('rotate-180');
            if (toggleBtn) { toggleBtn.setAttribute('aria-expanded', 'false'); }
        }
    }

    function normalizeDnsName(value) {
        return (value || '').trim().replace(/^\*\./, '').replace(/\.+$/, '');
    }

    function normalizeDnsAliasName(value) {
        return normalizeDnsName(value).replace(/^_acme-challenge\./i, '');
    }

    // Normalize a hostname the way the cert-create form needs it: lowercase,
    // strip protocol / port / path / fragment / trailing dot, but keep the
    // optional `*.` wildcard prefix intact (both the primary and the SAN
    // fields legitimately accept wildcards). This catches the common QW-15
    // paste patterns:
    //   "https://example.com/"       → "example.com"
    //   "Example.COM"                → "example.com"
    //   "example.com:443"            → "example.com"
    //   "example.com."               → "example.com"
    //   "example.com/path?x=1"       → "example.com"
    function normalizeHostname(value) {
        if (!value) return '';
        var v = String(value).trim().toLowerCase();
        v = v.replace(/^[a-z][a-z0-9+.\-]*:\/\//, ''); // strip scheme://
        v = v.replace(/[\/?#].*$/, '');                 // strip path/query/fragment
        v = v.replace(/:\d+$/, '');                     // strip :port
        v = v.replace(/\.+$/, '');                      // strip trailing dots
        return v;
    }

    // An IP-address certificate (#1130): the domain field takes a public IPv4
    // address, and the certificate is then named ip-<address with dashes>.
    // This reads the address out of either form, or returns null; which
    // addresses can be issued for is the server's answer.
    var IPV4_LITERAL = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
    var IP_CERT_NAME = /^ip-(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})$/;

    function ipAddressOf(value) {
        var v = normalizeHostname(value);
        if (IPV4_LITERAL.test(v)) return v;
        var match = IP_CERT_NAME.exec(v);
        var address = match ? match.slice(1).join('.') : '';
        return IPV4_LITERAL.test(address) ? address : null;
    }

    function ipAddressModeOn() {
        var importing = (document.getElementById('importExistingCertificate') || {}).checked;
        return !importing && !!ipAddressOf((document.getElementById('domain') || {}).value);
    }

    // While the domain field holds an address the request has one shape:
    // HTTP-01, the shortlived profile, no other name. The form shows that
    // rather than letting the server refuse the request: the two selects are
    // locked to those values and given back as they were once the field no
    // longer holds an address, and the sections that would add a name or a
    // DNS challenge are hidden, and left out of the request on submit.
    function applyIpAddressMode() {
        var on = ipAddressModeOn();
        document.querySelectorAll('#createCertForm [data-ip-hidden]').forEach(function (section) {
            section.style.display = on ? 'none' : '';
        });
        [['challenge_type_select', 'http-01'], ['cert_acme_profile', 'shortlived']].forEach(function (pair) {
            var select = document.getElementById(pair[0]);
            if (!select) return;
            if (on && select.dataset.ipLocked === undefined) {
                select.dataset.ipLocked = JSON.stringify({ value: select.value, disabled: select.disabled });
                select.value = pair[1];
                select.disabled = true;
            } else if (!on && select.dataset.ipLocked !== undefined) {
                var saved = JSON.parse(select.dataset.ipLocked);
                delete select.dataset.ipLocked;
                select.value = saved.value;
                select.disabled = saved.disabled;
            }
        });
        var note = document.getElementById('ip_address_note');
        if (note) note.classList.toggle('hidden', !on);
        toggleDnsProviderVisibility();
    }

    function parseSanDomainsInput(value) {
        // Accept comma, semicolon, or any whitespace as separators — users
        // routinely paste from spreadsheets, CLI output, or notepads where
        // the delimiter isn't always a comma. A hostname cannot contain
        // whitespace, so splitting on it is safe and covers space-separated
        // lists (`a.example.com b.example.com`), which is how `dig` and most
        // shell one-liners emit them. Each token is normalized via
        // normalizeHostname; duplicates after normalization are dropped.
        if (!value) return [];
        // A Set rather than an object used as a map: the keys here come
        // straight from user input, and writing a user-controlled property
        // name is remote property injection even when the map is
        // prototype-less. A Set has no property surface at all.
        var seen = new Set();
        var out = [];
        String(value).split(/[,;\s]+/).forEach(function (raw) {
            var d = normalizeHostname(raw);
            if (!d || seen.has(d)) return;
            seen.add(d);
            out.push(d);
        });
        return out;
    }

    function addUniqueDomain(domains, domain) {
        if (domain && domains.indexOf(domain) === -1) {
            domains.push(domain);
        }
    }

    // --- SAN chip editor (#725) ------------------------------------------- //
    // The SAN field was one text input holding a comma-separated string. With
    // three names that is awkward; at the ~20 real certificates carry it is
    // unusable — you cannot see what you typed, and changing one in the middle
    // means retyping the lot.
    //
    // #san_domains stays exactly what it was, a field whose `.value` is the
    // comma-joined list, only now hidden. Every existing reader and writer
    // (submit, reissue pre-fill, the two form resets, the DNS-alias listener)
    // keeps working untouched; the chips are a view over that value. Writers
    // go through setSanDomains so the view is told to re-render, because
    // assigning `.value` fires no event.

    function sanDomainsList() {
        var field = document.getElementById('san_domains');
        return field ? parseSanDomainsInput(field.value) : [];
    }

    function setSanDomains(value) {
        // Accepts a list or a raw string; normalizes and de-duplicates both.
        var field = document.getElementById('san_domains');
        if (!field) return;
        var list = Array.isArray(value)
            ? parseSanDomainsInput(value.join(','))
            : parseSanDomainsInput(value);
        field.value = list.join(', ');
        renderSanChips();
        // updateDnsAliasHelp listens for 'input' on this field, and a
        // programmatic assignment does not fire one.
        field.dispatchEvent(new Event('input', { bubbles: true }));
    }

    function renderSanChips() {
        var host = document.getElementById('san_chips');
        if (!host) return;
        var list = sanDomainsList();
        host.textContent = '';
        list.forEach(function (domain) {
            var chip = document.createElement('span');
            chip.className = 'inline-flex items-center gap-1 rounded bg-surface-2 '
                + 'text-foreground text-xs px-2 py-1 max-w-full';

            var label = document.createElement('span');
            label.className = 'truncate';
            // textContent, not innerHTML: a SAN reaches here from a server
            // response on the reissue path as well as from typing.
            label.textContent = domain;
            chip.appendChild(label);

            var remove = document.createElement('button');
            remove.type = 'button';
            remove.className = 'text-muted hover:text-danger leading-none';
            remove.setAttribute('aria-label', 'Remove ' + domain);
            remove.textContent = '×';
            remove.addEventListener('click', function () {
                setSanDomains(sanDomainsList().filter(function (d) {
                    return d !== domain;
                }));
                var entry = document.getElementById('san_entry');
                if (entry) entry.focus();
            });
            chip.appendChild(remove);

            host.appendChild(chip);
        });
    }

    function commitSanEntry() {
        var entry = document.getElementById('san_entry');
        if (!entry || !entry.value.trim()) return false;
        setSanDomains(sanDomainsList().concat(parseSanDomainsInput(entry.value)));
        entry.value = '';
        return true;
    }

    function initCsrPanel() {
        // The panel is collapsed until asked for (#599). Opening it disables
        // the two things a CSR already decides — the SAN editor and the key
        // shape — rather than leaving them enabled for the server to refuse.
        // A refusal after an ACME round trip is a worse way to learn that a
        // CSR and a SAN list cannot both be sent.
        var toggle = document.getElementById('csr_toggle');
        var panel = document.getElementById('csr_panel');
        var textarea = document.getElementById('cert_csr');
        var chevron = document.getElementById('csr_chevron');
        if (!toggle || !panel || !textarea) return;

        function applyMode() {
            var active = !panel.classList.contains('hidden') && textarea.value.trim() !== '';
            ['san_entry', 'cert_key_type', 'cert_key_size', 'cert_elliptic_curve']
                .forEach(function (id) {
                    var el = document.getElementById(id);
                    if (!el) return;
                    el.disabled = active;
                    el.title = active
                        ? 'The CSR decides this: it carries its own names and its own key.'
                        : '';
                });
            var editor = document.getElementById('san_editor');
            if (editor) editor.classList.toggle('opacity-50', active);
        }

        toggle.addEventListener('click', function () {
            var open = panel.classList.toggle('hidden') === false;
            toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
            if (chevron) {
                chevron.classList.toggle('fa-chevron-up', open);
                chevron.classList.toggle('fa-chevron-down', !open);
            }
            if (open) textarea.focus();
            applyMode();
        });
        textarea.addEventListener('input', applyMode);
        applyMode();
    }

    function initSanEditor() {
        var editor = document.getElementById('san_editor');
        var entry = document.getElementById('san_entry');
        if (!editor || !entry) return;

        // Clicking the padding focuses the entry, so the whole box behaves
        // like the single input it replaces.
        editor.addEventListener('click', function (e) {
            if (e.target === editor || e.target.id === 'san_chips') entry.focus();
        });

        entry.addEventListener('keydown', function (e) {
            if (e.key === 'Enter' || e.key === ',' || e.key === ';') {
                // Enter must not submit the create form from this field.
                e.preventDefault();
                commitSanEntry();
            } else if (e.key === 'Backspace' && entry.value === '') {
                var list = sanDomainsList();
                if (list.length) {
                    e.preventDefault();
                    setSanDomains(list.slice(0, -1));
                }
            }
        });

        // Pasting a list is the case this exists for: a widget that took one
        // name at a time would be worse than the old text field at 20 SANs.
        entry.addEventListener('paste', function (e) {
            var text = (e.clipboardData || window.clipboardData).getData('text');
            if (!text) return;
            e.preventDefault();
            setSanDomains(sanDomainsList().concat(parseSanDomainsInput(text)));
        });

        // Leaving the field must not silently discard what was typed.
        entry.addEventListener('blur', commitSanEntry);

        renderSanChips();
        // The keydown/paste handlers above are what make this an editor rather
        // than a plain box. Until they are attached, typing a name and pressing
        // Enter does nothing at all — so publish a readiness flag instead of
        // leaving callers (and tests) to guess from the element being visible.
        editor.dataset.ready = '1';
    }

    function buildRequestedDomains(primaryDomain, sanDomains, wildcardEnabled) {
        var domains = [];
        var primary = normalizeDnsName(primaryDomain);
        addUniqueDomain(domains, primary);

        if (wildcardEnabled && primary) {
            addUniqueDomain(domains, '*.' + primary);
        }

        sanDomains.forEach(function (san) {
            var normalizedSan = normalizeDnsName(san);
            addUniqueDomain(domains, normalizedSan);
        });

        return domains;
    }

    function dnsChallengeName(domain) {
        return '_acme-challenge.' + normalizeDnsName(domain);
    }

    function currentRequestedDomains() {
        var domainField = document.getElementById('domain');
        var sanField = document.getElementById('san_domains');
        var wildcardField = document.getElementById('wildcard-cert');
        return buildRequestedDomains(
            domainField ? domainField.value : '',
            sanField ? parseSanDomainsInput(sanField.value) : [],
            wildcardField ? wildcardField.checked : false
        );
    }

    function updateDnsAliasHelp() {
        var domainField = document.getElementById('domain');
        var aliasField = document.getElementById('dns_alias_domain');
        var help = document.getElementById('dns_alias_help');
        if (!domainField || !aliasField || !help) return;

        var aliasDomain = normalizeDnsAliasName(aliasField.value);
        var requestedDomains = currentRequestedDomains();

        if (requestedDomains.length > 0 && aliasDomain) {
            var target = '_acme-challenge.' + aliasDomain;
            var challengeNames = [];
            requestedDomains.forEach(function (requestedDomain) {
                addUniqueDomain(challengeNames, dnsChallengeName(requestedDomain));
            });

            var rows = challengeNames.map(function (source) {
                return dom('div', {class: 'mt-1'}, [
                    dom('code', {class: 'font-mono bg-gray-100 dark:bg-gray-600 px-1 rounded'}, source),
                    ' \u2192 ',
                    dom('code', {class: 'font-mono bg-gray-100 dark:bg-gray-600 px-1 rounded'}, target)
                ]);
            });
            help.replaceChildren('Create these CNAMEs:', CertMate.fragment(rows));
        } else {
            help.innerHTML = 'Use DNS-01 Alias Mode when <code class="font-mono bg-gray-100 dark:bg-gray-600 px-1 rounded">_acme-challenge.yourdomain.com</code> '
                + 'is CNAMEd to a validation zone you control. Enter the target FQDN (without the <code class="font-mono bg-gray-100 dark:bg-gray-600 px-1 rounded">_acme-challenge.</code> prefix).';
        }
    }

    function renderDnsAliasCheckResult(result, targetId) {
        var target = document.getElementById(targetId);
        if (!target) return;

        var checks = result && Array.isArray(result.checks) ? result.checks : [];
        var ok = result && result.ok;
        var headerClass = ok
            ? 'text-success-fg bg-success-surface border-success-line'
            : 'text-danger-fg bg-danger-surface border-danger-line';
        var icon = ok ? 'fa-check-circle' : 'fa-times-circle';
        var title = ok ? 'All DNS-01 alias CNAMEs are present' : 'DNS-01 alias CNAMEs need attention';

        var rows = checks.map(function (check) {
            var rowClass = check.ok ? 'text-success-fg' : 'text-danger-fg';
            var found = check.found_targets && check.found_targets.length
                ? check.found_targets.join(', ')
                : 'No CNAME found';
            if (check.error) {
                found = check.error;
            }
            return dom('div', {class: 'mt-2 text-xs ' + rowClass}, [
                dom('div', null, [
                    dom('i', {'aria-hidden': 'true', class: 'fas ' + (check.ok ? 'fa-check' : 'fa-times') + ' mr-1'}),
                    dom('code', {class: 'font-mono bg-surface-2 px-1 rounded'}, check.source),
                    aliasCopyButtonNodes(check.source)
                ]),
                dom('div', {class: 'mt-1 ml-5'}, [
                    'Expected: ',
                    dom('code', {class: 'font-mono bg-surface-2 px-1 rounded'}, check.expected_target),
                    aliasCopyButtonNodes(check.expected_target)
                ]),
                dom('div', {class: 'mt-1 ml-5'}, ['Found: ', dom('code', {class: 'font-mono bg-surface-2 px-1 rounded'}, found)])
            ]);
        });

        if (!rows.length) {
            rows = [dom('div', {class: 'mt-2 text-xs text-muted'}, 'No DNS-01 alias records to check.')];
        }

        target.className = 'mt-2 rounded-md border p-3 ' + headerClass;
        target.replaceChildren(
            dom('div', {class: 'text-xs font-semibold'}, [dom('i', {'aria-hidden': 'true', class: 'fas ' + icon + ' mr-1'}), title]),
            CertMate.fragment(rows));
        target.classList.remove('hidden');
    }

    function checkDnsAliasFromForm() {
        var domain = normalizeDnsName(document.getElementById('domain').value);
        var aliasDomain = normalizeDnsAliasName((document.getElementById('dns_alias_domain') || {}).value);
        var requestedDomains = currentRequestedDomains();
        var sanDomains = requestedDomains.slice(1);
        var resultTarget = document.getElementById('dns_alias_check_result');

        if (!domain || !aliasDomain) {
            showMessage('Enter both primary domain and DNS-01 alias domain before checking.', 'error');
            return;
        }

        if (resultTarget) {
            resultTarget.className = 'mt-2 rounded-md border border-info-line bg-info-surface p-3 text-xs text-info-fg';
            resultTarget.innerHTML = '<i aria-hidden="true" class="fas fa-spinner fa-spin mr-1"></i>Checking DNS-01 alias CNAMEs...';
            resultTarget.classList.remove('hidden');
        }

        return fetch('/api/certificates/check-dns-alias', {
            method: 'POST',
            headers: API_HEADERS,
            body: JSON.stringify({
                domain: domain,
                domain_alias: aliasDomain,
                san_domains: sanDomains,
            })
        }).then(function (response) {
            return response.json().then(function (result) {
                if (!response.ok) {
                    throw new Error(result.error || 'DNS-01 alias check failed');
                }
                renderDnsAliasCheckResult(result, 'dns_alias_check_result');
            });
        }).catch(function (error) {
            showMessage(error.message || 'DNS-01 alias check failed', 'error');
            if (resultTarget) {
                resultTarget.classList.add('hidden');
            }
        });
    }

    // CAA advice while the form is filled in. It only ever speaks up when a
    // CAA record would make the chosen CA refuse: an allowed or unknown answer
    // shows nothing, so the form does not nag about a lookup that merely
    // failed. It is advice, never a gate — the submit button does not wait on
    // it and the server does not consult it.
    var caaCheckTimer = null;
    var caaCheckSeq = 0;

    function scheduleCaaCheck() {
        if (caaCheckTimer) { clearTimeout(caaCheckTimer); }
        caaCheckTimer = setTimeout(checkCaaFromForm, 700);
    }

    function hideCaaWarning() {
        var target = document.getElementById('caa_warning');
        if (target) {
            target.classList.add('hidden');
            target.replaceChildren();
        }
    }

    function checkCaaFromForm() {
        var target = document.getElementById('caa_warning');
        if (!target) return;
        var requestedDomains = currentRequestedDomains();
        // CAA is a DNS record: an address has none to check (RFC 8738).
        if (!requestedDomains.length || ipAddressModeOn()) { hideCaaWarning(); return; }
        var caSelect = document.getElementById('ca_provider_select');
        var challengeSelect = document.getElementById('challenge_type_select');
        // A response to an older request must not overwrite a newer one:
        // typing a domain fires several checks, and they can return out of order.
        var seq = ++caaCheckSeq;

        fetch('/api/certificates/check-caa', {
            method: 'POST',
            headers: API_HEADERS,
            body: JSON.stringify({
                domain: requestedDomains[0],
                san_domains: requestedDomains.slice(1),
                ca_provider: caSelect ? caSelect.value : '',
                challenge_type: challengeSelect ? challengeSelect.value : ''
            })
        }).then(function (response) {
            return response.json().then(function (result) {
                if (seq !== caaCheckSeq) return;
                if (!response.ok || !result || result.status !== 'forbidden') {
                    hideCaaWarning();
                    return;
                }
                var rows = (result.domains || []).filter(function (d) {
                    return d.status === 'forbidden';
                }).map(function (d) {
                    return '<li><code class="font-mono">' + escapeHtml(d.domain) + '</code>: '
                        + escapeHtml(d.reason || '') + '</li>';
                }).join('');
                target.className = 'mt-2 rounded-md border border-warning-line bg-warning-surface p-3 text-xs text-warning-fg';
                target.innerHTML = '<div class="font-semibold"><i aria-hidden="true" class="fas fa-triangle-exclamation mr-1"></i>'
                    + 'A CAA record will make this CA refuse</div>'
                    + '<div class="mt-1">' + escapeHtml(result.message || '') + '</div>'
                    + (result.suggested_record
                        ? '<div class="mt-1"><code class="font-mono bg-surface-2 px-1 rounded">'
                            + escapeHtml(result.suggested_record) + '</code>'
                            + aliasCopyButtonHtml(result.suggested_record) + '</div>'
                        : '')
                    + (rows ? '<ul class="mt-1 ml-4 list-disc">' + rows + '</ul>' : '')
                    + '<div class="mt-1 text-muted">CertMate checked from its own resolver; the CA\'s view decides. You can still submit.</div>';
                target.classList.remove('hidden');
            });
        }).catch(function () {
            if (seq === caaCheckSeq) hideCaaWarning();
        });
    }

    function checkDnsAliasForCertificate(domain) {
        var targetId = 'cert_dns_alias_check_result';
        var resultTarget = document.getElementById(targetId);
        if (resultTarget) {
            resultTarget.className = 'mt-3 rounded-md border border-info-line bg-info-surface p-3 text-xs text-info-fg';
            resultTarget.innerHTML = '<i aria-hidden="true" class="fas fa-spinner fa-spin mr-1"></i>Checking DNS-01 alias CNAMEs...';
            resultTarget.classList.remove('hidden');
        }

        return fetch('/api/certificates/' + encodeURIComponent(domain) + '/dns-alias-check', {
            method: 'GET',
            headers: API_HEADERS
        }).then(function (response) {
            return response.json().then(function (result) {
                if (!response.ok) {
                    throw new Error(result.error || 'DNS-01 alias check failed');
                }
                renderDnsAliasCheckResult(result, targetId);
            });
        }).catch(function (error) {
            showMessage(error.message || 'DNS-01 alias check failed', 'error');
            if (resultTarget) {
                resultTarget.classList.add('hidden');
            }
        });
    }

    // Show RSA key-size picker only when the operator chose RSA, ECDSA curve
    // picker only when they chose ECDSA. Leaving "Use global default" hides
    // both — the form then sends no key fields and the backend inherits the
    // configured default.
    function toggleCertKeyOptions() {
        var keyType = document.getElementById('cert_key_type').value;
        var sizeEl = document.getElementById('cert_key_size_container');
        var curveEl = document.getElementById('cert_elliptic_curve_container');
        if (sizeEl) sizeEl.style.display = (keyType === 'rsa') ? '' : 'none';
        if (curveEl) curveEl.style.display = (keyType === 'ecdsa') ? '' : 'none';
    }

    // =============================================
    // Edit & Reissue (#267): reuse the create form in an edit mode that
    // POSTs to /api/certificates/<domain>/reissue instead of /create.
    // Omitted fields keep the issued values server-side; the form is
    // prefilled so what the user sees is what gets submitted.
    // =============================================
    var reissueEditingDomain = null;
    // Read once, when the edit starts: the picker was prefilled from the
    // accounts loaded then, so only then does it show the certificate's.
    var reissueKnowsAccounts = false;

    function startEditReissue(domain) {
        if (isCreatingCert) {
            showMessage('Wait for the current certificate operation to finish before editing.', 'warning');
            return;
        }
        var cert = allCertificates.find(function (c) { return c.domain === domain; });
        if (!cert) {
            showMessage('Certificate data is not loaded yet. Refresh and try again.', 'error');
            return;
        }
        // An edit already waiting for the next renewal is what the form
        // shows: saving again replaces it, and starting from the certificate
        // would drop the names it added.
        // Except a profile the edit left alone (null: keep the certificate's).
        cert = Object.assign({}, cert, cert.pending_reissue,
            (cert.pending_reissue || {}).acme_profile == null ? { acme_profile: cert.acme_profile } : {});
        resetCertificateImport();
        reissueEditingDomain = domain;
        reissueKnowsAccounts = caAccountsLoaded;
        closeCertDetail();
        openCreateCertForm();

        // A certificate named apart from its domain (#1149) shows its host
        // as the domain and its name as the name; an IP certificate keeps
        // its ip-<dashed> name, which the address mode reads.
        var namedApart = !!(cert.host && cert.host !== domain && !ipAddressOf(domain));
        var host = namedApart ? cert.host : domain;
        var domainField = document.getElementById('domain');
        domainField.value = host;
        // The primary domain and the name are the certificate's identity
        // (certbot --cert-name, directory, API path): changing either is a
        // delete+recreate, not an edit.
        domainField.readOnly = true;
        var nameField = document.getElementById('cert_name');
        if (nameField) {
            nameField.value = namedApart ? domain : '';
            nameField.readOnly = true;
        }

        // Reverse-map the wildcard checkbox out of the SAN list — the
        // create submit handler encodes it client-side as '*.'+primary,
        // the host. Compare case-insensitively: DNS names are, and
        // API-created certs can carry mixed-case SANs in metadata.
        var sans = (cert.san_domains || []).slice();
        var wildcardName = ('*.' + host).toLowerCase();
        var wildcardIndex = -1;
        sans.forEach(function (s, i) {
            if (String(s).toLowerCase() === wildcardName) wildcardIndex = i;
        });
        document.getElementById('wildcard-cert').checked = wildcardIndex !== -1;
        if (wildcardIndex !== -1) sans.splice(wildcardIndex, 1);
        setSanDomains(sans);

        if (cert.challenge_type) document.getElementById('challenge_type_select').value = cert.challenge_type;
        if (cert.dns_provider) document.getElementById('dns_provider_select').value = cert.dns_provider;
        if (cert.ca_provider) document.getElementById('ca_provider_select').value = cert.ca_provider;
        var aliasField = document.getElementById('dns_alias_domain');
        if (aliasField) aliasField.value = cert.domain_alias || '';

        // Sync dependent widgets, then the account dropdown (its options
        // are rebuilt by updateAccountSelection).
        toggleDnsProviderVisibility();
        updateCAProviderInfo();
        // '' too: an account left chosen in the create form is not this certificate's.
        document.getElementById('ca_account_id').value = cert.ca_account_id || '';
        var profileField = document.getElementById('cert_acme_profile');
        if (profileField) profileField.value = cert.acme_profile || '';
        updateDnsAliasHelp();
        if (typeof updateAccountSelection === 'function') updateAccountSelection();
        if (cert.account_id) {
            var accountSelect = document.getElementById('account_select');
            if (accountSelect) accountSelect.value = cert.account_id;
        }

        // The wildcard checkbox and alias field live inside the collapsed
        // Advanced Options panel: expand it whenever the prefill put a value
        // there, so what the user sees is what gets submitted.
        var advancedPanel = document.getElementById('advanced-options');
        if (advancedPanel && advancedPanel.classList.contains('hidden') &&
                (wildcardIndex !== -1 || cert.domain_alias || namedApart)) {
            toggleAdvancedOptions();
        }

        applyIpAddressMode();
        setReissueFormMode(true, domain);
        // The key the waiting edit asks for, or none: saving again must not
        // drop a re-key it carried, nor pick up one left in the create form.
        var waiting = cert.pending_reissue || {};
        var keyType = document.getElementById('cert_key_type');
        if (keyType) {
            keyType.value = waiting.key_type || '';
            if (waiting.key_size) document.getElementById('cert_key_size').value = waiting.key_size;
            if (waiting.elliptic_curve) document.getElementById('cert_elliptic_curve').value = waiting.elliptic_curve;
            toggleCertKeyOptions();
        }
    }

    // The second button of the edit form: the same submit, with the edit
    // saved for the next renewal (PUT .../pending-reissue) where each order
    // costs. The handler reads the flag as it starts; it is cleared here, so a
    // submit the browser refused for an invalid field leaves nothing behind.
    var deferNextSubmit = false;

    function saveReissueForLater() {
        deferNextSubmit = true;
        document.getElementById('createCertForm').requestSubmit();
        deferNextSubmit = false;
    }

    function setReissueFormMode(editing, domain) {
        var form = document.getElementById('createCertForm');
        if (!form) return;
        var laterBtn = document.getElementById('reissue-later-btn');
        if (laterBtn) laterBtn.classList.toggle('hidden', !editing);
        var accountsNote = document.getElementById('ca-account-unloaded');
        if (accountsNote) accountsNote.classList.toggle('hidden', !(editing && !reissueKnowsAccounts));
        document.getElementById('certificateImportMode').classList.toggle('hidden', editing);
        var submitBtn = form.querySelector('button[type="submit"]');
        var banner = document.getElementById('reissue-edit-banner');
        // The drawer header must state the actual operation (#382): opened
        // for an existing certificate it edits, it does not create. The
        // create markup is stashed on the node (same pattern as the submit
        // button below) so leaving edit mode restores it exactly.
        var title = document.getElementById('drawerTitle');
        var dialog = document.getElementById('createCertFormContainer');
        if (title) {
            if (editing) {
                if (!createContent.has(title)) createContent.set(title, CertMate.keepContent(title));
                title.innerHTML = '<i aria-hidden="true" class="fas fa-pen mr-2 text-primary"></i>Edit Certificate';
            } else if (createContent.has(title)) {
                createContent.get(title)();
            }
        }
        if (dialog) {
            dialog.setAttribute('aria-label', editing ? 'Edit certificate' : 'New certificate');
        }
        if (editing) {
            if (!banner) {
                banner = document.createElement('div');
                banner.id = 'reissue-edit-banner';
                banner.className = 'mb-4 p-3 rounded-md bg-warning-surface border border-warning-line text-sm text-warning-fg flex items-center justify-between gap-4';
                form.insertBefore(banner, form.firstChild);
            }
            banner.replaceChildren(
                dom('span', null, [
                    dom('i', {'aria-hidden': 'true', class: 'fas fa-pen mr-2'}),
                    'Editing ', dom('strong', null, domain),
                    ': reissue now to replace the certificate in place, or save the changes for the next renewal, which orders nothing from the CA today. The current certificate keeps serving until a reissue succeeds; the key shape is preserved unless explicitly changed.'
                ]),
                dom('button', {type: 'button', 'data-click': 'cancelEditReissue', class: 'shrink-0 px-3 py-1 border border-warning-line rounded-md text-xs font-medium hover:bg-amber-100 dark:hover:bg-amber-900/40'}, 'Cancel edit'));
            if (submitBtn) {
                if (!createContent.has(submitBtn)) createContent.set(submitBtn, CertMate.keepContent(submitBtn));
                submitBtn.innerHTML = '<i aria-hidden="true" class="fas fa-sync-alt mr-2"></i>Reissue Certificate Now';
            }
        } else {
            if (banner) banner.remove();
            if (submitBtn && createContent.has(submitBtn)) {
                createContent.get(submitBtn)();
            }
        }
    }

    function cancelEditReissue() {
        // No-op outside edit mode, so closing the drawer can call this
        // unconditionally (#492) without wiping a create form the user was
        // half-way through filling in.
        if (!reissueEditingDomain) return;
        reissueEditingDomain = null;
        var domainField = document.getElementById('domain');
        domainField.readOnly = false;
        domainField.value = '';
        var nameField = document.getElementById('cert_name');
        if (nameField) {
            nameField.readOnly = false;
            nameField.value = '';
        }
        // Before the fields are reset: leaving the address mode gives the
        // selects back the values they had, which the reset then clears.
        applyIpAddressMode();
        setSanDomains([]);
        document.getElementById('wildcard-cert').checked = false;
        document.getElementById('challenge_type_select').value = '';
        document.getElementById('dns_provider_select').value = '';
        document.getElementById('account_select').value = '';
        document.getElementById('ca_provider_select').value = '';
        document.getElementById('ca_account_id').value = '';
        var profileReset = document.getElementById('cert_acme_profile');
        if (profileReset) profileReset.value = '';
        // The key a waiting edit asked for was put in the form: not the next create's.
        var keyReset = document.getElementById('cert_key_type');
        if (keyReset) { keyReset.value = ''; toggleCertKeyOptions(); }
        var aliasField = document.getElementById('dns_alias_domain');
        if (aliasField) { aliasField.value = ''; }
        updateDnsAliasHelp();
        toggleDnsProviderVisibility();
        setReissueFormMode(false);
    }

    // Replacing an external certificate by upload (#1159): the same three
    // tiles and preview as the import, in the certificate's own panel, and
    // POST /api/certificates/<domain>/replace. Its deploy hooks run as for a
    // renewal.
    function bundleTilesHtml(prefix, attribute) {
        var tiles = [
            ['CertificateFile', 'Certificate', 'fa-certificate', '.pem,.crt,.cer', 'Certificate (PEM, leaf only)'],
            ['ChainFile', 'Chain', 'fa-layer-group', '.pem,.crt,.cer', 'Chain (PEM, intermediate first; root optional)'],
            ['PrivateKeyFile', 'Private key', 'fa-key', '.pem,.key', 'Private key (unencrypted PEM)']
        ];
        return '<div class="grid grid-cols-3 gap-2 sm:gap-3">' + tiles.map(function (tile) {
            var id = prefix + tile[0];
            return '<label for="' + id + '" ' + attribute + ' title="' + tile[4] + '" ' +
                'class="relative h-24 min-w-0 flex flex-col items-center justify-center gap-1 rounded-xl border border-dashed border-border bg-surface-2 p-2 text-center cursor-pointer hover:border-primary focus-within:ring-2 focus-within:ring-primary transition-colors">' +
                '<input id="' + id + '" type="file" accept="' + tile[3] + '" aria-label="' + tile[4] + '" aria-describedby="' + id + 'Name" class="sr-only">' +
                '<i class="fas ' + tile[2] + ' text-xl text-primary" aria-hidden="true"></i>' +
                '<span class="text-sm font-semibold text-label">' + tile[1] + '</span>' +
                '<span id="' + id + 'Name" class="block w-full truncate text-xs text-muted" aria-live="polite">Drop or click</span>' +
                '</label>';
        }).join('') + '</div>';
    }

    function replaceSectionHtml(cert) {
        return '<div id="certReplaceSection" class="hidden space-y-3 pt-4 border-t border-border">' +
            '<h3 class="text-xs font-semibold text-muted uppercase tracking-wider">Replace certificate</h3>' +
            '<p class="text-sm text-muted">Upload the certificate that replaces this one, with its chain and private key. ' +
            'It must name ' + escapeHtml(cert.domain) + '; its other names may change. Deploy hooks run as for a renewal.</p>' +
            bundleTilesHtml('replace', 'data-replace-dropzone') +
            '<div id="replaceCertificatePreview" class="hidden rounded-lg border border-border bg-surface-2 p-3 text-sm" aria-live="polite">' +
            '<p id="replaceCertificatePreviewStatus" class="text-xs text-muted"></p>' +
            '<dl id="replaceCertificatePreviewNames" class="hidden mt-2 space-y-2">' +
            '<div><dt class="font-semibold text-label">Common Name (CN)</dt><dd id="replaceCertificatePreviewCN" class="break-all text-foreground"></dd></div>' +
            '<div><dt class="font-semibold text-label">Subject Alternative Names (SAN)</dt><dd id="replaceCertificatePreviewSAN" class="break-all whitespace-pre-line text-foreground"></dd></div>' +
            '</dl></div>' +
            '<label class="flex items-center gap-2 text-sm text-label">' +
            '<input id="replaceAllowEarlierExpiry" type="checkbox" class="rounded border-border text-primary focus:ring-primary">' +
            'Accept a certificate that expires before this one</label>' +
            '<div class="flex justify-end gap-2">' +
            '<button type="button"' + CertMate.does('click', 'closeReplaceCertificate', []) + 'class="btn btn-secondary">Cancel</button>' +
            '<button type="button" id="replaceCertificateSubmit"' + CertMate.does('click', 'submitReplaceCertificate', [cert.domain]) + 'class="btn btn-primary">Replace certificate</button>' +
            '</div></div>';
    }

    // The control in the detail panel that opened the Replace form: Cancel
    // gives focus back to it rather than to the page body (P14).
    var _replaceOpener = null;

    function openReplaceCertificate(domain) {
        var section = document.getElementById('certReplaceSection');
        if (!section || document.getElementById('detailDomain').textContent !== domain) return;
        var active = document.activeElement;
        var panel = document.getElementById('certDetailPanel');
        _replaceOpener = (active && panel && panel.contains(active) && !section.contains(active)) ? active : null;
        section.classList.remove('hidden');
        if (section.scrollIntoView) section.scrollIntoView({block: 'nearest'});
        var first = document.getElementById('replaceCertificateFile');
        if (first && first.focus) first.focus();
    }

    function closeReplaceCertificate() {
        var section = document.getElementById('certReplaceSection');
        if (!section) return;
        var hadFocus = section.contains(document.activeElement);
        section.classList.add('hidden');
        if (hadFocus) {
            var back = (_replaceOpener && _replaceOpener.isConnected && _replaceOpener.getClientRects().length)
                ? _replaceOpener : document.querySelector('#certDetailPanel [data-detail-close]');
            if (back) back.focus();
        }
        _replaceOpener = null;
    }

    var isReplacingCert = false;
    async function submitReplaceCertificate(domain) {
        if (isReplacingCert) return;
        var fields = bundleFields('replace');
        var allow = document.getElementById('replaceAllowEarlierExpiry');
        var payload = {allow_earlier_expiry: allow.checked};
        var controls = document.getElementById('certReplaceSection').querySelectorAll('input, button');
        var disabled = Array.from(controls, function (control) { return control.disabled; });
        var replaced = false;
        var earlier = false;
        isReplacingCert = true;
        try {
            var files = Object.keys(fields).map(function (key) {
                var input = document.getElementById(fields[key]);
                var file = input.files && input.files[0];
                if (!file || !file.size || file.size > 64 * 1024) {
                    throw new Error('Select all three PEM files (each non-empty and at most 64 KiB).');
                }
                return file;
            });
            controls.forEach(function (control) { control.disabled = true; });
            var contents = await Promise.all(files.map(function (file) { return file.text(); }));
            Object.keys(fields).forEach(function (key, i) { payload[key] = contents[i]; });
            var response = await fetch('/api/certificates/' + encodeURIComponent(domain) + '/replace', {
                method: 'POST', headers: API_HEADERS, body: JSON.stringify(payload)
            });
            var result = await response.json();
            if (!response.ok) {
                // The API names its field; here the same choice is a box.
                if (result.code === 'REPLACEMENT_EXPIRES_EARLIER') {
                    earlier = true;
                    throw new Error('The uploaded certificate expires before the one in place. ' +
                        'Tick "Accept a certificate that expires before this one" to replace it anyway.');
                }
                throw new Error(result.error || 'Certificate replacement failed');
            }
            replaced = true;
            showMessage('Certificate replaced for ' + result.domain + '. Deploy hooks run as for a renewal.', 'success');
            if (result.storage_warning) showMessage(result.storage_warning, 'warning');
        } catch (error) {
            showMessage(error.message || 'Certificate replacement failed', 'error');
        } finally {
            // Do not keep key PEMs in error context, logs or browser storage.
            delete payload.private_key;
            controls.forEach(function (control, i) { control.disabled = disabled[i]; });
            isReplacingCert = false;
            if (earlier && allow.focus) allow.focus();
            if (replaced) {
                closeCertDetail();
                loadCertificates();
            }
        }
    }

    // Create certificate
    var isCreatingCert = false;
    // The three file tiles and the identity preview, for the import form and
    // for the replacement of an external certificate (#1159): the same files,
    // the same checks before anything is sent. `prefix` names the elements
    // (`<prefix>CertificateFile`, `<prefix>CertificatePreview`, ...), `verb`
    // ends the sentence that says the bundle is ready.
    function bundleFields(prefix) {
        return {certificate: prefix + 'CertificateFile', chain: prefix + 'ChainFile',
                private_key: prefix + 'PrivateKeyFile'};
    }

    function bundlePicker(prefix, zones, verb, isExternal) {
        var version = 0;
        var fields = bundleFields(prefix);
        function setStates(valid) {
            zones.forEach(function (zone) {
                var input = zone.querySelector('input');
                var selected = !!(input.files && input.files[0]);
                zone.dataset.state = selected ? (valid ? 'valid' : 'selected') : 'empty';
                zone.classList.toggle('bg-surface-2', !selected);
                zone.classList.toggle('border-border', !selected);
                zone.classList.toggle('bg-warning-surface', selected && !valid);
                zone.classList.toggle('border-warning-line', selected && !valid);
                zone.classList.toggle('bg-success-surface', selected && valid);
                zone.classList.toggle('border-success-line', selected && valid);
            });
        }

        async function preview() {
            var current = ++version;
            var keys = Object.keys(fields);
            var files = keys.map(function (key) {
                var input = document.getElementById(fields[key]);
                return input.files && input.files[0];
            });
            var file = files[0];
            var complete = files.every(Boolean);
            var payload = {};
            setStates(false);
            var box = document.getElementById(prefix + 'CertificatePreview');
            var status = document.getElementById(prefix + 'CertificatePreviewStatus');
            var names = document.getElementById(prefix + 'CertificatePreviewNames');
            var cn = document.getElementById(prefix + 'CertificatePreviewCN');
            var san = document.getElementById(prefix + 'CertificatePreviewSAN');
            box.classList.toggle('hidden', !files.some(Boolean));
            names.classList.add('hidden');
            cn.textContent = '';
            san.textContent = '';
            if (!file) { status.textContent = 'Select the certificate to preview its identity.'; return; }
            status.textContent = complete ? 'Checking certificate, chain and private key…' : 'Reading certificate…';
            try {
                var selectedFiles = complete ? files : [file];
                if (selectedFiles.some(function (item) { return !item.size || item.size > 64 * 1024; })) {
                    throw new Error('Select non-empty PEM files (each at most 64 KiB).');
                }
                var contents = await Promise.all(selectedFiles.map(function (item) { return item.text(); }));
                if (current !== version) return;
                selectedFiles.forEach(function (item, index) { payload[keys[index]] = contents[index]; });
                // An external bundle is checked as its import checks it (#1538).
                if (isExternal()) payload.external = true;
                var response = await fetch('/api/web/certificates/import/preview', {
                    method: 'POST', headers: API_HEADERS, body: JSON.stringify(payload)
                });
                var result = await response.json();
                if (current !== version) return;
                if (!response.ok) throw new Error(result.error || 'Could not read certificate');
                cn.textContent = result.common_names.join('\n') || 'Not present';
                san.textContent = result.sans.join('\n') || 'Not present';
                names.classList.remove('hidden');
                var valid = complete && result.validated === true;
                setStates(valid);
                status.textContent = valid ? 'Certificate, chain and private key match. Ready to ' + verb + '.' :
                    'File selected. Select all three files to check that they match.';
            } catch (error) {
                if (current === version) status.textContent = error.message || 'Could not read certificate';
            } finally {
                delete payload.private_key;
            }
        }

        function updateName(input) {
            var file = input.files && input.files[0];
            var name = document.getElementById(input.id + 'Name');
            name.textContent = file ? file.name : 'Drop or click';
            name.title = file ? file.name : '';
            preview();
        }

        zones.forEach(function (zone) {
            var input = zone.querySelector('input');
            input.addEventListener('change', function () { updateName(input); });
            zone.addEventListener('dragover', function (event) {
                event.preventDefault();
                if (!input.disabled) zone.classList.add('border-primary');
            });
            zone.addEventListener('dragleave', function (event) {
                if (!zone.contains(event.relatedTarget)) zone.classList.remove('border-primary');
            });
            zone.addEventListener('drop', function (event) {
                event.preventDefault();
                zone.classList.remove('border-primary');
                if (input.disabled) return;
                var files = event.dataTransfer.files;
                if (files.length !== 1 || !files[0].size || files[0].size > 64 * 1024) {
                    showMessage('Drop one non-empty PEM file per tile (at most 64 KiB).', 'error');
                    return;
                }
                input.files = files;
                updateName(input);
            });
        });
        return {fields: fields, updateName: updateName, preview: preview};
    }

    // A replacement is always of an external certificate, so its preview is
    // always asked as one (#1538).
    function replacePicker(content) {
        return bundlePicker('replace', content.querySelectorAll('[data-replace-dropzone]'), 'replace',
            function () { return true; });
    }

    var importFileFields = bundleFields('import');
    var importPicker = bundlePicker('import', document.querySelectorAll('[data-import-dropzone]'), 'import', function () {
        return document.getElementById('importRenewalExternal').checked;
    });

    // Hide the sections *selector* names while *off*, with their controls
    // disabled so nothing in them is sent, and give each control back the state
    // it had. *key* keeps that state apart for each kind of section.
    function setSectionsOff(form, selector, off, key) {
        form.querySelectorAll(selector).forEach(function (section) {
            section.classList.toggle('hidden', off);
            section.querySelectorAll('input, select, textarea, button').forEach(function (input) {
                if (off) {
                    if (input.dataset[key] === undefined) input.dataset[key] = String(input.disabled);
                    input.disabled = true;
                } else if (input.dataset[key] !== undefined) {
                    input.disabled = input.dataset[key] === 'true';
                    delete input.dataset[key];
                }
            });
        });
    }

    function toggleCertificateImport() {
        // Off while importing, back on after: an import names no address.
        applyIpAddressMode();
        var importing = document.getElementById('importExistingCertificate').checked;
        if (!importing) {
            document.getElementById('importAutoRenew').checked = true;
            document.getElementById('importRenewalCa').checked = true;
            document.getElementById('importRenewalExternal').checked = false;
        }
        // External (#1159): no CA renews it, so nothing about its renewal is
        // asked or sent.
        var external = importing && document.getElementById('importRenewalExternal').checked;
        var form = document.getElementById('createCertForm');
        document.getElementById('certificateImportFiles').classList.toggle('hidden', !importing);
        document.getElementById('importAutoRenewOption').classList.toggle('hidden', external);
        document.getElementById('drawerSubtitle').classList.toggle('hidden', importing);
        ['importCertificateFile', 'importChainFile', 'importPrivateKeyFile'].forEach(function (id) {
            var input = document.getElementById(id);
            input.disabled = !importing;
            input.required = importing;
            if (!importing) {
                input.value = '';
                importPicker.updateName(input);
            }
        });
        // Sections are entered issuance-only first and left renewal source
        // first, so a control in both gets back the state it had before either.
        if (external) {
            setSectionsOff(form, '[data-issuance-only]', importing, 'importDisabled');
            setSectionsOff(form, '[data-renewal-source]', true, 'externalDisabled');
        } else {
            setSectionsOff(form, '[data-renewal-source]', false, 'externalDisabled');
            setSectionsOff(form, '[data-issuance-only]', importing, 'importDisabled');
        }
        // The answer depends on the renewal choice: ask again when it changes.
        if (importing) importPicker.preview();
        form.querySelectorAll('[data-external-hidden]').forEach(function (section) {
            section.classList.toggle('hidden', external);
        });
        [form.querySelector('button[type="submit"]'), document.getElementById('drawerTitle')].forEach(function (el) {
            if (importing) {
                if (!importContent.has(el)) importContent.set(el, CertMate.keepContent(el));
                el.textContent = 'Import Certificate';
            } else if (importContent.has(el)) {
                importContent.get(el)();
                importContent.delete(el);
            }
        });
        document.getElementById('createCertFormContainer').setAttribute('aria-label', importing ? 'Import certificate' : 'New certificate');
        applyIpAddressMode();
    }

    function resetCertificateImport() {
        var mode = document.getElementById('importExistingCertificate');
        if (!mode.checked || isCreatingCert) return;
        mode.checked = false;
        toggleCertificateImport();
    }

    async function importCertificate(form) {
        var external = document.getElementById('importRenewalExternal').checked;
        var payload = external ? {external: true} : {auto_renew: document.getElementById('importAutoRenew').checked};
        var fields = importFileFields;
        var inputs = form.querySelectorAll('input, select, textarea, button');
        var disabled = Array.from(inputs, function (input) { return input.disabled; });
        var imported = false;
        isCreatingCert = true;
        try {
            var files = Object.keys(fields).map(function (key) {
                var file = document.getElementById(fields[key]).files[0];
                if (!file || !file.size || file.size > 64 * 1024) {
                    throw new Error('Select all three PEM files (each non-empty and at most 64 KiB).');
                }
                return file;
            });
            var sourceFields = {
                ca_provider: 'ca_provider_select', ca_account_id: 'ca_account_id',
                challenge_type: 'challenge_type_select', dns_provider: 'dns_provider_select',
                account_id: 'account_select', domain_alias: 'dns_alias_domain', acme_profile: 'cert_acme_profile'
            };
            Object.keys(sourceFields).forEach(function (key) {
                var input = document.getElementById(sourceFields[key]);
                if (input.value && !external) payload[key] = input.value;
            });
            var challenge = payload.challenge_type || defaultChallengeType;
            if (challenge === 'prevalidated' || challenge === 'http-01') {
                delete payload.dns_provider;
                delete payload.account_id;
                delete payload.domain_alias;
            }
            inputs.forEach(function (input) { input.disabled = true; });
            var contents = await Promise.all(files.map(function (file) { return file.text(); }));
            Object.keys(fields).forEach(function (key, i) { payload[key] = contents[i]; });
            var response = await fetch('/api/certificates/import', {
                method: 'POST', headers: API_HEADERS, body: JSON.stringify(payload)
            });
            var result = await response.json();
            if (!response.ok) throw new Error(result.error || 'Certificate import failed');
            imported = true;
            showMessage(external
                ? 'External certificate imported for ' + result.domain + '. CertMate will not renew it.'
                : 'Certificate imported for ' + result.domain + '. No certificate was issued.', 'success');
            if (result.storage_warning) showMessage(result.storage_warning, 'warning');
            loadCertificates();
        } catch (error) {
            showMessage(error.message || 'Certificate import failed', 'error');
        } finally {
            // Do not keep key PEMs in error context, logs or browser storage.
            delete payload.private_key;
            inputs.forEach(function (input, i) { input.disabled = disabled[i]; });
            isCreatingCert = false;
            if (imported) {
                resetCertificateImport();
                clearCreateFormAfterSubmit();
                if (typeof closeCertDrawer === 'function') closeCertDrawer();
            } else if (document.getElementById('createCertFormContainer').classList.contains('translate-x-full')) {
                resetCertificateImport();
            }
        }
    }

    document.getElementById('createCertForm').addEventListener('submit', async function (e) {
        e.preventDefault();
        // Which button asked, read before anything is awaited (saveReissueForLater).
        var deferred = deferNextSubmit && !!reissueEditingDomain;

        // QW-12: gate against duplicate submits. A real-cert issue path can
        // take 30s+ to come back; without this guard, every extra click on
        // the submit button (or Enter inside any of the inputs) fires another
        // POST /api/certificates/create with the same body. Validation
        // early-returns below run before we acquire the lock, so a rejected
        // submit doesn't leave the form stuck.
        if (isCreatingCert) return;
        if (document.getElementById('importExistingCertificate').checked) {
            await importCertificate(e.target);
            return;
        }

        // Primary domain: apply the same paste-normalization as SAN inputs
        // (lowercase, strip scheme/port/path/trailing-dot) so the request
        // body matches what the user sees rendered back in the cert row.
        var domain = normalizeHostname(document.getElementById('domain').value);
        var sanDomainsInput = document.getElementById('san_domains').value.trim();
        var wildcardEnabled = document.getElementById('wildcard-cert').checked;
        var challengeType = document.getElementById('challenge_type_select').value;
        var dnsProvider = document.getElementById('dns_provider_select').value;
        var accountId = document.getElementById('account_select').value;
        var caProvider = document.getElementById('ca_provider_select').value;
        var dnsAliasDomain = (document.getElementById('dns_alias_domain') || {}).value;
        dnsAliasDomain = dnsAliasDomain ? normalizeDnsAliasName(dnsAliasDomain) : '';
        // A name apart from the domain (#1149). Only trimmed and lowercased:
        // normalizeHostname would cut a path out of it, and a name the server
        // refuses must reach it to be refused, not be dropped here and the
        // certificate named by its domain. The domain itself is no name.
        var certName = String((document.getElementById('cert_name') || {}).value || '')
            .trim().toLowerCase().replace(/\.+$/, '');
        if (certName === domain) certName = '';
        // An address takes no other name, alias, CSR or DNS provider (#1130):
        // whatever the hidden sections still hold is not sent.
        var ipMode = ipAddressModeOn();
        if (ipMode) {
            sanDomainsInput = '';
            wildcardEnabled = false;
            dnsAliasDomain = '';
            dnsProvider = '';
            accountId = '';
            certName = '';
        }

        // A reissue whose CA settings did not load keeps the certificate's
        // CA and account (#1465), so it does not need the list.
        var reissueWithoutCAList = !!reissueEditingDomain && !reissueKnowsAccounts;
        if (!configuredCAs.length && !reissueWithoutCAList) {
            showMessage(caNotUsableReason() || 'Configure a certificate authority in Settings before issuing', 'error');
            return;
        }

        // Parse SAN domains from comma-separated input
        var sanDomains = parseSanDomainsInput(sanDomainsInput);
        if (wildcardEnabled) {
            addUniqueDomain(sanDomains, '*.' + normalizeDnsName(domain));
        }

        if (!domain) {
            showMessage('Please enter a domain', 'error');
            return;
        }
        clearDomainError();

        // HTTP-01 cannot issue a wildcard. Left on "Use default from
        // settings" the challenge is the instance's default, which the
        // server applies (UX audit P20): the check read only the select, so
        // a wildcard under an HTTP-01 default went out and came back failed.
        if ((challengeType || defaultChallengeType) === 'http-01') {
            var allDomains = [domain].concat(sanDomains);
            for (var i = 0; i < allDomains.length; i++) {
                if (allDomains[i].indexOf('*.') === 0) {
                    showDomainError('Wildcard names need DNS-01: choose DNS-01 as the challenge type, and a DNS provider.',
                        domain.indexOf('*.') === 0);
                    return;
                }
            }
        }

        // Build display message
        var domainsDisplay = sanDomains.length > 0
            ? domain + ' (+ ' + sanDomains.length + ' SAN' + (sanDomains.length > 1 ? 's' : '') + ')'
            : domain;
        if (certName && !reissueEditingDomain) domainsDisplay += ' as ' + certName;

        // Edit mode (#267): dropping SANs is destructive for clients using
        // those names — enumerate them in a danger confirm before reissuing.
        var editingDomain = reissueEditingDomain;
        if (editingDomain) {
            var currentCert = allCertificates.find(function (c) { return c.domain === editingDomain; });
            var currentSans = (currentCert && currentCert.san_domains) || [];
            // Case-insensitive set difference: DNS names are, and a false
            // "will REMOVE" warning on a case-only mismatch is misleading.
            var newSanSet = sanDomains.map(function (s) { return String(s).toLowerCase(); });
            var removedSans = currentSans.filter(function (s) {
                return newSanSet.indexOf(String(s).toLowerCase()) === -1;
            });
            if (removedSans.length > 0) {
                var dropConfirmed = await CertMate.confirm(
                    (deferred ? 'The next renewal of ' : 'Reissuing ') + editingDomain + ' will REMOVE these names from the certificate:\n\n' +
                    removedSans.join('\n') +
                    '\n\nClients using the removed names will fail TLS validation once the new certificate is deployed. Continue?',
                    deferred ? 'Save for Next Renewal' : 'Reissue Certificate',
                    { confirmText: deferred ? 'Save' : 'Reissue' }
                );
                if (!dropConfirmed) return;
            }
        }

        // Lock the form for the duration of the request. Disabling every
        // field also blocks Enter-to-submit from inside the inputs, which
        // is the other path a user can re-trigger the POST. The original
        // disabled state of each field is snapshotted so any field that
        // was already disabled (e.g. account_select hidden by the DNS
        // provider toggle) stays disabled after re-enable.
        //
        // Except the control that has focus: disabling it dropped focus to
        // the page body for the whole request and after it (UX audit P33).
        // It is marked busy instead, and an input made read-only; the
        // isCreatingCert gate above already refuses a second submit.
        isCreatingCert = true;
        var form = e.target;
        var formFields = form.querySelectorAll('input, select, textarea, button');
        var previouslyDisabled = [];
        var focused = document.activeElement;
        var keptFocus = null;
        formFields.forEach(function (el, i) {
            previouslyDisabled[i] = el.disabled;
            if (el === focused && !el.disabled) {
                keptFocus = { el: el, readOnly: el.readOnly };
                el.setAttribute('aria-disabled', 'true');
                if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') el.readOnly = true;
                return;
            }
            el.disabled = true;
        });
        var domainError = '';
        var submitBtn = form.querySelector('button[type="submit"]');
        var restoreSubmit = submitBtn ? CertMate.keepContent(submitBtn) : null;
        if (submitBtn) {
            submitBtn.innerHTML = '<i aria-hidden="true" class="fas fa-spinner fa-spin mr-2"></i>Creating...';
        }

        var progressInterval = showLoadingModal(
            (deferred ? 'Saving changes for ' : editingDomain ? 'Reissuing Certificate for ' : 'Creating Certificate for ') + domainsDisplay,
            deferred ? 'Checking the new configuration...' : 'Validating domain ownership and generating certificate...'
        );

        var requestBody = editingDomain ? {} : { domain: domain };
        if (editingDomain) {
            // The reissue payload is an explicit replacement set: [] drops
            // every SAN, and an empty alias field clears the alias (the
            // form was prefilled, so what the user sees is the intent).
            requestBody.san_domains = sanDomains;
            requestBody.domain_alias = dnsAliasDomain || '';
        } else {
            if (sanDomains.length > 0) {
                requestBody.san_domains = sanDomains;
            }
            if (dnsAliasDomain) {
                requestBody.domain_alias = dnsAliasDomain;
            }
            if (certName) {
                requestBody.name = certName;
            }
        }
        if (challengeType) {
            requestBody.challenge_type = challengeType;
        }
        if (dnsProvider && challengeType !== 'prevalidated') {
            requestBody.dns_provider = dnsProvider;
        }
        if (accountId && challengeType !== 'prevalidated') {
            requestBody.account_id = accountId;
        }
        if (caProvider) {
            requestBody.ca_provider = caProvider;
        } else if (editingDomain && reissueKnowsAccounts && globalDefaultChosen()) {
            // "Global default" on a reissue is the instance's default CA
            // (#1465): sending nothing would keep the certificate's own CA.
            requestBody.ca_provider = defaultCAProvider;
        }
        var caAccountId = document.getElementById('ca_account_id').value;
        // A reissue says which account (#1465): the form was prefilled with
        // the certificate's, and '' ("Default for ...") is the CA's default
        // account, not "unchanged". When the accounts did not load, the picker
        // shows none of them, so nothing is sent and the account is kept.
        if (caAccountId || (editingDomain && reissueKnowsAccounts)) requestBody.ca_account_id = caAccountId;

        // A CSR generated on the device that will serve the certificate
        // (#599). When one is given the key never reaches this instance, and
        // the CSR already decides the names and the key shape — so neither is
        // sent. The server refuses a request that specifies both; not sending
        // them is what keeps that refusal from being something the operator
        // has to discover. Edit & reissue sends it too (#1682): it used to be
        // dropped there, so a new CSR pasted into the edit form never reached
        // the server.
        var csrPem = ipMode ? '' : ((document.getElementById('cert_csr') || {}).value || '').trim();
        if (csrPem) {
            requestBody.csr = csrPem;
            delete requestBody.san_domains;
        }
        // A certificate issued from a CSR keeps the device's key through a
        // reissue without a new CSR too: the server re-submits the stored one,
        // and refuses a key shape, which the CSR decides.
        var editingCsrCertificate = !!editingDomain &&
            ((allCertificates.find(function (c) { return c.domain === editingDomain; }) || {})
                .private_key_state === 'external');

        // Optional key-shape override. Only sent when the operator picked a
        // non-default value, so an empty selector inherits the global default
        // configured in Settings.
        var certKeyType = (document.getElementById('cert_key_type') || {}).value;
        if (csrPem || editingCsrCertificate) {
            // Nothing: the key belongs to the device.
        } else if (certKeyType === 'rsa') {
            requestBody.key_type = 'rsa';
            requestBody.key_size = parseInt(document.getElementById('cert_key_size').value, 10);
        } else if (certKeyType === 'ecdsa') {
            requestBody.key_type = 'ecdsa';
            requestBody.elliptic_curve = document.getElementById('cert_elliptic_curve').value;
        }

        // ACME profile (#395). A create sends it only when one is picked, so the CA account's
        // default applies otherwise; a reissue always sends it, prefilled with the current
        // profile, so "Default" there means the CA's own default.
        var profileSelect = document.getElementById('cert_acme_profile');
        if (profileSelect && (editingDomain || profileSelect.value)) {
            requestBody.acme_profile = profileSelect.value;
        }

        // Phase 3 opted fresh creates into async issuance so the UI can show an
        // optimistic "Issuing" row + poll the job instead of blocking on the
        // full ACME round-trip. Reissue was excluded, and the reason given was
        // that "an optimistic new row would be wrong" for a row that already
        // exists — which stopped being true: buildPendingRowsHtml skips any job
        // whose domain is already in the table, a guard added for the race
        // where SSE beats the poll. So no row appears, and the only thing the
        // exclusion still bought was a request held open for the whole ACME
        // round-trip — which is what #942 is: a proxy or gunicorn's --timeout
        // answers with an HTML error page while the work completes.
        //
        // A server with no async executor ignores the flag and replies
        // synchronously, which the 202-vs-200 branch below handles.
        requestBody.async = true;
        if (deferred) delete requestBody.async;
        // What the form could not show of the edit that was waiting is kept,
        // saved again or reissued now, where it would inherit the served
        // certificate's: the alias's provider (no field), and the CA account
        // when the accounts did not load.
        var waitingEdit = editingDomain &&
            (allCertificates.find(function (c) { return c.domain === editingDomain; }) || {}).pending_reissue;
        if (waitingEdit) {
            // != null: '' is the edit saying "the certificate's own provider".
            if (waitingEdit.alias_dns_provider != null && requestBody.domain_alias) {
                requestBody.alias_dns_provider = waitingEdit.alias_dns_provider;
            }
            // The DNS account list is the admins': an operator's picker does
            // not offer the account, and nothing sent would be the served
            // certificate's. A picker that offers it was answered on purpose.
            var accountOffered = Array.prototype.some.call(
                document.getElementById('account_select').options || [],
                function (option) { return option.value === waitingEdit.account_id; });
            // No account in the edit is the provider's default one: said as
            // '', where nothing sent would be the served certificate's.
            if (!requestBody.account_id && (!waitingEdit.account_id || !accountOffered) &&
                    requestBody.dns_provider && requestBody.dns_provider === waitingEdit.dns_provider) {
                requestBody.account_id = waitingEdit.account_id || '';
            }
            // '' is that CA's default account: nothing sent would be the
            // served certificate's CA and account.
            if (!reissueKnowsAccounts && waitingEdit.ca_provider &&
                    (requestBody.ca_provider || waitingEdit.ca_provider) === waitingEdit.ca_provider) {
                requestBody.ca_provider = waitingEdit.ca_provider;
                requestBody.ca_account_id = waitingEdit.ca_account_id || '';
            }
        }

        var submitEndpoint = editingDomain
            ? '/api/certificates/' + encodeURIComponent(editingDomain) + (deferred ? '/pending-reissue' : '/reissue')
            : '/api/certificates/create';

        fetch(submitEndpoint, {
            method: deferred ? 'PUT' : 'POST',
            headers: API_HEADERS,
            body: JSON.stringify(requestBody)
        }).then(function (response) {
            return response.json().then(function (result) {
                // Async accepted (202): the server queued the issuance and
                // handed back a job id. Show the optimistic row + poll instead
                // of treating this as a finished create.
                if (response.status === 202 && result && result.job_id) {
                    handleAsyncAccepted(result, requestBody, domainsDisplay, !!editingDomain);
                    return;
                }
                if (response.ok && result.success !== false) {
                    showMessage(deferred
                        ? 'Changes saved for ' + domainsDisplay + ': the next renewal applies them.'
                        : 'Certificate ' + (editingDomain ? 'reissued' : 'created') + ' successfully for ' + domainsDisplay + '!', 'success');
                    if (editingDomain) {
                        cancelEditReissue();
                    } else {
                        clearCreateFormAfterSubmit();
                    }
                    updateAccountSelection();
                    loadCertificates();
                    if (typeof closeCertDrawer === 'function') closeCertDrawer();
                } else if (isDomainRefusal(result)) {
                    // A refusal of the name itself: written under the field
                    // once the form is enabled again, below.
                    domainError = result.error;
                } else {
                    var errorMsg = result.error || result.message || 'Failed to create certificate';
                    if (result.hint) {
                        errorMsg += '\n\n\ud83d\udca1 ' + result.hint;
                    }
                    showMessage(errorMsg, 'error', {
                        errorContext: {
                            endpoint: (deferred ? 'PUT ' : 'POST ') + submitEndpoint,
                            status: response.status,
                            code: result.code,
                            message: result.error || result.message,
                            hint: result.hint
                        }
                    });
                }
            });
        }).catch(function (error) {
            console.error('Error creating certificate:', error);
            showMessage('Failed to ' + (editingDomain ? 'reissue' : 'create') + ' certificate. Please check your network connection and try again.', 'error', {
                errorContext: {
                    endpoint: (deferred ? 'PUT ' : 'POST ') + submitEndpoint,
                    status: 0,
                    code: 'NETWORK_ERROR',
                    message: (error && error.message) || 'network error'
                }
            });
        }).then(function () {
            hideLoadingModal(progressInterval);
            // Re-enable the form regardless of success / error / network outcome.
            formFields.forEach(function (el, i) {
                el.disabled = previouslyDisabled[i];
            });
            if (keptFocus) {
                keptFocus.el.removeAttribute('aria-disabled');
                keptFocus.el.readOnly = keptFocus.readOnly;
            }
            if (submitBtn && restoreSubmit) {
                // A reissue or a saved edit has left edit mode by now: the
                // label captured when it started is not the create form's.
                ((!reissueEditingDomain && createContent.get(submitBtn)) || restoreSubmit)();
            }
            isCreatingCert = false;
            if (domainError) showDomainError(domainError, true);
        });
    });

    // The server's refusal of the name itself (resources_lifecycle.py answers
    // a ValueError from validation with its text): "Invalid domain: ..." or
    // "Invalid IP address: ...". Other refusals are not about the field.
    function isDomainRefusal(result) {
        return !!(result && typeof result.error === 'string' &&
            /^Invalid (domain|IP address):/.test(result.error));
    }

    // An error about the names, written under #domain inside the drawer,
    // rather than only in a toast at the corner of the page (UX audit P33):
    // the field is described by it and focused, and marked invalid when the
    // error is about what it holds.
    function showDomainError(message, fieldInvalid) {
        var field = document.getElementById('domain');
        var note = document.getElementById('domain_error');
        if (!field || !note) {
            showMessage(message, 'error');
            return;
        }
        note.textContent = message;
        note.classList.remove('hidden');
        var ids = (field.getAttribute('aria-describedby') || '').split(/\s+/).filter(function (id) {
            return id && id !== 'domain_error';
        });
        field.setAttribute('aria-describedby', ['domain_error'].concat(ids).join(' '));
        if (fieldInvalid) field.setAttribute('aria-invalid', 'true');
        else field.removeAttribute('aria-invalid');
        field.focus();
    }

    function clearDomainError() {
        var field = document.getElementById('domain');
        var note = document.getElementById('domain_error');
        if (note) {
            note.textContent = '';
            note.classList.add('hidden');
        }
        if (!field) return;
        field.removeAttribute('aria-invalid');
        var ids = (field.getAttribute('aria-describedby') || '').split(/\s+/).filter(function (id) {
            return id && id !== 'domain_error';
        });
        field.setAttribute('aria-describedby', ids.join(' '));
    }

    // ===== Async issuance lifecycle (redesign phase 3) =======================
    // When a create is accepted asynchronously the table gets an optimistic
    // "Issuing" row at the top; we poll the job endpoint and resolve the row to
    // the real certificate (success, via loadCertificates) or to a "Failed" row
    // carrying the reason + a Retry button. There is no certificate_failed SSE
    // handler, so polling owns the failure path.

    // Reset the create form to its empty state after a submit was accepted
    // (shared by the sync-success and async-accepted paths).
    function clearCreateFormAfterSubmit() {
        document.getElementById('domain').value = '';
        var nameField = document.getElementById('cert_name');
        if (nameField) nameField.value = '';
        applyIpAddressMode();
        setSanDomains([]);
        document.getElementById('wildcard-cert').checked = false;
        document.getElementById('challenge_type_select').value = '';
        document.getElementById('dns_provider_select').value = '';
        document.getElementById('account_select').value = '';
        document.getElementById('ca_provider_select').value = '';
        var aliasField = document.getElementById('dns_alias_domain');
        if (aliasField) { aliasField.value = ''; }
        updateDnsAliasHelp();
        toggleDnsProviderVisibility();
        clearDomainError();
    }

    function buildPendingRowsHtml() {
        var ids = Object.keys(pendingJobs);
        if (!ids.length) return '';
        // A job whose real certificate has already landed (SSE/reload beat our
        // poll) is obsolete — skip its optimistic row so the table never shows
        // both an "Issuing" and a "Valid" row for the same domain.
        var live = {};
        (allCertificates || []).forEach(function (c) { if (c && c.exists) { live[c.domain] = true; } });
        var parts = [];
        // Newest first: a just-submitted job should sit at the very top.
        ids.slice().reverse().forEach(function (id) {
            var job = pendingJobs[id];
            if (!job) return;
            if (job.state !== 'failed' && live[job.domain]) return;
            parts.push(job.state === 'failed' ? failedRowHtml(id, job) : issuingRowHtml(id, job));
        });
        return parts.join('');
    }

    // A job is named for its certificate, ip-<dashed> for an address (#1130).
    function pendingRowTitle(job) {
        return escapeHtml(ipAddressOf(job.domain || '') || job.domain || '');
    }

    // The CA a pending create or reissue went to, as the real row names it
    // (P38: a failed create with Private CA chosen showed "—"): the one the
    // request named, or once the job has ended, the one its job says it
    // resolved to (API contract 2.74). This page does not guess the default.
    function pendingCaLabel(job) {
        var ca = job.caProvider || job.jobCaProvider;
        return ca ? caDisplayName(ca) : '—';
    }

    function issuingRowHtml(jobId, job) {
        var domain = pendingRowTitle(job);
        var providerLabel = job.provider ? escapeHtml(providerDisplayName(job.provider)) : '—';
        var sub = job.sanCount > 0
            ? ('+' + job.sanCount + ' SAN' + (job.sanCount > 1 ? 's' : ''))
            : 'Requesting certificate…';
        return '<tr data-pending-job="' + jobId + '" class="bg-blue-50/40 dark:bg-blue-900/10">' +
            '<td class="px-6 py-4 md:max-w-0"><div class="flex items-center min-w-0">' +
            '<i class="fas fa-spinner fa-spin text-info-fg mr-2 text-sm shrink-0" aria-hidden="true"></i>' +
            '<div class="min-w-0"><div class="text-sm font-medium text-foreground break-words md:truncate cm-mono" title="' + domain + '">' + domain + '</div>' +
            '<div class="mt-1 text-xs text-muted">' + sub + '</div></div></div></td>' +
            '<td class="px-4 py-4 whitespace-nowrap">' + CertMate.statusBadge('info', 'fa-spinner fa-spin', 'Issuing') + '</td>' +
            '<td class="px-4 py-4 whitespace-nowrap hidden md:table-cell text-sm text-muted">—</td>' +
            '<td class="px-4 py-4 whitespace-nowrap hidden lg:table-cell text-sm text-muted">' + providerLabel + '</td>' +
            // CA and Deployment columns: the table has seven, and a pending row
            // must fill both lg cells or the "Just now"/actions cell slides left
            // out of the Actions column. The CA is the one the request chose.
            '<td class="px-4 py-4 whitespace-nowrap hidden lg:table-cell text-sm text-muted">' + pendingCaLabel(job) + '</td>' +
            '<td class="px-4 py-4 whitespace-nowrap hidden lg:table-cell text-sm text-muted">—</td>' +
            '<td class="px-4 py-4 whitespace-nowrap text-right hidden md:table-cell"><span class="text-xs text-muted">Just now</span></td>' +
            '</tr>';
    }

    function failedRowHtml(jobId, job) {
        var domain = pendingRowTitle(job);
        var providerLabel = job.provider ? escapeHtml(providerDisplayName(job.provider)) : '—';
        var rawErr = String(job.error || 'Certificate issuance failed');
        var errText = escapeHtml(rawErr.length > 140 ? rawErr.slice(0, 137) + '…' : rawErr);
        var errTitle = escapeHtml(rawErr);
        // Retry resubmits the original request body. A job adopted from the
        // server after a refresh (#399) has no body to replay — this page
        // never saw the form — so offering Retry there would POST an empty
        // create. Dismiss is always available.
        var retryButton = job.payload
            ? '<button type="button"' + CertMate.does('click', 'retryCreateJob', [jobId]) + 'class="inline-flex items-center px-2.5 py-1 text-xs font-medium rounded border border-border text-label bg-input hover:bg-gray-50 dark:hover:bg-gray-600" title="Retry issuance for ' + domain + '" aria-label="Retry issuance for ' + domain + '"><i class="fas fa-sync-alt mr-1" aria-hidden="true"></i>Retry</button>'
            : '';
        return '<tr data-pending-job="' + jobId + '" class="bg-red-50/40 dark:bg-red-900/10">' +
            '<td class="px-6 py-4 md:max-w-0"><div class="flex items-center min-w-0">' +
            '<i class="fas fa-times-circle text-danger-fg mr-2 text-sm shrink-0" aria-hidden="true"></i>' +
            '<div class="min-w-0"><div class="text-sm font-medium text-foreground break-words md:truncate cm-mono" title="' + domain + '">' + domain + '</div>' +
            '<div class="mt-1 text-xs text-danger-fg break-words" title="' + errTitle + '">' + errText + '</div>' +
            (job.hint ? '<div class="mt-1 text-xs text-label break-words" data-failure-hint>' + escapeHtml(job.hint) + '</div>' : '') +
            // The CA the request went to, as the job says (the request may
            // have named none and taken the default).
            (stagingWouldHelp(job.jobCaProvider || job.caProvider, false, job.caFailure)
                ? stagingHintHtml(job.domain, !!ipAddressOf(job.domain || ''), 'text-xs') : '') +
            '</div></div></td>' +
            '<td class="px-4 py-4 whitespace-nowrap">' + CertMate.statusBadge('danger', 'fa-times-circle', 'Failed') + '</td>' +
            '<td class="px-4 py-4 whitespace-nowrap hidden md:table-cell text-sm text-muted">—</td>' +
            '<td class="px-4 py-4 whitespace-nowrap hidden lg:table-cell text-sm text-muted">' + providerLabel + '</td>' +
            // CA and Deployment columns (seven-column table): see issuingRowHtml.
            '<td class="px-4 py-4 whitespace-nowrap hidden lg:table-cell text-sm text-muted">' + pendingCaLabel(job) + '</td>' +
            '<td class="px-4 py-4 whitespace-nowrap hidden lg:table-cell text-sm text-muted">—</td>' +
            // Drawn at every width, unlike a certificate row's actions: a failed
            // issuance opens no panel, so Retry and Dismiss are only here.
            '<td class="px-4 py-4 whitespace-nowrap text-right"><div class="flex items-center justify-end gap-1">' +
            retryButton +
            '<button type="button"' + CertMate.does('click', 'dismissPendingJob', [jobId]) + 'class="inline-flex items-center justify-center p-2 text-gray-500 dark:text-gray-300 hover:text-gray-700 dark:hover:text-gray-100 rounded hover:bg-hover" title="Dismiss" aria-label="Dismiss failed issuance for ' + domain + '"><i class="fas fa-times" aria-hidden="true"></i></button>' +
            '</div></td></tr>';
    }

    // Replace the optimistic rows in place without disturbing the real rows or
    // any active filter view. Called after every pendingJobs mutation, and at
    // the tail of displayCertificates so a full rebuild re-attaches them.
    function renderPendingRows() {
        var container = document.getElementById('certificatesList');
        if (!container) return;
        container.querySelectorAll('tr[data-pending-job]').forEach(function (r) { r.remove(); });
        var html = buildPendingRowsHtml();
        if (!html) {
            // Removing the last optimistic row can leave the body blank on an
            // empty instance (the welcome panel was cleared to show the row).
            // Restore it. Guarded to 0 real certs so we never re-render — and
            // thus never clobber — a populated or filtered view.
            if (!container.children.length && (allCertificates || []).length === 0) {
                displayCertificates(allCertificates);
            }
            return;
        }
        var thead = document.querySelector('#certificatesTable thead');
        if (thead) thead.style.display = '';
        // If the body is showing the empty/welcome state, clear it first so the
        // pending rows don't render beneath a "Welcome to CertMate" panel.
        var emptyState = container.querySelector('[data-empty-state]');
        if (emptyState) container.replaceChildren();
        container.insertAdjacentHTML('afterbegin', html);
    }

    // A queued renewal, tracked by the same poller as a queued create.
    //
    // No "Issuing" row appears: buildPendingRowsHtml skips a job whose domain
    // is present in the table — a guard written for the race where SSE beats
    // the poll, and exactly right here, since a renewal is only ever asked for
    // a certificate that exists.
    //
    // Nor a "Failed" row: a failed renewal job is dropped when it ends, the
    // list is loaded again, and the certificate's own row and detail panel
    // say the renewal failed, from the `last_renewal_attempt` the server
    // keeps (P38, P37). The separate red row this used to leave sat at the top
    // of the table with no expiry, provider or CA, read as a second
    // certificate that had failed, and was gone after a reload.
    // The key of a job's progress toast ("Issuing certificate for ...",
    // "Renewing ..."): the job's result takes its place, and a job that ends
    // well takes it away, so the two never stand side by side (P34).
    function jobToastKey(jobId) {
        return 'job:' + jobId;
    }

    function adoptRenewalJob(job, domain, force) {
        var jobId = job.job_id;
        pendingJobs[jobId] = {
            domain: job.domain || domain,
            provider: '',
            sanCount: 0,
            state: 'issuing',
            kind: 'renew',
            domainsDisplay: job.domain || domain
        };
        showMessage((force ? 'Force renewing ' : 'Renewing ') + (job.domain || domain) +
                    '\u2026 this continues in the background.', 'info', { key: jobToastKey(jobId) });
        pollCertJob(jobId, job.status_url || ('/api/certificates/jobs/' + jobId));
    }

    function handleAsyncAccepted(job, requestBody, domainsDisplay, isReissue) {
        var jobId = job.job_id;
        pendingJobs[jobId] = {
            domain: job.domain || requestBody.domain,
            provider: requestBody.dns_provider || '',
            caProvider: requestBody.ca_provider || '',
            sanCount: (requestBody.san_domains || []).length,
            state: 'issuing',
            kind: isReissue ? 'reissue' : 'create',
            payload: requestBody,
            domainsDisplay: domainsDisplay
        };
        if (isReissue) {
            cancelEditReissue();
        } else {
            clearCreateFormAfterSubmit();
        }
        updateAccountSelection();
        if (typeof closeCertDrawer === 'function') { closeCertDrawer(); }
        showMessage((isReissue ? 'Reissuing certificate for ' : 'Issuing certificate for ') +
                    domainsDisplay + '…', 'info', { key: jobToastKey(jobId) });
        renderPendingRows();
        pollCertJob(jobId, job.status_url || ('/api/certificates/jobs/' + jobId));
    }

    function adoptInFlightJobs() {
        // pendingJobs lives only in this page's memory, so a refresh used to
        // drop the "Issuing" row entirely and the certificate looked like it
        // had failed — while the server was still working on it (#399). Ask
        // the server what is actually in flight and re-attach to it, which
        // also covers a session opened in another browser.
        return fetch('/api/certificates/jobs', { headers: API_HEADERS })
            .then(function (resp) {
                // 404 = async issuance disabled on this instance; 403 = the
                // caller is not an operator. Neither is worth a toast: there
                // is simply nothing to re-attach to.
                if (!resp.ok) return null;
                return resp.json();
            })
            .then(function (data) {
                var jobs = (data && data.jobs) || [];
                var adopted = 0;
                jobs.forEach(function (job) {
                    if (!job || !job.job_id || pendingJobs[job.job_id]) return;
                    pendingJobs[job.job_id] = {
                        domain: job.domain || '',
                        provider: '',
                        sanCount: 0,
                        state: 'issuing',
                        // No original request body to replay — this page never
                        // saw the form. Two things depend on that being null:
                        // failedRowHtml omits the Retry button, and
                        // retryCreateJob refuses rather than POSTing an empty
                        // create.
                        payload: null,
                        domainsDisplay: job.domain || ''
                    };
                    adopted++;
                    pollCertJob(job.job_id, '/api/certificates/jobs/' + job.job_id);
                });
                if (adopted) {
                    renderPendingRows();
                    addDebugLog('Re-attached to ' + adopted + ' in-flight job(s)', 'info');
                }
            })
            .catch(function () { /* best effort — never block the dashboard */ });
    }

    // Every 2 s for the first minute, then slower, up to every 10 s. No cap: a job that
    // is still queued or running is still going on the server, and DNS propagation alone
    // can be configured past 5 minutes. A cap of 150 attempts (~5 min) used to delete the
    // row of a job still running, and a failure after that was never shown (#1426).
    function pollDelay(attempts) {
        return attempts < 30 ? 2000 : Math.min(10000, 2000 + (attempts - 30) * 500);
    }

    function pollCertJob(jobId, statusUrl) {
        var attempts = 0;
        function tick() {
            if (!pendingJobs[jobId]) return;   // dismissed/retried away
            attempts++;
            fetch(statusUrl, { headers: API_HEADERS }).then(function (resp) {
                if (resp.status === 404) return { status: '__gone__' };
                return resp.json();
            }).then(function (jobRec) {
                if (!pendingJobs[jobId]) return;   // dismissed during the request
                var status = jobRec && jobRec.status;
                if (status === 'succeeded') {
                    CertMate.dismissToast(jobToastKey(jobId));
                    var doneDomain = pendingJobs[jobId].domain;
                    delete pendingJobs[jobId];
                    delete pendingPollTimers[jobId];
                    // The real row replaces the optimistic one, and an open
                    // panel drops a failure the renewal has just replaced.
                    loadCertificates().then(function () { refreshOpenDetail(doneDomain); });
                } else if (status === 'failed') {
                    pendingJobs[jobId].state = 'failed';
                    pendingJobs[jobId].error = (jobRec && jobRec.error) || 'Certificate issuance failed';
                    pendingJobs[jobId].errorCode = jobRec && jobRec.error_code;
                    // What to check, from the same rule the synchronous answer
                    // uses. The toast leads with the error's own cause and the
                    // hint follows it: a renewal's hint can be only "The
                    // previous certificate is still in place.", which alone
                    // hid why it failed (UX audit, 2026-11-18). certbot's full
                    // output stays in the row.
                    pendingJobs[jobId].hint = (jobRec && jobRec.hint) || '';
                    pendingJobs[jobId].jobCaProvider = (jobRec && jobRec.ca_provider) || '';
                    pendingJobs[jobId].caFailure = (jobRec && jobRec.ca_failure) || null;
                    delete pendingPollTimers[jobId];
                    var failedKind = pendingJobs[jobId].kind || (jobRec && jobRec.operation);
                    var failedHint = pendingJobs[jobId].hint;
                    var failedDomain = pendingJobs[jobId].domain;
                    showMessage((failedKind === 'renew'
                        ? 'Certificate renewal failed for '
                        : failedKind === 'reissue'
                            ? 'Certificate reissue failed for '
                            : 'Certificate issuance failed for ') +
                        failedDomain + ': ' +
                        failureCause(pendingJobs[jobId].error) +
                        (failedHint ? ' ' + failedHint : ''), 'error', { key: jobToastKey(jobId) });
                    if (failedKind === 'renew') {
                        // The certificate is still there and still served: the
                        // failure goes on its own row and in its detail panel,
                        // from the record the server keeps (P38, P37), not on a
                        // second row that reads as a certificate without expiry.
                        delete pendingJobs[jobId];
                        loadCertificates().then(function () { refreshOpenDetail(failedDomain); });
                    } else {
                        renderPendingRows();
                    }
                } else if (status === '__gone__') {
                    // Job evicted/unknown — drop the optimistic row and resync.
                    CertMate.dismissToast(jobToastKey(jobId));
                    delete pendingJobs[jobId];
                    delete pendingPollTimers[jobId];
                    loadCertificates();
                } else {
                    // queued or running: the row stays until the job ends.
                    pendingPollTimers[jobId] = setTimeout(tick, pollDelay(attempts));
                }
            }).catch(function () {
                // A request that failed says nothing about the job: ask again, slower.
                if (!pendingJobs[jobId]) return;
                pendingPollTimers[jobId] = setTimeout(tick, pollDelay(attempts));
            });
        }
        pendingPollTimers[jobId] = setTimeout(tick, 1500);
    }

    // POST a create payload again (used by Retry). Lean create-only mirror of
    // the form submit's request handling — no reissue branch, no form locking.
    function postCreate(requestBody, domainsDisplay) {
        return fetch('/api/certificates/create', {
            method: 'POST', headers: API_HEADERS, body: JSON.stringify(requestBody)
        }).then(function (response) {
            return response.json().then(function (result) {
                if (response.status === 202 && result && result.job_id) {
                    // Create-only mirror: `false` rather than editingDomain,
                    // which is whatever the form happens to hold when a retry
                    // fires and would label this a reissue.
                    handleAsyncAccepted(result, requestBody, domainsDisplay, false);
                } else if (response.ok && result.success !== false) {
                    showMessage('Certificate created successfully for ' + domainsDisplay + '!', 'success');
                    loadCertificates();
                } else {
                    var errorMsg = result.error || result.message || 'Failed to create certificate';
                    if (result.hint) { errorMsg += '\n\n' + result.hint; }
                    showMessage(errorMsg, 'error');
                }
            });
        }).catch(function () {
            showMessage('Failed to create certificate. Please check your network connection and try again.', 'error');
        });
    }

    function retryCreateJob(jobId) {
        var job = pendingJobs[jobId];
        if (!job) return;
        // A job adopted from the server after a refresh (#399) has no request
        // body to replay. failedRowHtml already hides Retry for those, but
        // guard here too: this function is exposed on window, and a resubmit
        // with an empty body would create nothing and report a confusing 400.
        if (!job.payload) {
            showMessage('This issuance was started in another session, so there '
                + 'is nothing to resubmit. Create the certificate again from the form.',
                'warning');
            return;
        }
        var payload = job.payload;
        var domainsDisplay = job.domainsDisplay || payload.domain || 'certificate';
        delete pendingJobs[jobId];
        if (pendingPollTimers[jobId]) { clearTimeout(pendingPollTimers[jobId]); delete pendingPollTimers[jobId]; }
        renderPendingRows();
        postCreate(payload, domainsDisplay);
    }

    function dismissPendingJob(jobId) {
        if (pendingPollTimers[jobId]) { clearTimeout(pendingPollTimers[jobId]); delete pendingPollTimers[jobId]; }
        delete pendingJobs[jobId];
        renderPendingRows();
    }

    // Certificate action functions
    function downloadCertificate(domain) {
        fetch('/api/certificates/' + encodeURIComponent(domain) + '/download', {
            method: 'GET'
        }).then(function (response) {
            if (response.ok) {
                return response.blob().then(function (blob) {
                    var url = window.URL.createObjectURL(blob);
                    var a = document.createElement('a');
                    a.href = url;
                    a.download = domain + '-certificates.zip';
                    document.body.appendChild(a);
                    a.click();
                    document.body.removeChild(a);
                    window.URL.revokeObjectURL(url);
                    showMessage('Certificate downloaded for ' + domain, 'success');
                });
            } else {
                return response.json().then(function (errorData) {
                    showMessage(errorData.error || 'Failed to download certificate', 'error');
                });
            }
        }).catch(function (error) {
            console.error('Error downloading certificate:', error);
            showMessage('Failed to download certificate', 'error');
        });
    }

    // The toast of a manual deploy run that failed: what failed and the first
    // line of what it said. A shell hook names itself in hook_name and speaks on
    // stderr (error holds "exit code N: ..." or the timeout); a typed deploy
    // target names itself in target (or only its type) and gives its reason in
    // message. A target refusal made before any target ran (a CSR-only
    // certificate has no key to publish) has no name at all, only the message.
    function deployRunFailureMessage(domain, summary) {
        var failed = (summary.results || []).filter(function (r) { return r && r.success === false; });
        var first = failed[0];
        var lead = 'Deploy hooks ran with errors for ' + domain + ': '
            + summary.succeeded + '/' + summary.total + ' succeeded, ' + summary.failed + ' failed.';
        if (!first) return lead + ' Check Settings → Deploy → Recent Executions for details.';
        var isHook = first.hook_name != null || first.hook_id != null;
        var name = isHook ? first.hook_name : (first.target || first.type);
        var kind = isHook ? 'hook' : 'target';
        var what = name ? 'Deploy ' + kind + ' ' + name : 'A deploy ' + kind;
        var firstLine = function (text) {
            return String(text || '').split('\n').map(function (line) { return line.trim(); })
                .filter(Boolean)[0] || '';
        };
        var said = isHook ? (firstLine(first.stderr) || firstLine(first.error) || firstLine(first.message))
            : (firstLine(first.message) || firstLine(first.error));
        if (said && !/[.!?]$/.test(said)) said += '.';
        var others = failed.length > 1 ? ' (and ' + (failed.length - 1) + ' more)' : '';
        return what + others + ' failed for ' + domain + (said ? ': ' + said : '.')
            + ' ' + summary.succeeded + ' of ' + summary.total + ' succeeded;'
            + ' Settings → Deploy → Recent Executions has the full output.';
    }

    // Manually trigger deploy hooks for a domain (issue #109).
    async function runDeployHooks(domain) {
        var confirmed = await CertMate.confirm('Run deploy hooks for ' + domain + ' now?\n\nAll enabled global and domain-specific hooks will execute with CERTMATE_EVENT=manual.', 'Run Deploy Hooks', { confirmText: 'Run Hooks', danger: false });
        if (!confirmed) return;
        var progressInterval = showLoadingModal(
            'Running Deploy Hooks for ' + domain,
            'Executing each enabled hook…'
        );
        fetch('/api/certificates/' + encodeURIComponent(domain) + '/deploy', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
        }).then(function (response) {
            return response.text().then(function (text) {
                var body = null;
                try { body = text ? JSON.parse(text) : null; } catch (e) { /* non-JSON */ }
                return { ok: response.ok, status: response.status, body: body };
            });
        }).then(function (data) {
            // Discriminate the failure modes so the toast tells the user
            // *what* to do next instead of a generic "deploy hook run failed".
            if (data.status === 401 || data.status === 403) {
                showMessage(
                    'Insufficient privileges to run deploy hooks. '
                    + 'Sign in as admin to use this action.',
                    'error'
                );
                return;
            }
            if (data.status === 404) {
                showMessage('Certificate not found for ' + domain, 'error');
                return;
            }
            if (!data.ok) {
                var msg = (data.body && data.body.error)
                    ? data.body.error
                    : ('Deploy hook run failed (HTTP ' + data.status + ')');
                showMessage(msg, 'error', {
                    errorContext: {
                        endpoint: 'POST /api/certificates/' + domain + '/deploy',
                        status: data.status,
                        code: data.body && data.body.code,
                        message: data.body && data.body.error,
                        hint: data.body && data.body.hint
                    }
                });
                return;
            }
            var s = data.body || {};
            if (s.total === 0) {
                // Backend returned 200 with ok:false + a helpful error
                // (deploy disabled, no hooks for this domain, etc.).
                showMessage(s.error || 'No deploy hooks ran', 'warn');
                return;
            }
            if (s.ok) {
                showMessage('Deploy hooks ran for ' + domain + ': ' + s.succeeded + '/' + s.total + ' succeeded', 'success');
            } else {
                showMessage(deployRunFailureMessage(domain, s), 'error');
            }
        }).catch(function (error) {
            console.error('Error running deploy hooks:', error);
            showMessage('Failed to run deploy hooks. Please try again.', 'error');
        }).finally(function () {
            // finally (not a trailing .then) so the blocking overlay clears even
            // if the .catch handler itself throws.
            hideLoadingModal(progressInterval);
        });
    }

    // Toggle per-cert auto-renew (issue #111).
    async function toggleAutoRenew(domain, currentlyEnabled) {
        var nextState = !currentlyEnabled;
        var verb = nextState ? 'Enable' : 'Disable';
        var confirmed = await CertMate.confirm(verb + ' automatic renewal for ' + domain + '?', verb + ' Auto-Renew', { confirmText: verb, danger: false });
        if (!confirmed) return;
        fetch('/api/certificates/' + encodeURIComponent(domain) + '/auto-renew', {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ enabled: nextState })
        }).then(function (response) {
            return response.json().then(function (result) {
                return { ok: response.ok, result: result };
            });
        }).then(function (data) {
            if (data.ok) {
                showMessage('Auto-renew ' + (nextState ? 'enabled' : 'disabled') + ' for ' + domain, 'success');
                loadCertificates();
            } else {
                showMessage(data.result.error || 'Failed to update auto-renew', 'error');
            }
        }).catch(function (error) {
            console.error('Error toggling auto-renew:', error);
            showMessage('Failed to update auto-renew. Please try again.', 'error');
        });
    }

    // Delete a certificate and its settings entry (issue #111).
    function deleteCertificate(domain) {
        // Use CertMate.confirm (in-page modal, danger-styled) for parity
        // with every other destructive action in the app (revoke client
        // cert, delete user, delete backup, delete API key). The native
        // window.confirm bypasses the app theme and is dismissible by
        // browser "block dialogs" toggles — too weak a guard for an
        // operation that erases the cert files and the settings entry.
        CertMate.confirm(
            'Delete certificate for ' + domain + '? This removes the certificate files from disk and removes the domain from settings. This action cannot be undone.',
            'Delete Certificate',
            { confirmText: 'Delete' }
        ).then(function (confirmed) {
            if (!confirmed) return;
            fetch('/api/certificates/' + encodeURIComponent(domain), {
                method: 'DELETE'
            }).then(function (response) {
                return response.json().then(function (result) {
                    return { ok: response.ok, status: response.status, result: result };
                });
            }).then(function (data) {
                if (data.ok) {
                    showMessage('Certificate deleted for ' + domain, 'success');
                    closeCertDetail();
                    loadCertificates();
                } else {
                    showMessage(data.result.error || 'Failed to delete certificate', 'error', {
                        errorContext: {
                            endpoint: 'DELETE /api/certificates/' + domain,
                            status: data.status || 0,
                            code: data.result.code,
                            message: data.result.error,
                            hint: data.result.hint
                        }
                    });
                }
            }).catch(function (error) {
                console.error('Error deleting certificate:', error);
                showMessage('Failed to delete certificate. Please try again.', 'error', {
                    errorContext: {
                        endpoint: 'DELETE /api/certificates/' + domain,
                        status: 0,
                        code: 'NETWORK_ERROR',
                        message: (error && error.message) || 'network error'
                    }
                });
            });
        });
    }

    // Force renew asks first (UX audit, 2026-11-17): it was one click from the
    // row, the menu and the detail panel, and it skips the due check, counts
    // against the CA's rate limits and, on a paid CA, can cost an issuance.
    function renewCertificate(domain, force) {
        if (force !== true) return startRenewal(domain, false);
        return CertMate.confirm(
            'Renew ' + domain + ' now, although it is not due? This skips the due check and counts ' +
            'against the CA\'s rate limits; on a paid CA it can cost an issuance.',
            'Force renew', { confirmText: 'Force renew', danger: true }
        ).then(function (confirmed) {
            if (confirmed) startRenewal(domain, true);
        });
    }

    function startRenewal(domain, force) {
        force = force === true;
        var progressInterval = showLoadingModal(
            (force ? 'Force Renewing Certificate for ' : 'Renewing Certificate for ') + domain,
            force ? 'This bypasses the normal due check and may count against CA rate limits...' : 'This may take a few minutes...'
        );

        // `async: true`, the same opt-in fresh creates have had since phase 3.
        // Without it the request stays open for the whole issuance — DNS-01
        // propagation and ACME polling, which is minutes, not seconds — and
        // anything in front of CertMate (a reverse proxy, gunicorn's own
        // --timeout) eventually answers with an HTML error page. The browser
        // then reports `NETWORK_ERROR` and "Unexpected token '<'" for a
        // renewal that COMPLETED: #942 arrived with `renew / certificate /
        // success` in its own attached activity log. A server with no async
        // executor ignores the flag and replies 200, which the 202 branch
        // below falls through for.
        fetch('/api/certificates/' + encodeURIComponent(domain) + '/renew', {
            method: 'POST',
            headers: API_HEADERS,
            body: JSON.stringify({ force: force, async: true })
        }).then(function (response) {
            return response.json().then(function (result) {
                return { ok: response.ok, status: response.status, result: result };
            });
        }).then(function (data) {
            if (data.status === 202 && data.result && data.result.job_id) {
                adoptRenewalJob(data.result, domain, force);
                return;
            }
            if (data.ok) {
                showMessage((force ? 'Forced renewal completed for ' : 'Certificate renewal completed for ') + domain + '!', 'success');
                setTimeout(function () { loadCertificates(); }, 2000);
            } else {
                showMessage(data.result.error || data.result.message || 'Failed to renew certificate', 'error', {
                    errorContext: {
                        endpoint: 'POST /api/certificates/' + domain + '/renew',
                        status: data.status,
                        code: data.result.code,
                        message: data.result.error || data.result.message,
                        hint: data.result.hint
                    }
                });
            }
        }).catch(function (error) {
            console.error('Error renewing certificate:', error);
            showMessage('Failed to renew certificate. Please try again.', 'error', {
                errorContext: {
                    endpoint: 'POST /api/certificates/' + domain + '/renew',
                    status: 0,
                    code: 'NETWORK_ERROR',
                    message: (error && error.message) || 'network error'
                }
            });
        }).then(function () {
            hideLoadingModal(progressInterval);
        });
    }

    // Copy curl command modal functions
    function copyCurlCommand(domain) {
        var curlCommand = 'curl -O -H "Authorization: Bearer YOUR_API_TOKEN" \\\n' +
            '     ' + window.location.origin + '/api/certificates/' + encodeURIComponent(domain) + '/download';

        document.getElementById('curlCommandText').textContent = curlCommand;
        document.getElementById('curlModal').classList.remove('hidden');
    }

    function closeCurlModal() {
        document.getElementById('curlModal').classList.add('hidden');
    }

    function copyFromModal() {
        var commandText = document.getElementById('curlCommandText').textContent;
        // Shared helper (#427): one implementation of the non-secure-context
        // fallback instead of three that could drift apart.
        CertMate.copyText(commandText).then(function (ok) {
            showMessage(ok ? 'Curl command copied to clipboard!' : 'Failed to copy command',
                        ok ? 'success' : 'error');
        });
    }

    function aliasCopyButtonNodes(value) {
        if (!value) return null;
        return [' ', dom('button', {
            type: 'button', class: 'ml-1 text-gray-400 hover:text-gray-600 dark:hover:text-gray-200 transition-colors align-middle',
            'data-copy': value, 'data-click': 'copyAliasValueToClipboard', 'data-pass': 'el',
            title: 'Copy to clipboard', 'aria-label': 'Copy to clipboard'
        }, dom('i', {'aria-hidden': 'true', class: 'fas fa-clipboard text-xs'}))];
    }
    // The same button as markup, for a message that is still a string.
    function aliasCopyButtonHtml(value) {
        return value ? htmlOf(CertMate.fragment(aliasCopyButtonNodes(value))) : '';
    }

    function copyAliasValueToClipboard(button) {
        // The raw value is stored in data-copy and trimmed at copy time so the
        // user can't end up pasting the leading/trailing whitespace that the
        // browser tends to grab when a CNAME string is selected by hand
        // (issue #159).
        var text = String(button.dataset.copy || '').trim();
        if (!text) return;
        var icon = button.querySelector('i');
        var originalIconClass = icon ? icon.className : 'fas fa-clipboard text-xs';
        function flashSuccess() {
            if (icon) icon.className = 'fas fa-check text-xs';
            button.classList.add('text-green-600', 'dark:text-green-400');
            setTimeout(function () {
                if (icon) icon.className = originalIconClass;
                button.classList.remove('text-green-600', 'dark:text-green-400');
            }, 1500);
        }
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(flashSuccess).catch(function () {
                aliasFallbackCopy(text, flashSuccess);
            });
        } else {
            aliasFallbackCopy(text, flashSuccess);
        }
    }

    function aliasFallbackCopy(text, onSuccess) {
        var textArea = document.createElement('textarea');
        textArea.value = text;
        textArea.style.top = '0';
        textArea.style.left = '0';
        textArea.style.position = 'fixed';
        document.body.appendChild(textArea);
        textArea.focus();
        textArea.select();
        try {
            if (document.execCommand('copy')) onSuccess();
        } catch (err) {
            /* swallow: feedback simply won't flash */
        }
        document.body.removeChild(textArea);
    }

    // Initialize on page load
    // Deep-link helper: when the dashboard is loaded with `?cert=<domain>`
    // in the query string (typically because the user clicked a cert
    // entry on /activity), open the detail panel for that domain once
    // the initial cert list has rendered. Silently no-ops on
    // unparseable URLs / missing param / unknown domain — openCertDetail
    // itself handles the not-found case via showMessage.
    function maybeOpenCertFromQuery() {
        try {
            var params = new URLSearchParams(window.location.search);
            var domain = params.get('cert');
            if (domain) openCertDetail(domain);
        } catch (e) { /* old browser, skip */ }
    }

    // ⌘K jump-and-flash: scroll the named row into view and pulse it. Distinct
    // from ?cert= (which opens the detail panel) — flashing just locates the row
    // so the user can act on it. Returns false if the row is absent or hidden
    // (e.g. the client view is active), so the caller can fall back to a reload.
    function flashCertRow(domain) {
        if (!domain) return false;
        var index = filteredCertificates.findIndex(function (cert) { return cert.domain === domain; });
        if (index !== -1 && Math.floor(index / certificatePageSize) + 1 !== certificatePage) {
            certificatePage = Math.floor(index / certificatePageSize) + 1;
            filterCertificates();
        }
        // Match by reading data-row-domain directly instead of interpolating the
        // (user-derived) domain into a CSS selector — no escaping subtleties, no
        // injection surface.
        var row = null;
        var rows = document.querySelectorAll('#certificatesList tr[data-row-domain]');
        for (var i = 0; i < rows.length; i++) {
            if (rows[i].getAttribute('data-row-domain') === domain) { row = rows[i]; break; }
        }
        if (!row || row.offsetParent === null) return false;
        row.scrollIntoView({ behavior: 'smooth', block: 'center' });
        row.classList.remove('cmd-flash');
        void row.offsetWidth;            // reflow so the animation restarts on repeat jumps
        row.classList.add('cmd-flash');
        setTimeout(function () { row.classList.remove('cmd-flash'); }, 1900);
        return true;
    }

    // Cross-page jump-and-flash: the palette navigates to /?flash=<domain> when
    // the user isn't already on the dashboard. Flash once, then strip the param
    // so a refresh doesn't re-trigger it.
    function maybeFlashCertFromQuery() {
        try {
            var params = new URLSearchParams(window.location.search);
            var domain = params.get('flash');
            if (!domain) return;
            params.delete('flash');
            var qs = params.toString();
            history.replaceState(null, '', window.location.pathname + (qs ? '?' + qs : '') + window.location.hash);
            flashCertRow(domain);
        } catch (e) { /* old browser, skip */ }
    }

    document.addEventListener('DOMContentLoaded', function () {
        var pageSize = document.getElementById('certificatePageSize');
        if (pageSize) pageSize.value = String(certificatePageSize);
        // Before the first draw, so the list opens on the filter in the URL.
        statusFilterFromQuery();
        // Resolve the caller's role first so the initial cert list can
        // already render with the right buttons hidden — avoids the
        // viewer briefly seeing admin-only controls before they vanish.
        // The settings and the DNS accounts first, too: an empty list shows
        // the steps setup still needs, built from them, and is drawn once
        // with them rather than drawn and then rewritten under the reader.
        var setupRead = Promise.all([loadProviderAccounts(), loadCAProviders()]);
        // Every drawing of the list waits for this, the one ordering an edit
        // relies on (#1465): its CA and account choices are read when it starts.
        var initialRead = Promise.all([refreshCurrentRole(), setupRead]);
        initialRead.then(function () {
            loadCertificates().then(function () {
                maybeOpenCertFromQuery();
                maybeFlashCertFromQuery();
                // After the list is on screen, re-attach to anything the
                // server is still working on (#399).
                adoptInFlightJobs();
            });
        });

        // Status filtering is driven by the chips (onclick -> setStatusFilter);
        // free-text search moved to the ⌘K palette. No select listener needed.
        document.getElementById('domain').addEventListener('input', updateDnsAliasHelp);
        document.getElementById('domain').addEventListener('input', applyIpAddressMode);
        // An error written under the domain goes once what it was about changes.
        document.getElementById('domain').addEventListener('input', clearDomainError);
        ['challenge_type_select', 'wildcard-cert'].forEach(function (id) {
            document.getElementById(id).addEventListener('change', clearDomainError);
        });
        document.getElementById('san_domains').addEventListener('input', updateDnsAliasHelp);
        initSanEditor();
        initCsrPanel();
        document.getElementById('wildcard-cert').addEventListener('change', updateDnsAliasHelp);
        document.getElementById('dns_alias_domain').addEventListener('input', updateDnsAliasHelp);
        document.getElementById('check_dns_alias_button').addEventListener('click', checkDnsAliasFromForm);
        ['domain', 'san_domains'].forEach(function (id) {
            document.getElementById(id).addEventListener('input', scheduleCaaCheck);
        });
        ['wildcard-cert', 'ca_provider_select', 'challenge_type_select'].forEach(function (id) {
            document.getElementById(id).addEventListener('change', scheduleCaaCheck);
        });
        updateDnsAliasHelp();

        // Close modal on outside click
        document.getElementById('curlModal').addEventListener('click', function (e) {
            if (e.target === this) {
                this.classList.add('hidden');
            }
        });

        // Listen for certificate updates from other pages (e.g., settings page)
        try {
            if (typeof BroadcastChannel !== 'undefined') {
                var channel = new BroadcastChannel('certmate_updates');
                channel.addEventListener('message', function (event) {
                    if (event.data && event.data.type === 'certificates_restored') {
                        addDebugLog('Certificates updated from another page - refreshing list...', 'info');
                        setTimeout(function () {
                            initialRead.then(loadCertificates);
                            showMessage('Certificate list refreshed - certificates have been restored!', 'success');
                        }, 1000);
                    }
                });
            }

            window.addEventListener('storage', function (event) {
                if (event.key === 'certificates_updated') {
                    addDebugLog('Certificates updated detected - refreshing list...', 'info');
                    setTimeout(function () {
                        initialRead.then(loadCertificates);
                        showMessage('Certificate list refreshed - certificates have been updated!', 'success');
                    }, 1000);
                    localStorage.removeItem('certificates_updated');
                }
            });

        } catch (e) {
            // Cross-page communication not available
        }

        setupCacheSettingsListener();
    });

    // Export every existing certificate in the list as one ZIP (batch-download
    // web endpoint). Wired to the list-actions icon group.
    function exportAllCertificates() {
        var domains = (allCertificates || [])
            .filter(function (c) { return c && c.exists; })
            .map(function (c) { return c.domain; });
        if (!domains.length) { showMessage('No certificates to export', 'info'); return; }
        fetch('/api/web/certificates/download/batch', {
            method: 'POST', headers: API_HEADERS, body: JSON.stringify({ domains: domains })
        }).then(function (response) {
            if (!response.ok) {
                return response.json().then(function (e) { throw new Error((e && e.error) || 'Export failed'); });
            }
            return response.blob();
        }).then(function (blob) {
            var url = window.URL.createObjectURL(blob);
            var a = document.createElement('a');
            a.href = url; a.download = 'certificates.zip';
            document.body.appendChild(a); a.click(); document.body.removeChild(a);
            window.URL.revokeObjectURL(url);
            showMessage('Exported ' + domains.length + ' certificate' + (domains.length === 1 ? '' : 's') + ' as ZIP', 'success');
        }).catch(function (error) {
            showMessage((error && error.message) || 'Failed to export certificates', 'error');
        });
    }

    // Expose functions needed by HTML onclick handlers and SSE
    window.loadCertificates = loadCertificates;
    window.reissueKeyless = reissueKeyless;
    window.exportAllCertificates = exportAllCertificates;
    window.openCertDetail = openCertDetail;
    window.startEditReissue = startEditReissue;
    window.resetCertificateImport = resetCertificateImport;
    window.toggleCertificateImport = toggleCertificateImport;
    window.changeCertificatePage = changeCertificatePage;
    window.changeCertificatePageSize = changeCertificatePageSize;
    window.openReplaceCertificate = openReplaceCertificate;
    window.closeReplaceCertificate = closeReplaceCertificate;
    window.submitReplaceCertificate = submitReplaceCertificate;
    window.cancelEditReissue = cancelEditReissue;
    window.closeCertDetail = closeCertDetail;
    window.renewCertificate = renewCertificate;
    window.toggleAutoRenew = toggleAutoRenew;
    window.deleteCertificate = deleteCertificate;
    window.runDeployHooks = runDeployHooks;
    window.downloadCertificate = downloadCertificate;
    window.copyCurlCommand = copyCurlCommand;
    window.checkDeploymentStatus = checkDeploymentStatus;
    window.closeCurlModal = closeCurlModal;
    window.copyFromModal = copyFromModal;
    window.clearFilters = clearFilters;
    window.setStatusFilter = setStatusFilter;
    window.setTagFilter = setTagFilter;
    window.sortCertificates = sortCertificates;
    window.filterCertificates = filterCertificates;
    window.toggleDebugConsole = toggleDebugConsole;
    window.clearDebugConsole = clearDebugConsole;
    window.showCacheStats = showCacheStats;
    window.invalidateAllCache = invalidateAllCache;
    window.checkAllDeploymentStatuses = checkAllDeploymentStatuses;
    window.toggleAdvancedOptions = toggleAdvancedOptions;
    window.toggleCertKeyOptions = toggleCertKeyOptions;
    window.toggleDnsProviderVisibility = toggleDnsProviderVisibility;
    window.updateAccountSelection = updateAccountSelection;
    window.updateCAProviderInfo = updateCAProviderInfo;
    window.loadCAProviders = loadCAProviders;
    window.loadProviderAccounts = loadProviderAccounts;
    window.updateDnsAliasHelp = updateDnsAliasHelp;
    window.checkDnsAliasForCertificate = checkDnsAliasForCertificate;
    window.copyAliasValueToClipboard = copyAliasValueToClipboard;
    window.retryCreateJob = retryCreateJob;
    window.dismissPendingJob = dismissPendingJob;
    window.discardPendingReissue = discardPendingReissue;
    window.saveReissueForLater = saveReissueForLater;
    window.flashCertRow = flashCertRow;
    window.setCertificateSearch = setCertificateSearch;
    // What the page's controls may ask for by name (`data-click`, `data-change`,
    // `data-input`): see CertMate.actions in certmate.js.
    CertMate.globalActions([
        'cancelEditReissue', 'changeCertificatePage', 'changeCertificatePageSize',
        'checkAllDeploymentStatuses', 'checkDnsAliasForCertificate',
        'clearDebugConsole', 'clearFilters', 'closeCertDetail', 'closeReplaceCertificate', 'copyAliasValueToClipboard',
        'copyCurlCommand', 'copyDetailDomain', 'copyFromModal', 'deleteCertificate',
        'discardPendingReissue', 'dismissPendingJob', 'downloadCertificate', 'exportAllCertificates',
        'invalidateAllCache', 'loadCertificates', 'openReplaceCertificate', 'reissueKeyless', 'renewCertificate',
        'retryCreateJob', 'runDeployHooks', 'saveReissueForLater', 'setCertificateSearch', 'setStatusFilter', 'showCacheStats',
        'sortCertificates', 'startEditReissue', 'submitReplaceCertificate', 'toggleCertificateImport', 'toggleAdvancedOptions', 'toggleAutoRenew',
        'toggleCertKeyOptions', 'toggleDebugConsole', 'toggleDnsProviderVisibility',
        'updateAccountSelection', 'updateCAProviderInfo'
    ]);
    CertMate.actions({
        // A row of the list opens its certificate; the name is on the row.
        openCertRow: function (el) { openCertDetail(el.closest('[data-row-domain]').getAttribute('data-row-domain')); },
        // "Check now" in the detail panel: past the cache, with the button to spin.
        checkDeploymentStatusNow: function (domain, button) { return checkDeploymentStatus(domain, button, true); }
    });
})();
