/**
 * Client Certificate Management — static/js/client-certs.js
 * Loaded on the unified certificates page (client tab).
 */
(function() {
    'use strict';

    // Markup built as DOM nodes (CertMate.el): no value is parsed as HTML.
    function dom(tag, attrs, children) { return CertMate.el(tag, attrs, children); }
    var currentCertId = null;
    // What had focus when the details dialog opened: focus goes back there
    // when it closes (P14).
    var certModalOpener = null;
    var certificatesData = [];
    var ccPage = 1;
    var ccPageSize = 25;
    try {
        var savedSize = Number(localStorage.getItem('client-certificate-page-size'));
        if ([25, 50, 100].indexOf(savedSize) !== -1) ccPageSize = savedSize;
    } catch (e) { /* storage unavailable */ }
    var ccCurrentUsage = '';   // '' = all — driven by the usage filter chips
    var ccCurrentStatus = '';  // '' = all — driven by the status filter chips
    var _initialized = false;

    // The chips are remembered across page loads, and "Active" is the
    // starting point: a client CA accumulates revoked and short-lived
    // certificates quickly, and a list that opens on all of them — and
    // snapped back to all of them after every revoke — meant re-clicking
    // the same chip between each action (#562).
    var CC_FILTER_KEY = 'cm.clientTab.filters';

    function ccRememberFilters() {
        try {
            localStorage.setItem(CC_FILTER_KEY, JSON.stringify({ status: ccCurrentStatus, usage: ccCurrentUsage }));
        } catch (e) { /* private mode / quota: a preference, not a feature */ }
    }

    function ccRestoreFilters() {
        var status = 'active', usage = '';
        try {
            var saved = JSON.parse(localStorage.getItem(CC_FILTER_KEY) || 'null');
            if (saved && typeof saved === 'object') {
                if (['', 'active', 'revoked'].indexOf(saved.status) !== -1) status = saved.status;
                if (typeof saved.usage === 'string') usage = saved.usage;
            }
        } catch (e) { /* fall through to the defaults */ }
        ccCurrentStatus = status;
        ccCurrentUsage = usage;
        ccPressChips();
    }

    function ccPressChips() {
        document.querySelectorAll('[data-cc-status-chip]').forEach(function (chip) {
            chip.setAttribute('aria-pressed', chip.getAttribute('data-cc-status-chip') === ccCurrentStatus ? 'true' : 'false');
        });
        document.querySelectorAll('[data-cc-usage-chip]').forEach(function (chip) {
            chip.setAttribute('aria-pressed', chip.getAttribute('data-cc-usage-chip') === ccCurrentUsage ? 'true' : 'false');
        });
    }

    // Public init — called when client tab becomes visible
    window.initClientCerts = function() {
        if (_initialized) return;
        _initialized = true;
        ccRestoreFilters();
        document.getElementById('clientCertificatePageSize').value = String(ccPageSize);
        ccLoadStatistics();
        ccLoadCertificates();
        ccSetupEventListeners();
    };

    function ccSetupEventListeners() {
        var singleBtn = document.getElementById('singleTabBtn');
        var batchBtn = document.getElementById('batchTabBtn');
        if (singleBtn) singleBtn.addEventListener('click', function() { ccSwitchTab('single'); });
        if (batchBtn) batchBtn.addEventListener('click', function() { ccSwitchTab('batch'); });
        if (singleBtn) singleBtn.addEventListener('keydown', ccTabKeydown);
        if (batchBtn) batchBtn.addEventListener('keydown', ccTabKeydown);

        var form = document.getElementById('createClientCertForm');
        if (form) form.addEventListener('submit', ccHandleCreateCert);

        var dropZone = document.getElementById('dropZone');
        if (dropZone) {
            dropZone.addEventListener('click', function() { document.getElementById('csvFile').click(); });
            dropZone.addEventListener('dragover', function(e) {
                e.preventDefault();
                dropZone.classList.add('border-primary', 'bg-blue-50', 'dark:bg-blue-900/20');
            });
            dropZone.addEventListener('dragleave', function() {
                dropZone.classList.remove('border-primary', 'bg-blue-50', 'dark:bg-blue-900/20');
            });
            dropZone.addEventListener('drop', function(e) {
                e.preventDefault();
                dropZone.classList.remove('border-primary', 'bg-blue-50', 'dark:bg-blue-900/20');
                var file = e.dataTransfer.files[0];
                if (file && file.name.endsWith('.csv')) ccHandleCSVFile(file);
            });
        }
        var csvInput = document.getElementById('csvFile');
        if (csvInput) csvInput.addEventListener('change', function(e) {
            if (e.target.files[0]) ccHandleCSVFile(e.target.files[0]);
        });

        var submitBatchBtn = document.getElementById('submitBatchBtn');
        if (submitBatchBtn) submitBatchBtn.addEventListener('click', ccHandleBatchSubmit);
        // Status/usage filtering is driven by the header chips (onclick ->
        // ccSetStatusFilter / ccSetUsageFilter); no select listeners needed.
    }

    function ccLoadStatistics() {
        fetch('/api/client-certs/stats')
            .then(function(r) { return r.json(); })
            .then(function(stats) {
                var el = function(id) { return document.getElementById(id); };
                // A count and its colour together, muted at zero as on the
                // Server strip (P65): "0 Revoked" was red and "0 Active" green.
                var counter = function (id, value, earned) {
                    var node = el(id);
                    if (!node) return;
                    node.textContent = value;
                    node.classList.toggle('text-muted', value === 0);
                    node.classList.toggle(earned, value > 0);
                };
                if (el('totalCount')) el('totalCount').textContent = stats.total || 0;
                counter('activeCount', stats.active || 0, 'text-success-fg');
                counter('revokedCount', stats.revoked || 0, 'text-danger-fg');
                // Status filter chip counts (mirror the server chips).
                var setChipCount = function (k, v) { var c = document.querySelector('[data-cc-status-count="' + k + '"]'); if (c) { c.textContent = v; } };
                setChipCount('all', stats.total || 0);
                setChipCount('active', stats.active || 0);
                setChipCount('revoked', stats.revoked || 0);
                var byUsage = stats.by_usage || {};
                var usageText = Object.entries(byUsage).map(function(e) { return e[1] + ' ' + e[0]; }).join(', ') || 'No certs';
                // The strip value truncates to one line; keep the full breakdown
                // available on hover.
                if (el('usageBreakdown')) { el('usageBreakdown').textContent = usageText; el('usageBreakdown').title = usageText; }
            })
            .catch(function(e) { console.error('Error loading client cert statistics:', e); });
    }

    // Every (re)load applies the current chips, so a revoke or renew that
    // refreshes the list lands back in the same view (#562).
    function ccLoadCertificates() {
        return fetch('/api/client-certs')
            .then(function(r) { return r.json(); })
            .then(function(data) {
                certificatesData = data.certificates || [];
                ccRenderCertificates();
            })
            .catch(function(e) { console.error('Error loading client certificates:', e); });
    }

    function ccRenderCertificates() {
        var tbody = document.getElementById('certTableBody');
        if (!tbody) return;
        // The table, its header and its pager wait for the first list, while
        // the loading line says so (see _client_certs.html).
        var loading = document.getElementById('clientCertificatesLoading');
        if (loading) loading.classList.add('hidden');
        var table = document.getElementById('clientCertificatesTable');
        if (table) table.classList.remove('hidden');
        var head = document.getElementById('clientCertificatesHead');
        if (head) head.classList.remove('invisible');
        var pager = document.getElementById('clientCertificatePager');
        if (pager) pager.classList.remove('invisible');
        // The chips filter what was loaded, before pagination; free-text CN/email
        // search lives in the global ⌘K palette.
        var filtered = ccApplySort(certificatesData.filter(function (cert) {
            var usage = !ccCurrentUsage || cert.cert_usage === ccCurrentUsage;
            var status = !ccCurrentStatus || (ccCurrentStatus === 'active' && !cert.revoked) ||
                (ccCurrentStatus === 'revoked' && cert.revoked);
            return usage && status;
        }));
        var pages = Math.max(1, Math.ceil(filtered.length / ccPageSize));
        ccPage = Math.max(1, Math.min(ccPage, pages));
        var start = (ccPage - 1) * ccPageSize;
        var visible = filtered.slice(start, start + ccPageSize);
        var summary = document.getElementById('clientCertificatePageSummary');
        if (summary) summary.textContent = filtered.length
            ? (start + 1) + '–' + (start + visible.length) + ' of ' + filtered.length : '0 certificates';
        var previous = document.getElementById('clientCertificatePreviousPage');
        var next = document.getElementById('clientCertificateNextPage');
        if (previous) previous.disabled = ccPage <= 1;
        if (next) next.disabled = ccPage >= pages;
        if (filtered.length === 0) {
            // Distinguish "none exist yet" (offer a CTA) from "none match the
            // active usage/status filter" (offer a reorientation hint). A filter
            // only explains an empty list when there is something for it to
            // hide: the list opens with "Active" pressed (#562), and with no
            // certificate at all that read as filtered, so a fresh instance
            // never showed the button that creates the first one.
            var isFiltered = certificatesData.length > 0 && (ccCurrentUsage || ccCurrentStatus);
            if (isFiltered) {
                tbody.innerHTML = '<tr><td colspan="7" class="px-6 py-12">' +
                    '<div class="mx-auto max-w-sm text-center">' +
                    '<div class="mx-auto h-14 w-14 flex items-center justify-center bg-surface-2 rounded-full mb-3"><i class="fas fa-filter text-gray-400 text-xl" aria-hidden="true"></i></div>' +
                    '<h3 class="tracking-[-0.02em] text-base font-medium text-foreground mb-1">No matching client certificates</h3>' +
                    '<p class="text-sm text-muted">Try a different usage or status filter.</p>' +
                    '</div></td></tr>';
            } else {
                tbody.innerHTML = '<tr><td colspan="7" class="px-6 py-12">' +
                    '<div class="mx-auto max-w-sm text-center">' +
                    '<div class="mx-auto h-16 w-16 flex items-center justify-center bg-info-surface rounded-full mb-4"><i class="fas fa-id-card text-blue-500 text-2xl" aria-hidden="true"></i></div>' +
                    '<h3 class="tracking-[-0.02em] text-lg font-medium text-foreground mb-2">No client certificates yet</h3>' +
                    '<p class="text-muted mb-6">Issue mTLS / client identity certificates for VPN access, API authentication, or user login.</p>' +
                    '<button type="button"' + CertMate.does('click', 'openCertDrawer', ['client']) + 'class="btn btn-primary"><i class="fas fa-plus mr-2" aria-hidden="true"></i>New Client Certificate</button>' +
                    '</div></td></tr>';
            }
            return;
        }

        tbody.replaceChildren(CertMate.fragment(visible.map(function(cert) {
            var expiresDate = new Date(cert.expires_at);
            var createdDate = new Date(cert.created_at);
            var isExpiringSoon = expiresDate - new Date() < 30 * 24 * 60 * 60 * 1000;
            // Match the server table's coloured left border: revoked = red,
            // expiring-soon = amber, otherwise green (see .health-* in input.css).
            var healthClass = cert.revoked ? 'health-expired' : (isExpiringSoon ? 'health-warning' : 'health-valid');
            var cn = cert.common_name == null ? '' : String(cert.common_name);
            var id = cert.identifier == null ? '' : String(cert.identifier);
            // The status is the one status pill; the usage beside it stays a
            // square tag (#1511, P68): they had the same shape. It is shown
            // twice (under the name below md, in its column above).
            var statusPill = function () {
                return cert.revoked
                    ? CertMate.statusBadgeNode('danger', 'fa-ban', 'Revoked')
                    : CertMate.statusBadgeNode('success', 'fa-check-circle', 'Active');
            };
            var actionButton = function (action, hover, title, icon) {
                return dom('button', {
                    type: 'button', 'data-cc-action': action, 'data-id': id,
                    class: 'p-1.5 text-muted ' + hover + ' rounded hover:bg-hover', title: title, 'aria-label': title + ' ' + cn
                }, dom('i', {class: 'fas ' + icon, 'aria-hidden': 'true'}));
            };

            // A native row, so a screen reader walks the list as a table (P13):
            // the name is the button that opens the detail dialog, and a click
            // anywhere else on the row opens it too, for the mouse. The action
            // buttons stopPropagation so they don't also open it.
            //
            // Below md the row is the name and the expiry, with the status
            // under the name: Status and Actions were past the right edge of
            // a phone, in a scroll box that shows no scrollbar (P10). Renew
            // and Revoke are in the detail dialog the name opens.
            return dom('tr', {'data-cc-id': id, class: healthClass + ' cursor-pointer hover:bg-blue-50/40 dark:hover:bg-blue-900/10 transition-colors'}, [
                dom('td', {class: 'px-4 md:px-6 py-4 text-sm font-medium text-foreground cm-mono'}, [
                    dom('button', {type: 'button', 'data-cc-action': 'view', 'data-id': id, class: 'text-left break-all md:break-normal hover:underline', 'aria-label': 'View details for ' + cn}, cn),
                    dom('div', {class: 'md:hidden mt-2 font-sans'}, statusPill())
                ]),
                dom('td', {class: 'px-6 py-4 text-sm text-muted hidden md:table-cell'}, cert.email || '-'),
                dom('td', {class: 'px-6 py-4 text-sm hidden lg:table-cell'},
                    dom('span', {class: 'px-2 py-1 bg-info-surface text-info-strong rounded text-xs font-medium whitespace-nowrap'}, cert.cert_usage)),
                dom('td', {class: 'px-6 py-4 text-sm text-muted hidden lg:table-cell whitespace-nowrap'}, CertMate.formatDate(createdDate)),
                dom('td', {class: 'px-4 md:px-6 py-4 text-sm whitespace-nowrap ' + (isExpiringSoon ? 'text-warning-fg font-semibold' : 'text-muted')}, CertMate.formatDate(expiresDate)),
                dom('td', {class: 'px-6 py-4 text-sm hidden md:table-cell'}, statusPill()),
                dom('td', {class: 'px-6 py-4 text-sm text-right hidden md:table-cell'},
                    dom('div', {class: 'flex items-center justify-end gap-1'}, [
                        actionButton('details', 'hover:text-blue-600 dark:hover:text-blue-400', 'Details', 'fa-eye'),
                        !cert.revoked ? actionButton('revoke', 'hover:text-red-600 dark:hover:text-red-400', 'Revoke', 'fa-ban') : null,
                        actionButton('renew', 'hover:text-green-600 dark:hover:text-green-400', 'Renew', 'fa-sync-alt')
                    ]))
            ]);
        })));

        tbody.querySelectorAll('button[data-cc-action]').forEach(function(btn) {
            btn.addEventListener('click', function(e) {
                e.stopPropagation();  // don't also trigger the row-open handler
                var id = btn.dataset.id;
                switch (btn.dataset.ccAction) {
                    case 'view':
                    case 'details': ccShowCertDetails(id); break;
                    case 'revoke': ccRevokeCert(id); break;
                    case 'renew': ccRenewCert(id); break;
                }
            });
        });

        tbody.querySelectorAll('tr[data-cc-id]').forEach(function(tr) {
            tr.addEventListener('click', function() { ccShowCertDetails(tr.dataset.ccId); });
        });
    }

    // Sort state + comparator for the client-cert table (mirrors the server
    // table). Dates sort chronologically; status sorts Active-before-Revoked;
    // everything else is a case-insensitive string compare.
    var ccSort = { field: 'expires_at', dir: 'asc' };

    function ccApplySort(list) {
        var f = ccSort.field, dir = ccSort.dir === 'asc' ? 1 : -1;
        return list.slice().sort(function(a, b) {
            if (f === 'created_at' || f === 'expires_at') {
                return dir * ((new Date(a[f]).getTime() || 0) - (new Date(b[f]).getTime() || 0));
            }
            if (f === 'status') {
                return dir * ((a.revoked ? 1 : 0) - (b.revoked ? 1 : 0));
            }
            var av = (a[f] || '').toString().toLowerCase();
            var bv = (b[f] || '').toString().toLowerCase();
            return dir * av.localeCompare(bv);
        });
    }

    window.ccSortCertificates = function(field) {
        ccPage = 1;
        if (ccSort.field === field) {
            ccSort.dir = ccSort.dir === 'asc' ? 'desc' : 'asc';
        } else {
            ccSort.field = field; ccSort.dir = 'asc';
        }
        document.querySelectorAll('[id^="cc-sort-icon-"]').forEach(function(i) { i.className = 'fas fa-sort ml-1 text-gray-400'; });
        document.querySelectorAll('[id^="cc-sort-th-"]').forEach(function(th) { th.setAttribute('aria-sort', 'none'); });
        var ic = document.getElementById('cc-sort-icon-' + field);
        if (ic) ic.className = 'fas fa-sort-' + (ccSort.dir === 'asc' ? 'up' : 'down') + ' ml-1 text-primary';
        var th = document.getElementById('cc-sort-th-' + field);
        if (th) th.setAttribute('aria-sort', ccSort.dir === 'asc' ? 'ascending' : 'descending');
        ccRenderCertificates();
    };

    function ccSwitchTab(tab) {
        var singleForm = document.getElementById('createClientCertForm');
        var batchForm = document.getElementById('batchForm');
        var singleBtn = document.getElementById('singleTabBtn');
        var batchBtn = document.getElementById('batchTabBtn');
        if (!singleForm || !batchForm) return;

        var singleActive = tab === 'single';
        if (singleActive) {
            singleForm.classList.remove('hidden');
            batchForm.classList.add('hidden');
            singleBtn.classList.add('border-primary', 'text-primary');
            singleBtn.classList.remove('border-transparent', 'text-gray-600', 'dark:text-gray-300');
            batchBtn.classList.remove('border-primary', 'text-primary');
            batchBtn.classList.add('border-transparent', 'text-gray-600', 'dark:text-gray-300');
        } else {
            singleForm.classList.add('hidden');
            batchForm.classList.remove('hidden');
            batchBtn.classList.add('border-primary', 'text-primary');
            batchBtn.classList.remove('border-transparent', 'text-gray-600', 'dark:text-gray-300');
            singleBtn.classList.remove('border-primary', 'text-primary');
            singleBtn.classList.add('border-transparent', 'text-gray-600', 'dark:text-gray-300');
        }
        // Keep ARIA state and the roving tabindex in sync with the visual state.
        singleBtn.setAttribute('aria-selected', singleActive ? 'true' : 'false');
        batchBtn.setAttribute('aria-selected', singleActive ? 'false' : 'true');
        singleBtn.setAttribute('tabindex', singleActive ? '0' : '-1');
        batchBtn.setAttribute('tabindex', singleActive ? '-1' : '0');
    }

    // WAI-ARIA tabs keyboard nav for the single/bulk client-cert tabs.
    function ccTabKeydown(event) {
        if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight' &&
            event.key !== 'Home' && event.key !== 'End') return;
        event.preventDefault();
        // Two tabs: Left/Home -> single, Right/End -> batch.
        var goSingle = (event.key === 'ArrowLeft' || event.key === 'Home');
        ccSwitchTab(goSingle ? 'single' : 'batch');
        var target = document.getElementById(goSingle ? 'singleTabBtn' : 'batchTabBtn');
        if (target) target.focus();
    }

    function ccHandleCreateCert(e) {
        e.preventDefault();
        var data = {
            common_name: document.getElementById('commonName').value,
            email: document.getElementById('email').value,
            organization: document.getElementById('organization').value,
            cert_usage: document.getElementById('certUsage').value,
            days_valid: parseInt(document.getElementById('daysValid').value),
            generate_key: document.getElementById('generateKey').checked,
            notes: document.getElementById('notes').value
        };
        // "rsa:3072", "ecdsa:secp384r1", or "" for the settings' default (#1421).
        var shape = (document.getElementById('clientKeyShape') || {}).value || '';
        if (data.generate_key && shape) {
            var parts = shape.split(':');
            data.key_type = parts[0];
            if (parts[0] === 'rsa') { data.key_size = parseInt(parts[1], 10); }
            else { data.elliptic_curve = parts[1]; }
        }
        if (!data.generate_key) {
            data.csr = (document.getElementById('csrPem').value || '').trim();
            if (!data.csr) {
                CertMate.toast('Paste a CSR, or tick "Generate private key".', 'error');
                return;
            }
        }

        // Mirror the server dashboard's create flow: lock the submit button so
        // a double-click can't fire two issuances, close the shared creation
        // drawer on success, and surface the real reason from the API's
        // { error, message } envelope instead of a fixed "Error creating"
        // string that hid what went wrong.
        var form = e.target;
        var submitBtn = e.submitter || form.querySelector('button[type="submit"]');
        var restoreSubmit = submitBtn ? CertMate.keepContent(submitBtn) : null;
        if (submitBtn) {
            submitBtn.disabled = true;
            submitBtn.innerHTML = '<i aria-hidden="true" class="fas fa-spinner fa-spin mr-2"></i>Creating...';
        }

        fetch('/api/client-certs/create', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(data)
        }).then(function(response) {
            return response.json().catch(function() { return {}; }).then(function(body) {
                if (response.ok) {
                    CertMate.toast('Client certificate created!', 'success');
                    form.reset();
                    if (typeof window.closeCertDrawer === 'function') window.closeCertDrawer();
                    ccLoadCertificates();
                    ccLoadStatistics();
                } else {
                    CertMate.toast(body.error || body.message || 'Error creating certificate', 'error');
                }
            });
        }).catch(function() {
            CertMate.toast('Error creating certificate', 'error');
        }).finally(function() {
            if (submitBtn) {
                submitBtn.disabled = false;
                if (restoreSubmit) restoreSubmit();
            }
        });
    }

    function ccHandleBatchSubmit() {
        if (!window.csvData || !window.csvData.rows || window.csvData.rows.length === 0) {
            CertMate.toast('No CSV data to upload', 'warning');
            return;
        }
        var btn = document.getElementById('submitBatchBtn');
        if (btn) btn.disabled = true;

        fetch('/api/client-certs/batch', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                headers: window.csvData.headers,
                rows: window.csvData.rows
            })
        }).then(function(response) {
            return response.json().then(function(body) {
                return { ok: response.ok, body: body };
            });
        }).then(function(res) {
            if (res.ok) {
                var b = res.body || {};
                var msg = (b.successful || 0) + '/' + (b.total || 0) + ' certificates created';
                if (b.failed) msg += ' (' + b.failed + ' failed)';
                CertMate.toast(msg, b.failed ? 'warning' : 'success');
                document.getElementById('csvPreview').classList.add('hidden');
                document.getElementById('submitBatchBtn').classList.add('hidden');
                document.getElementById('csvFile').value = '';
                window.csvData = null;
                ccLoadCertificates();
                ccLoadStatistics();
            } else {
                var err = (res.body && (res.body.message || res.body.error)) || 'Batch upload failed';
                CertMate.toast(err, 'error');
            }
        }).catch(function() {
            CertMate.toast('Batch upload failed', 'error');
        }).finally(function() {
            if (btn) btn.disabled = false;
        });
    }

    function ccHandleCSVFile(file) {
        if (file.size > 5 * 1024 * 1024) {
            CertMate.toast('CSV file too large (max 5 MB)', 'warning');
            return;
        }
        var reader = new FileReader();
        reader.onload = function(e) {
            var rows = e.target.result.split('\n').map(function(l) { return l.split(',').map(function(c) { return c.trim(); }); });
            var headers = rows[0];
            var dataRows = rows.slice(1).filter(function(r) { return r[0]; });

            document.getElementById('headerRow').replaceChildren(CertMate.fragment(headers.map(function(h) { return dom('th', {class: 'px-3 py-2 text-left'}, h); })));
            document.getElementById('previewBody').replaceChildren(CertMate.fragment(dataRows.map(function(row) {
                return dom('tr', {class: 'border-t'}, row.map(function(c) { return dom('td', {class: 'px-3 py-2 text-label'}, c); }));
            })));
            document.getElementById('rowCount').textContent = dataRows.length;
            document.getElementById('csvPreview').classList.remove('hidden');
            document.getElementById('submitBatchBtn').classList.remove('hidden');
            document.getElementById('certCountText').textContent = ' ' + dataRows.length + ' Certificates';
            window.csvData = { headers: headers, rows: dataRows };
        };
        reader.readAsText(file);
    }

    // Status/usage filter chips — the clicked chip becomes aria-pressed; the
    // rest reset. ccCurrent{Status,Usage} are the source of truth read below.
    function ccSetStatusFilter(value) {
        ccPage = 1;
        ccCurrentStatus = value;
        ccPressChips();
        ccRememberFilters();
        ccRenderCertificates();
    }
    function ccSetUsageFilter(value) {
        ccPage = 1;
        ccCurrentUsage = value;
        ccPressChips();
        ccRememberFilters();
        ccRenderCertificates();
    }
    function ccRefresh() {
        ccLoadStatistics();
        ccLoadCertificates();
    }
    window.ccSetStatusFilter = ccSetStatusFilter;
    window.ccSetUsageFilter = ccSetUsageFilter;
    window.ccRefresh = ccRefresh;

    // Command-palette jump-and-flash: locate a client cert by common name,
    // clear any filter that would hide it, page to it, and pulse the row. The
    // client-side mirror of dashboard.js flashCertRow. The palette passes the
    // common name, but rows key on the identifier, so map one to the other.
    // Returns false when no such cert is loaded, so the caller can fall back.
    window.flashClientCertRow = function (cn) {
        if (!cn) return false;
        var cert = certificatesData.find(function (c) { return c.common_name === cn; });
        if (!cert) return false;
        // Show everything so the target can't be filtered out, and keep the chips in sync.
        ccCurrentStatus = '';
        ccCurrentUsage = '';
        ccPressChips();
        var ordered = ccApplySort(certificatesData.slice());
        var index = ordered.findIndex(function (c) { return c.identifier === cert.identifier; });
        if (index !== -1) ccPage = Math.floor(index / ccPageSize) + 1;
        ccRenderCertificates();
        var row = null;
        var rows = document.querySelectorAll('#certTableBody tr[data-cc-id]');
        for (var i = 0; i < rows.length; i++) {
            if (rows[i].getAttribute('data-cc-id') === cert.identifier) { row = rows[i]; break; }
        }
        if (!row || row.offsetParent === null) return false;
        row.scrollIntoView({ behavior: 'smooth', block: 'center' });
        row.classList.remove('cmd-flash');
        void row.offsetWidth;            // reflow so the pulse restarts on repeat jumps
        row.classList.add('cmd-flash');
        setTimeout(function () { row.classList.remove('cmd-flash'); }, 1900);
        return true;
    };

    // The serial as openssl and a CRL print it: upper-case hex, two digits a
    // byte. The API stores it in decimal, and the decimal could not be matched
    // against `openssl x509 -serial` without converting it by hand (P71).
    // A value that is not a decimal integer is shown as it is.
    function serialHex(serial) {
        var text = String(serial == null ? '' : serial).trim();
        if (!/^\d+$/.test(text) || typeof BigInt !== 'function') return text;
        var hex = BigInt(text).toString(16).toUpperCase();
        return hex.length % 2 ? '0' + hex : hex;
    }

    function serialRow(serial) {
        var hex = serialHex(serial);
        if (!hex) return null;
        return dom('div', {class: 'flex items-start justify-between gap-4 py-2.5'}, [
            dom('dt', {class: 'text-sm text-muted flex-shrink-0', title: 'Hexadecimal, as openssl and the CRL print it'}, 'Serial'),
            dom('dd', {class: 'flex items-start gap-1 min-w-0 text-right'}, [
                dom('span', {id: 'ccSerial', class: 'text-xs font-mono font-medium text-foreground break-all'}, hex),
                dom('button', Object.assign({type: 'button'}, CertMate.doesAttrs('click', 'ccCopySerial'), {
                    class: 'flex-shrink-0 -my-1 inline-flex items-center justify-center min-w-6 min-h-6 rounded text-muted hover:text-foreground hover:bg-hover',
                    'aria-label': 'Copy serial number', title: 'Copy serial number'
                }), dom('i', {class: 'fas fa-copy text-xs', 'aria-hidden': 'true'}))
            ])
        ]);
    }

    function ccShowCertDetails(id) {
        var cert = certificatesData.find(function(c) { return c.identifier === id; });
        if (!cert) return;
        currentCertId = id;

        var expiresDate = new Date(cert.expires_at);
        var expired = expiresDate < new Date();
        var expiringSoon = !expired && (expiresDate - new Date() < 30 * 24 * 60 * 60 * 1000);
        var danger = cert.revoked || expired;
        var bannerBg = danger ? 'bg-danger-surface' : expiringSoon ? 'bg-warning-surface' : 'bg-success-surface';
        var bannerFg = danger ? 'text-danger-fg' : expiringSoon ? 'text-warning-fg' : 'text-success-fg';
        var bannerIcon = cert.revoked ? 'fa-ban' : expired ? 'fa-circle-xmark' : expiringSoon ? 'fa-triangle-exclamation' : 'fa-circle-check';
        var statusLabel = cert.revoked ? 'Revoked' : expired ? 'Expired' : expiringSoon ? 'Expiring soon' : 'Active';

        function row(label, val, mono) {
            if (val === undefined || val === null || val === '') return null;
            return dom('div', {class: 'flex items-start justify-between gap-4 py-2.5'}, [
                dom('dt', {class: 'text-sm text-muted flex-shrink-0'}, label),
                dom('dd', {class: 'text-sm font-medium text-right text-foreground min-w-0 ' + (mono ? 'font-mono text-xs break-all' : 'break-words')}, String(val))
            ]);
        }

        document.getElementById('modalContent').replaceChildren(
            // Status banner: status + expiry date integrated (mirrors the server modal)
            dom('div', {class: 'flex items-center gap-3 p-4 rounded-lg ' + bannerBg + ' mb-4'}, [
                dom('i', {'aria-hidden': 'true', class: 'fas ' + bannerIcon + ' text-2xl ' + bannerFg + ' flex-shrink-0'}),
                dom('div', {class: 'min-w-0'}, [
                    dom('div', {class: 'text-lg font-semibold ' + bannerFg}, statusLabel),
                    dom('div', {class: 'text-sm ' + bannerFg + ' opacity-80'}, (expired ? 'Expired ' : 'Expires ') + CertMate.formatDate(expiresDate))
                ])
            ]),
            dom('dl', {class: 'divide-y divide-border'}, [
                row('Common Name', cert.common_name),
                row('Email', cert.email || 'N/A'),
                row('Organization', cert.organization),
                row('Usage', cert.cert_usage),
                serialRow(cert.serial_number),
                row('Created', CertMate.formatDateTime(cert.created_at)),
                row('Identifier', cert.identifier, true)
            ]));

        var titleEl = document.getElementById('certModalTitle');
        if (titleEl) titleEl.textContent = cert.common_name || 'Certificate Details';
        var revokeEl = document.getElementById('certModalRevoke');
        if (revokeEl) revokeEl.classList.toggle('hidden', !!cert.revoked);
        var modal = document.getElementById('certModal');
        var opening = modal.classList.contains('hidden');
        if (opening) certModalOpener = document.activeElement;
        modal.classList.remove('hidden');
        if (opening && CertMate.lockScroll) CertMate.lockScroll();
        // The dialog takes focus: it used to stay on the row behind it, so the
        // next Tabs reached that row's buttons under the overlay (P14).
        var closeBtn = modal.querySelector('button[data-click="closeCertModal"]');
        if (closeBtn) closeBtn.focus();
    }

    // Global functions referenced by onclick in the partial HTML
    window.closeCertModal = function() {
        var modal = document.getElementById('certModal');
        if (modal.classList.contains('hidden')) return;  // already closed — don't double-unlock
        modal.classList.add('hidden');
        if (CertMate.unlockScroll) CertMate.unlockScroll();
        var opener = certModalOpener;
        certModalOpener = null;
        if (opener && opener.isConnected && typeof opener.focus === 'function') opener.focus();
    };
    document.addEventListener('keydown', function(e) {
        // A question asked from the dialog (Revoke) owns the Escape that
        // dismisses it; the dialog under it stays open.
        if (document.querySelector('[data-cm-overlay]')) return;
        if (e.key === 'Escape' && !document.getElementById('certModal').classList.contains('hidden')) {
            window.closeCertModal();
        }
    });

    // Fetch, then hand the bytes to the browser: a refusal (no PFX password
    // configured, viewer role on .key/.pfx) comes back as a toast with the
    // server's reason instead of a bare JSON error page (#561).
    window.downloadCertFile = function(type) {
        if (!currentCertId) return;
        if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(currentCertId)) return;
        if (['crt', 'key', 'csr', 'pfx'].indexOf(type) === -1) return;
        var id = currentCertId;
        var url = '/api/client-certs/' + encodeURIComponent(id) + '/download/' + encodeURIComponent(type);
        fetch(url, { credentials: 'same-origin' })
            .then(function(r) {
                if (r.ok) return r.blob().then(function(blob) {
                    var a = document.createElement('a');
                    var href = URL.createObjectURL(blob);
                    a.href = href;
                    a.download = id + '.' + type;
                    document.body.appendChild(a);
                    a.click();
                    a.remove();
                    setTimeout(function() { URL.revokeObjectURL(href); }, 1000);
                });
                return r.json().catch(function() { return {}; }).then(function(body) {
                    var reason = (body && (body.message || body.error)) || ('HTTP ' + r.status);
                    CertMate.toast(reason, 'error');
                });
            })
            .catch(function() { CertMate.toast('Download failed', 'error'); });
    };

    // `done` runs after a revoke or renew the server accepted: the detail
    // dialog passes its own close, so it does not stay open on a certificate
    // it no longer describes.
    function ccRevokeCert(id, done) {
        CertMate.confirm('Are you sure you want to revoke this certificate?', 'Revoke Certificate').then(function(confirmed) {
            if (!confirmed) return;
            fetch('/api/client-certs/' + id + '/revoke', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ reason: 'User requested' })
            }).then(function(response) {
                return response.json().catch(function() { return {}; }).then(function(body) {
                    if (response.ok) {
                        // A server that reads a CRL it has already fetched does not
                        // know yet (P45): say so, with the CRL to fetch.
                        CertMate.toast('Certificate revoked. A server that checks the CRL accepts it '
                            + 'until it fetches the CRL again.', 'success', null,
                            { link: { href: '/api/crl/download/pem', text: 'Download the CRL (PEM)' } });
                        if (done) done();
                        ccLoadCertificates();
                        ccLoadStatistics();
                    } else {
                        CertMate.toast(body.error || body.message || 'Error revoking certificate', 'error');
                    }
                });
            }).catch(function() {
                CertMate.toast('Error revoking certificate', 'error');
            });
        });
    }

    function ccRenewCert(id, done) {
        fetch('/api/client-certs/' + id + '/renew', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
        }).then(function(response) {
            return response.json().catch(function() { return {}; }).then(function(body) {
                if (response.ok) {
                    CertMate.toast('Certificate renewed!', 'success');
                    if (done) done();
                    ccLoadCertificates();
                    ccLoadStatistics();
                } else {
                    CertMate.toast(body.error || body.message || 'Error renewing certificate', 'error');
                }
            });
        }).catch(function() {
            CertMate.toast('Error renewing certificate', 'error');
        });
    }

    // "Generate the key for me" hides the field for a CSR; unticking it shows it.
    window.ccToggleCsrBlock = function (generateKey) {
        document.getElementById('csrBlock').classList.toggle('hidden', generateKey);
        var keyShape = document.getElementById('keyShapeBlock');
        if (keyShape) { keyShape.classList.toggle('hidden', !generateKey); }
    };

    // What the page's controls may ask for by name (`data-click`, `data-change`,
    // `data-input`): see CertMate.actions in certmate.js.
    CertMate.globalActions([
        'ccRefresh', 'ccSetStatusFilter', 'ccSetUsageFilter', 'ccSortCertificates',
        'ccToggleCsrBlock', 'closeCertModal', 'downloadCertFile'
    ]);
    CertMate.actions({
        // The detail dialog's own Renew and Revoke, for the certificate it shows.
        ccRenewShownCert: function () {
            if (currentCertId) ccRenewCert(currentCertId, window.closeCertModal);
        },
        ccRevokeShownCert: function () {
            if (currentCertId) ccRevokeCert(currentCertId, window.closeCertModal);
        },
        ccCopySerial: function () {
            var node = document.getElementById('ccSerial');
            if (!node) return;
            CertMate.copyText(node.textContent).then(function (ok) {
                CertMate.toast(ok ? 'Serial number copied' : 'Could not copy: the browser blocked the clipboard',
                    ok ? 'success' : 'error');
            });
        },
        ccChangePageSize: function (select) {
            var size = Number(select.value);
            if ([25, 50, 100].indexOf(size) === -1) return;
            ccPageSize = size;
            ccPage = 1;
            try { localStorage.setItem('client-certificate-page-size', String(size)); } catch (e) { /* browser storage unavailable: the size holds for this visit only */ }
            ccRenderCertificates();
        },
        ccChangePage: function (delta) {
            ccPage += delta;
            ccRenderCertificates();
        }
    });
})();
