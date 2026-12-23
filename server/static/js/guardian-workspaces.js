/* Guardian Workspaces parent console */
(function () {
    'use strict';

    function tr(key, fallback, params) {
        let text = fallback;
        if (window.guardianI18n) {
            const fromCatalog = window.guardianI18n(key);
            if (fromCatalog && fromCatalog !== key) {
                text = fromCatalog;
            }
        }
        if (params) {
            Object.entries(params).forEach(([name, value]) => {
                text = text.replace(new RegExp('\\{' + name + '\\}', 'g'), String(value));
            });
        }
        return text;
    }

    function esc(value) {
        if (value === null || value === undefined) return '';
        return String(value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function deepClone(value) {
        return JSON.parse(JSON.stringify(value));
    }

    function getPath(obj, path, fallback) {
        const current = String(path).split('.').reduce((acc, key) => {
            if (acc !== null && acc !== undefined && Object.prototype.hasOwnProperty.call(acc, key)) {
                return acc[key];
            }
            return undefined;
        }, obj);
        return current === undefined || current === null ? fallback : current;
    }

    function formatDate(iso) {
        if (!iso) return '—';
        const date = new Date(iso);
        if (Number.isNaN(date.getTime())) return String(iso);
        return date.toLocaleString();
    }

    function formatValue(value) {
        if (value === null || value === undefined) return '—';
        if (typeof value === 'object') return JSON.stringify(value);
        if (typeof value === 'boolean') return value ? 'yes' : 'no';
        return String(value);
    }

    function humanize(key) {
        return String(key).replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
    }

    function toneFor(value) {
        const map = {
            allowed: 'success',
            allowed_with_warning: 'warning',
            blocked: 'danger',
            held: 'secondary',
            unscanned: 'info',
            not_allowed: 'danger',
            needs_parent_review: 'warning',
            kept_paused: 'secondary',
            learning_exercise: 'info',
            redirected: 'info',
            active: 'success',
            pending: 'warning',
            expired: 'secondary',
            revoked: 'secondary',
            completed: 'success',
            failed: 'danger',
            running: 'success',
            ready: 'success',
            requested: 'warning',
            paused: 'secondary',
            stopped: 'secondary',
            deleted: 'danger',
            checked: 'success',
            vulnerable: 'warning',
            malicious: 'danger',
            recorded: 'secondary',
            applied: 'success',
        };
        return map[value] || 'secondary';
    }

    function badge(text, tone) {
        if (!text) return '';
        return '<span class="badge text-bg-' + esc(tone || 'secondary') + '">' + esc(text) + '</span>';
    }

    function showNotice(el, message, tone) {
        if (!el) return;
        el.className = 'alert alert-' + (tone || 'info');
        el.textContent = message;
        el.classList.remove('d-none');
        el.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }

    function hideNotice(el) {
        if (!el) return;
        el.classList.add('d-none');
        el.textContent = '';
    }

    async function api(url, options) {
        const opts = options || {};
        const headers = Object.assign({ Accept: 'application/json' }, opts.headers || {});
        if (opts.body !== undefined && !headers['Content-Type']) {
            headers['Content-Type'] = 'application/json';
        }
        const response = await fetch(url, {
            method: opts.method || 'GET',
            headers,
            credentials: 'same-origin',
            body: opts.body,
        });
        let data = null;
        try {
            data = await response.json();
        } catch (_err) {
            data = null;
        }
        if (!response.ok || !data || data.success === false) {
            const message = (data && data.message) || tr('js.workspaces.request_failed', 'Request failed. Please try again.');
            const error = new Error(message);
            error.code = data && data.code;
            error.details = data && data.details;
            error.status = response.status;
            throw error;
        }
        return data;
    }

    function setButtonBusy(button, busy, busyLabel, idleHtml) {
        if (!button) return;
        button.disabled = Boolean(busy);
        if (busy) {
            button.innerHTML = '<span class="spinner-border spinner-border-sm me-1" role="status" aria-hidden="true"></span>' + esc(busyLabel || tr('js.workspaces.working', 'Working...'));
        } else if (idleHtml) {
            button.innerHTML = idleHtml;
        }
    }

    /* ---------------------------------------------------------------------
     * List page
     * ------------------------------------------------------------------- */

    function renderWorkspaceCards(container, workspaces) {
        if (!workspaces.length) {
            container.innerHTML =
                '<div class="col-12"><div class="card shadow-sm"><div class="card-body text-center py-5 text-secondary">' +
                '<i class="fas fa-cubes-stacked fs-2 d-block mb-2 opacity-50"></i>' +
                '<h5>' + esc(tr('pages.workspaces.empty_title', 'No workspaces yet')) + '</h5>' +
                '<p class="mb-0 small">' + esc(tr('pages.workspaces.empty_lead', 'Create a workspace to record desired state and policy for a child. The MVP control plane does not launch containers by itself.')) + '</p>' +
                '</div></div></div>';
            return;
        }
        container.innerHTML = workspaces.map((ws) => {
            const mode = getPath(ws, 'policy.settings.presentation_mode', 'automatic');
            const profileLabel = ws.profile ? ws.profile.label : ws.profile_key;
            const childName = ws.managed_user && ws.managed_user.username ? ws.managed_user.username : '—';
            return (
                '<div class="col-md-6 col-xl-4">' +
                '<div class="card shadow-sm h-100 ws-card">' +
                '<div class="card-body d-flex flex-column">' +
                '<div class="d-flex align-items-start justify-content-between gap-2 mb-2">' +
                '<h5 class="mb-0"><a href="/workspaces/' + encodeURIComponent(ws.public_id) + '" class="text-decoration-none">' + esc(ws.name) + '</a></h5>' +
                badge(ws.state, toneFor(ws.state)) +
                '</div>' +
                '<div class="small text-secondary mb-3">' +
                '<div><i class="fas fa-user me-1"></i>' + esc(childName) + '</div>' +
                '<div><i class="fas fa-cube me-1"></i>' + esc(profileLabel) + '</div>' +
                '<div><i class="fas fa-sliders me-1"></i>' + esc(tr('pages.workspaces.policy_version_short', 'Policy v{version}', { version: ws.policy_version || 1 })) + ' · ' + esc(mode) + '</div>' +
                '</div>' +
                '<div class="d-flex align-items-center justify-content-between gap-2 mt-auto pt-2 border-top">' +
                '<span class="small text-secondary">' + esc(tr('pages.workspaces.desired_state', 'Desired: {state}', { state: ws.desired_state })) + '</span>' +
                '<a class="btn btn-sm btn-outline-primary" href="/workspaces/' + encodeURIComponent(ws.public_id) + '">' + esc(tr('pages.workspaces.open_workspace', 'Open workspace')) + '</a>' +
                '</div></div></div></div>'
            );
        }).join('');
    }

    function bootList(container) {
        if (container.dataset.wsBooted === '1') return;
        container.dataset.wsBooted = '1';

        const notice = document.getElementById('ws-notice');
        const tokenPanel = document.getElementById('ws-token-panel');
        const tokenValue = document.getElementById('ws-token-value');
        const tokenLink = document.getElementById('ws-token-link');
        const tokenCopy = document.getElementById('ws-token-copy');
        const createCard = document.getElementById('ws-create-card');
        const toggleCreate = document.getElementById('ws-toggle-create');
        const refreshButton = document.getElementById('ws-refresh');
        const form = document.getElementById('ws-create-form');
        const submitButton = document.getElementById('ws-create-submit');

        async function loadWorkspaces() {
            try {
                const data = await api('/api/workspaces');
                renderWorkspaceCards(container, data.workspaces || []);
            } catch (err) {
                showNotice(notice, err.message, 'danger');
            }
        }

        if (toggleCreate && createCard) {
            toggleCreate.addEventListener('click', () => {
                const hidden = createCard.classList.toggle('d-none');
                toggleCreate.setAttribute('aria-expanded', hidden ? 'false' : 'true');
            });
        }

        if (refreshButton) {
            refreshButton.addEventListener('click', async () => {
                hideNotice(notice);
                refreshButton.disabled = true;
                await loadWorkspaces();
                refreshButton.disabled = false;
            });
        }

        if (tokenCopy) {
            tokenCopy.addEventListener('click', async () => {
                try {
                    await navigator.clipboard.writeText(tokenValue.textContent || '');
                    tokenCopy.textContent = tr('pages.workspaces.copied', 'Copied');
                } catch (_err) {
                    showNotice(notice, tr('js.workspaces.copy_failed', 'Could not copy automatically. Select the token and copy it manually.'), 'warning');
                }
            });
        }

        if (form) {
            form.addEventListener('submit', async (event) => {
                event.preventDefault();
                hideNotice(notice);
                const childValue = document.getElementById('ws-child').value;
                const name = document.getElementById('ws-name').value.trim();
                const profileKey = document.getElementById('ws-profile').value;
                const mode = document.getElementById('ws-mode').value;
                const note = document.getElementById('ws-note').value.trim();
                if (!childValue) {
                    showNotice(notice, tr('pages.workspaces.child_required', 'Choose a child profile first.'), 'danger');
                    return;
                }
                if (!name) {
                    form.reportValidity();
                    return;
                }
                const payload = {
                    managed_user_id: Number(childValue),
                    name,
                    profile_key: profileKey,
                    policy: { presentation_mode: mode },
                };
                if (note) payload.note = note;
                const idleHtml = submitButton.innerHTML;
                setButtonBusy(submitButton, true, tr('pages.workspaces.creating', 'Creating...'));
                try {
                    const data = await api('/api/workspaces', {
                        method: 'POST',
                        body: JSON.stringify(payload),
                    });
                    form.reset();
                    showNotice(notice, tr('js.workspaces.created', 'Workspace created. Save the supervisor token shown above.'), 'success');
                    if (data.supervisor_token) {
                        tokenValue.textContent = data.supervisor_token;
                        tokenLink.href = '/workspaces/' + encodeURIComponent(data.workspace.public_id);
                        tokenPanel.classList.remove('d-none');
                        if (tokenCopy) tokenCopy.textContent = tr('pages.workspaces.copy_token', 'Copy token');
                    }
                    await loadWorkspaces();
                } catch (err) {
                    showNotice(notice, err.message, 'danger');
                } finally {
                    setButtonBusy(submitButton, false, '', idleHtml);
                }
            });
        }

        loadWorkspaces();
    }

    /* ---------------------------------------------------------------------
     * Detail page
     * ------------------------------------------------------------------- */

    function plainState(state) {
        const labels = {
            requested: ['pages.workspaces.state_requested', 'Waiting for setup'],
            running: ['pages.workspaces.state_running', 'Running'],
            ready: ['pages.workspaces.state_ready', 'Ready'],
            paused: ['pages.workspaces.state_paused', 'Paused'],
            stopped: ['pages.workspaces.state_stopped', 'Stopped'],
            failed: ['pages.workspaces.state_failed', 'Needs attention'],
            deleted: ['pages.workspaces.state_deleted', 'Deleted'],
        };
        if (!state) return '';
        const entry = labels[state];
        return entry ? tr(entry[0], entry[1]) : humanize(state);
    }

    function bootDetail(dataEl) {
        if (dataEl.dataset.wsBooted === '1') return;
        dataEl.dataset.wsBooted = '1';

        let ws;
        try {
            ws = JSON.parse(dataEl.textContent || '{}');
        } catch (_err) {
            return;
        }

        const wsId = ws.public_id;
        const baseApi = '/api/workspaces/' + encodeURIComponent(wsId);
        const notice = document.getElementById('wd-notice');
        let policyDraft = deepClone(getPath(ws, 'policy.settings', {}));
        let summaryMode = getPath(ws, 'policy.settings.presentation_mode', 'automatic');
        let summaryData = null;
        let auditData = null;
        let firstDetailLoad = true;

        const el = (id) => document.getElementById(id);

        function clearNotice() {
            hideNotice(notice);
        }

        function renderHeader() {
            el('wd-title').textContent = ws.name;
            const stateEl = el('wd-state');
            stateEl.textContent = plainState(ws.state);
            stateEl.className = 'badge text-bg-' + toneFor(ws.state) + ' align-middle ms-2';
        }

        /* ----------------------------- Overview ----------------------------- */

        function renderOverview() {
            const profile = ws.profile || {};
            const supervisor = ws.supervisor || {};
            const body = el('wd-overview-body');
            const labels = {
                launch: tr('pages.workspaces.action_launch', 'Launch'),
                pause: tr('pages.workspaces.action_pause', 'Pause'),
                stop: tr('pages.workspaces.action_stop', 'Stop'),
                reset_tools: tr('pages.workspaces.action_reset_tools', 'Reset tools'),
                reset_clean: tr('pages.workspaces.action_reset_clean', 'Reset clean'),
                delete: tr('pages.workspaces.action_delete', 'Delete workspace'),
            };
            const primaryAction = ws.desired_state === 'running' ? 'pause' : 'launch';
            const primaryLabel = primaryAction === 'pause'
                ? tr('pages.workspaces.pause_workspace', 'Pause workspace')
                : tr('pages.workspaces.resume_workspace', 'Resume workspace');
            const primaryClass = primaryAction === 'pause' ? 'btn-outline-secondary' : 'btn-outline-success';
            const moreActions = ['stop', 'reset_tools', 'reset_clean', 'delete'].map((action) => {
                const cls = action === 'delete' ? 'btn-outline-danger' : 'btn-outline-secondary';
                return '<button type="button" class="btn btn-sm ' + cls + '" data-ws-lifecycle="' + esc(action) + '">' + esc(labels[action]) + '</button>';
            }).join('');
            const isolation = Array.isArray(profile.isolation_summary)
                ? profile.isolation_summary.map((line) => '<li>' + esc(line) + '</li>').join('')
                : '';
            const resources = supervisor.resources
                ? '<details class="mt-1"><summary class="small">' + esc(tr('pages.workspaces.supervisor_resources', 'Reported resources')) + '</summary><pre class="ws-pre mt-1">' + esc(JSON.stringify(supervisor.resources, null, 2)) + '</pre></details>'
                : '';
            const stateMessage = ws.state_detail || tr('pages.workspaces.state_default_detail', 'The workspace supervisor will apply changes when it next polls.');
            body.innerHTML =
                '<div class="d-flex flex-wrap align-items-start justify-content-between gap-3">' +
                '<div>' +
                '<div class="d-flex align-items-center gap-2 mb-1"><span class="h5 mb-0">' + esc(plainState(ws.state)) + '</span></div>' +
                '<p class="mb-1">' + esc(stateMessage) + '</p>' +
                '<div class="small text-secondary">' + esc(tr('pages.workspaces.supervisor_last_seen', 'Last seen: {when}', { when: formatDate(supervisor.last_seen_at) })) + '</div>' +
                '</div>' +
                '<div class="d-flex gap-2 flex-wrap">' +
                '<button type="button" class="btn btn-sm ' + primaryClass + '" data-ws-lifecycle="' + primaryAction + '">' + esc(primaryLabel) + '</button>' +
                '</div>' +
                '</div>' +
                '<div class="alert alert-secondary small mt-3 mb-0"><i class="fas fa-circle-info me-1"></i>' + esc(tr('pages.workspaces.control_plane_note', 'The control plane records desired state and policy. Changes take effect when a local supervisor polls this record and reports back. This MVP does not launch containers itself.')) + '</div>' +
                '<details class="mt-3">' +
                '<summary class="small text-secondary">' + esc(tr('pages.workspaces.technical_details', 'Technical details')) + '</summary>' +
                '<div class="ws-kv-grid mt-3">' +
                '<div><div class="ws-kv-label">' + esc(tr('pages.workspaces.observed_state', 'Observed state')) + '</div><div>' + badge(ws.state, toneFor(ws.state)) + (ws.state_detail ? ' <span class="small text-secondary">' + esc(ws.state_detail) + '</span>' : '') + '</div></div>' +
                '<div><div class="ws-kv-label">' + esc(tr('pages.workspaces.desired_state_label', 'Desired state')) + '</div><div>' + esc(ws.desired_state) + ' · ' + esc(tr('pages.workspaces.revision', 'revision {revision}', { revision: ws.desired_revision })) + '</div></div>' +
                '<div><div class="ws-kv-label">' + esc(tr('pages.workspaces.pending_action', 'Pending action')) + '</div><div>' + (ws.pending_action ? esc(ws.pending_action) : '—') + '</div></div>' +
                '<div><div class="ws-kv-label">' + esc(tr('pages.workspaces.created_at', 'Created')) + '</div><div>' + esc(formatDate(ws.created_at)) + '</div></div>' +
                '<div><div class="ws-kv-label">' + esc(tr('pages.workspaces.profile_label', 'Profile')) + '</div><div>' + esc(profile.label || ws.profile_key) + ' <span class="small text-secondary">(' + esc(ws.profile_version || '') + ')</span></div></div>' +
                '<div><div class="ws-kv-label">' + esc(tr('pages.workspaces.workspace_id', 'Workspace ID')) + '</div><div class="font-monospace small">' + esc(ws.public_id) + '</div></div>' +
                '<div><div class="ws-kv-label">' + esc(tr('pages.workspaces.supervisor_label', 'Supervisor')) + '</div><div class="small">' + esc(tr('pages.workspaces.supervisor_key', 'Signing key: {status}', { status: supervisor.has_signing_key ? tr('pages.workspaces.registered', 'registered') : tr('pages.workspaces.not_registered', 'not registered') })) + '<br>' + esc(tr('pages.workspaces.supervisor_ack', 'Revision acknowledged: {ack}', { ack: supervisor.revision_ack === null || supervisor.revision_ack === undefined ? '—' : supervisor.revision_ack })) + '</div>' + resources + '</div>' +
                '</div>' +
                (isolation ? '<ul class="small ps-3 mt-2 mb-2">' + isolation + '</ul>' : '') +
                '<div class="small text-secondary"><i class="fas fa-circle-info me-1"></i>' + esc(tr('pages.workspaces.profile_reference_note', 'Catalogue entries are profile references, not signed runnable images. Container isolation is not implemented in this MVP.')) + '</div>' +
                '</details>';

            body.querySelectorAll('[data-ws-lifecycle]').forEach((button) => {
                button.addEventListener('click', () => handleLifecycle(button));
            });
        }

        async function handleLifecycle(button) {
            const action = button.dataset.wsLifecycle;
            clearNotice();
            let confirmText = null;
            if (action === 'delete') {
                confirmText = tr('pages.workspaces.confirm_delete', 'Delete this workspace record? This pauses the workspace and revokes active project grants. The record is soft-deleted and removed from the list.');
            } else if (action === 'reset_clean') {
                confirmText = tr('pages.workspaces.confirm_reset_clean', 'Request a clean reset? Active project network grants will be revoked and workspace files are expected to be reset by the supervisor.');
            }
            if (confirmText && !window.confirm(confirmText)) return;
            const idle = button.innerHTML;
            setButtonBusy(button, true, tr('js.workspaces.working', 'Working...'));
            try {
                await api(baseApi + '/lifecycle', {
                    method: 'POST',
                    body: JSON.stringify({ action }),
                });
                showNotice(notice, tr('js.workspaces.lifecycle_requested', 'Lifecycle action “{action}” was recorded. The supervisor will apply it when it next polls.', { action: labelsForAction(action) }), 'success');
                if (action === 'delete') {
                    if (window.GuardianSPA && typeof window.GuardianSPA.navigate === 'function') {
                        window.GuardianSPA.navigate('/workspaces');
                    } else {
                        window.location.href = '/workspaces';
                    }
                    return;
                }
                await loadDetail(false);
                await loadAudit();
            } catch (err) {
                showNotice(notice, err.message, 'danger');
            } finally {
                setButtonBusy(button, false, '', idle);
            }
        }

        function labelsForAction(action) {
            const labels = {
                launch: tr('pages.workspaces.action_launch', 'Launch'),
                pause: tr('pages.workspaces.action_pause', 'Pause'),
                stop: tr('pages.workspaces.action_stop', 'Stop'),
                reset_tools: tr('pages.workspaces.action_reset_tools', 'Reset tools'),
                reset_clean: tr('pages.workspaces.action_reset_clean', 'Reset clean'),
                delete: tr('pages.workspaces.action_delete', 'Delete workspace'),
            };
            return labels[action] || action;
        }

        /* ------------------------------ Policy ------------------------------ */

        function renderPolicy() {
            const body = el('wd-policy-body');
            if (!body) return;
            const p = policyDraft || getPath(ws, 'policy.settings', {});
            const modalOptions = [
                ['automatic', tr('pages.workspaces.mode_automatic', 'Automatic')],
                ['guided', tr('pages.workspaces.mode_guided', 'Guided')],
                ['technical', tr('pages.workspaces.mode_technical', 'Technical')],
            ].map(([value, label]) => '<option value="' + value + '"' + (p.presentation_mode === value ? ' selected' : '') + '>' + esc(label) + '</option>').join('');
            const ageOptions = (ws.age_profiles || []).map((item) =>
                '<option value="' + esc(item.key) + '"' + (getPath(p, 'content.age_profile', 'eight12') === item.key ? ' selected' : '') + '>' + esc(item.label) + '</option>'
            ).join('');
            const blocked = new Set(getPath(p, 'content.blocked_categories', []));
            const categories = (ws.content_categories || []).map((item) =>
                '<div class="form-check form-check-inline">' +
                '<input class="form-check-input" type="checkbox" id="wd-cat-' + esc(item.key) + '" data-policy-category value="' + esc(item.key) + '"' + (blocked.has(item.key) ? ' checked' : '') + '>' +
                '<label class="form-check-label small" for="wd-cat-' + esc(item.key) + '">' + esc(item.label) + '</label>' +
                '</div>'
            ).join('');
            const externalLabels = ws.external_action_labels || {
                export_file: 'File export', share: 'Sharing a project', publish: 'Publishing a project', project_network_grant: 'Project network access',
            };
            const editableActions = ['export_file', 'share', 'publish', 'project_network_grant'];
            const actionSelects = editableActions.map((key) => {
                const current = getPath(p, 'review.external_actions.' + key, 'review');
                return (
                    '<div class="col-md-3">' +
                    '<label class="form-label small" for="wd-action-' + key + '">' + esc(externalLabels[key] || key) + '</label>' +
                    '<select class="form-select form-select-sm" id="wd-action-' + key + '" data-policy="external:' + key + '">' +
                    '<option value="review"' + (current !== 'blocked' ? ' selected' : '') + '>' + esc(tr('pages.workspaces.action_review', 'Review before outward action')) + '</option>' +
                    '<option value="blocked"' + (current === 'blocked' ? ' selected' : '') + '>' + esc(tr('pages.workspaces.action_blocked', 'Blocked')) + '</option>' +
                    '</select></div>'
                );
            }).join('');
            const boundary = Object.entries(ws.boundary || {}).map(([key, value]) =>
                '<span class="badge text-bg-light border me-1 mb-1 ws-boundary-chip">' + esc(humanize(key)) + ': ' + esc(formatValue(value)) + '</span>'
            ).join('');
            const versions = (ws.policy_versions || []).map((version) => {
                const isCurrent = version.version === ws.policy_version;
                return (
                    '<tr>' +
                    '<td>v' + esc(version.version) + (isCurrent ? ' ' + badge(tr('pages.workspaces.current', 'current'), 'success') : '') + '</td>' +
                    '<td>' + esc(version.source || 'parent') + (version.rolled_back_from_version ? ' (from v' + esc(version.rolled_back_from_version) + ')' : '') + '</td>' +
                    '<td>' + esc(formatDate(version.created_at)) + '</td>' +
                    '<td class="small">' + esc(version.note || '—') + '</td>' +
                    '<td class="text-end">' + (isCurrent ? '' : '<button type="button" class="btn btn-sm btn-outline-secondary" data-ws-rollback="' + esc(version.version) + '">' + esc(tr('pages.workspaces.rollback', 'Roll back')) + '</button>') + '</td>' +
                    '</tr>'
                );
            }).join('');

            body.innerHTML =
                '<form id="wd-policy-form" novalidate>' +
                '<div class="row g-3">' +
                '<div class="col-md-4">' +
                '<label class="form-label" for="wd-policy-mode">' + esc(tr('pages.workspaces.field_mode', 'Presentation mode')) + '</label>' +
                '<select class="form-select" id="wd-policy-mode" data-policy="presentation_mode">' + modalOptions + '</select>' +
                '<div class="form-text">' + esc(tr('pages.workspaces.mode_help', 'Changes how findings are presented to you, not how the fixed boundary isolates the workspace.')) + '</div>' +
                '</div>' +
                '<div class="col-md-4">' +
                '<label class="form-label" for="wd-policy-age">' + esc(tr('pages.workspaces.field_age', 'Content age profile')) + '</label>' +
                '<select class="form-select" id="wd-policy-age" data-policy="age_profile">' + ageOptions + '</select>' +
                '</div>' +
                '<div class="col-md-4">' +
                '<label class="form-label" for="wd-policy-retention">' + esc(tr('pages.workspaces.field_retention', 'Audit retention (days)')) + '</label>' +
                '<input type="number" class="form-control" id="wd-policy-retention" data-policy="retention_days" min="7" max="365" step="1" value="' + esc(getPath(p, 'audit.retention_days', 90)) + '">' +
                '</div>' +

                '<div class="col-md-4">' +
                '<div class="form-check form-switch mt-2">' +
                '<input class="form-check-input" type="checkbox" role="switch" id="wd-policy-unscanned" data-policy="allow_unscanned"' + (getPath(p, 'packages.allow_unscanned', true) ? ' checked' : '') + '>' +
                '<label class="form-check-label" for="wd-policy-unscanned">' + esc(tr('pages.workspaces.field_allow_unscanned', 'Allow unscanned packages with an “unscanned” label')) + '</label>' +
                '</div></div>' +
                '<div class="col-md-4">' +
                '<div class="form-check form-switch mt-2">' +
                '<input class="form-check-input" type="checkbox" role="switch" id="wd-policy-web" data-policy="web_enabled"' + (getPath(p, 'network.web_enabled', true) ? ' checked' : '') + '>' +
                '<label class="form-check-label" for="wd-policy-web">' + esc(tr('pages.workspaces.field_web_enabled', 'Allow workspace web browsing')) + '</label>' +
                '</div></div>' +
                '<div class="col-md-4">' +
                '<div class="form-check form-switch mt-2">' +
                '<input class="form-check-input" type="checkbox" role="switch" id="wd-policy-grants" data-policy="allow_project_grants"' + (getPath(p, 'network.allow_project_grants', true) ? ' checked' : '') + '>' +
                '<label class="form-check-label" for="wd-policy-grants">' + esc(tr('pages.workspaces.field_allow_grants', 'Allow project network grants after review')) + '</label>' +
                '</div></div>' +

                '<div class="col-12"><hr class="my-1"><h6 class="mb-1">' + esc(tr('pages.workspaces.outward_actions_heading', 'Outward actions')) + '</h6>' +
                '<p class="small text-secondary mb-2">' + esc(tr('pages.workspaces.outward_actions_help', 'Each outward action can be reviewed before it leaves the workspace or blocked outright. Hardware access stays blocked in a normal workspace; it requires a separately named VM/research profile.')) + '</p></div>' +
                actionSelects +
                '<div class="col-md-3">' +
                '<label class="form-label small">' + esc(externalLabels.hardware_access || 'Hardware access') + '</label>' +
                '<div class="form-control form-control-sm bg-body-secondary text-secondary">' + esc(tr('pages.workspaces.hardware_fixed', 'Blocked in normal workspace')) + '</div>' +
                '</div>' +

                '<div class="col-12">' +
                '<label class="form-label">' + esc(tr('pages.workspaces.blocked_categories_label', 'Content categories to keep paused for parent review')) + '</label>' +
                '<div>' + categories + '</div>' +
                '<div class="form-text">' + esc(tr('pages.workspaces.blocked_categories_help', 'High-confidence matches pause outward actions and ask a parent to decide. Annotations do not override a pause.')) + '</div>' +
                '</div>' +

                '<div class="col-md-2"><label class="form-label small" for="wd-policy-cpu">' + esc(tr('pages.workspaces.quota_cpu', 'CPU cores')) + '</label><input type="number" class="form-control form-control-sm" id="wd-policy-cpu" data-policy="cpu_cores" min="1" max="4" step="1" value="' + esc(getPath(p, 'quotas.cpu_cores', 2)) + '"></div>' +
                '<div class="col-md-3"><label class="form-label small" for="wd-policy-mem">' + esc(tr('pages.workspaces.quota_memory', 'Memory (MB)')) + '</label><input type="number" class="form-control form-control-sm" id="wd-policy-mem" data-policy="memory_mb" min="512" max="8192" step="256" value="' + esc(getPath(p, 'quotas.memory_mb', 4096)) + '"></div>' +
                '<div class="col-md-3"><label class="form-label small" for="wd-policy-disk">' + esc(tr('pages.workspaces.quota_disk', 'Disk (MB)')) + '</label><input type="number" class="form-control form-control-sm" id="wd-policy-disk" data-policy="disk_mb" min="512" max="51200" step="512" value="' + esc(getPath(p, 'quotas.disk_mb', 20480)) + '"></div>' +
                '<div class="col-md-2"><label class="form-label small" for="wd-policy-session">' + esc(tr('pages.workspaces.quota_session', 'Session (min)')) + '</label><input type="number" class="form-control form-control-sm" id="wd-policy-session" data-policy="session_minutes" min="15" max="480" step="15" value="' + esc(getPath(p, 'quotas.session_minutes', 120)) + '"></div>' +
                '<div class="col-md-2"><label class="form-label small" for="wd-policy-channel">' + esc(tr('pages.workspaces.updates_channel', 'Updates')) + '</label><input type="text" class="form-control form-control-sm" id="wd-policy-channel" value="' + esc(getPath(p, 'updates.channel', 'stable')) + '" disabled></div>' +
                '</div>' +

                '<div class="row g-2 align-items-end mt-3">' +
                '<div class="col-md-6"><label class="form-label small" for="wd-policy-note">' + esc(tr('pages.workspaces.policy_note', 'Note for this policy version (optional)')) + '</label><input type="text" class="form-control form-control-sm" id="wd-policy-note" maxlength="240" placeholder="' + esc(tr('pages.workspaces.policy_note_placeholder', 'Why this change is being made')) + '"></div>' +
                '<div class="col-md-6 d-flex gap-2 justify-content-md-end">' +
                '<button type="button" class="btn btn-outline-secondary" id="wd-policy-preview">' + esc(tr('pages.workspaces.preview_changes', 'Preview changes')) + '</button>' +
                '<button type="submit" class="btn guardian-btn-sage" id="wd-policy-apply">' + esc(tr('pages.workspaces.apply_policy', 'Apply policy')) + '</button>' +
                '</div></div>' +
                '</form>' +
                '<div id="wd-policy-preview-area" class="mt-3"></div>' +
                '<div class="mt-3 border rounded p-2 bg-body-tertiary">' +
                '<div class="small fw-semibold mb-1"><i class="fas fa-lock me-1"></i>' + esc(tr('pages.workspaces.fixed_boundary', 'Fixed isolation boundary (not editable by policy)')) + '</div>' +
                '<div>' + boundary + '</div>' +
                '</div>' +
                '<div class="mt-4">' +
                '<h6>' + esc(tr('pages.workspaces.policy_history', 'Policy history')) + '</h6>' +
                '<div class="table-responsive"><table class="table table-sm align-middle mb-0"><thead><tr><th>' + esc(tr('pages.workspaces.col_version', 'Version')) + '</th><th>' + esc(tr('pages.workspaces.col_source', 'Source')) + '</th><th>' + esc(tr('pages.workspaces.col_created', 'Created')) + '</th><th>' + esc(tr('pages.workspaces.col_note', 'Note')) + '</th><th></th></tr></thead><tbody>' + (versions || '<tr><td colspan="5" class="text-secondary">—</td></tr>') + '</tbody></table></div>' +
                '</div>';

            const form = el('wd-policy-form');
            form.addEventListener('submit', (event) => {
                event.preventDefault();
                handleApplyPolicy();
            });
            el('wd-policy-preview').addEventListener('click', handlePreviewPolicy);
            body.querySelectorAll('[data-ws-rollback]').forEach((button) => {
                button.addEventListener('click', () => handleRollback(Number(button.dataset.wsRollback), button));
            });
        }

        function gatherPolicy() {
            const form = el('wd-policy-form');
            if (!form) return deepClone(getPath(ws, 'policy.settings', {}));
            const p = deepClone(getPath(ws, 'policy.settings', {}));
            p.presentation_mode = form.querySelector('[data-policy="presentation_mode"]').value;
            p.packages = p.packages || {};
            p.packages.allow_unscanned = form.querySelector('[data-policy="allow_unscanned"]').checked;
            p.network = p.network || {};
            p.network.web_enabled = form.querySelector('[data-policy="web_enabled"]').checked;
            p.network.allow_project_grants = form.querySelector('[data-policy="allow_project_grants"]').checked;
            p.review = p.review || {};
            p.review.external_actions = p.review.external_actions || {};
            form.querySelectorAll('[data-policy^="external:"]').forEach((select) => {
                p.review.external_actions[select.dataset.policy.split(':')[1]] = select.value;
            });
            if (!p.review.external_actions.hardware_access) {
                p.review.external_actions.hardware_access = 'blocked_in_normal_workspace';
            }
            p.content = p.content || {};
            p.content.age_profile = form.querySelector('[data-policy="age_profile"]').value;
            p.content.blocked_categories = Array.from(form.querySelectorAll('[data-policy-category]:checked')).map((input) => input.value);
            p.audit = p.audit || {};
            p.audit.retention_days = Number(form.querySelector('[data-policy="retention_days"]').value);
            p.quotas = p.quotas || {};
            p.quotas.cpu_cores = Number(form.querySelector('[data-policy="cpu_cores"]').value);
            p.quotas.memory_mb = Number(form.querySelector('[data-policy="memory_mb"]').value);
            p.quotas.disk_mb = Number(form.querySelector('[data-policy="disk_mb"]').value);
            p.quotas.session_minutes = Number(form.querySelector('[data-policy="session_minutes"]').value);
            p.updates = p.updates || {};
            p.updates.channel = getPath(p, 'updates.channel', 'stable') || 'stable';
            return p;
        }

        function renderPolicyPreview(preview) {
            const area = el('wd-policy-preview-area');
            if (!area) return;
            if (!preview || !preview.changed) {
                area.innerHTML = '<div class="alert alert-info small mb-0">' + esc(tr('pages.workspaces.no_changes', 'No changes compared with the current policy.')) + '</div>';
                return;
            }
            const rows = (preview.changes || []).map((change) =>
                '<tr><td class="font-monospace small">' + esc(change.path) + '</td>' +
                '<td class="small">' + esc(formatValue(change.from)) + ' → <strong>' + esc(formatValue(change.to)) + '</strong></td>' +
                '<td class="small">' + esc(change.effect || '') + '</td></tr>'
            ).join('');
            area.innerHTML =
                '<div class="alert alert-info mb-0">' +
                '<div class="fw-semibold mb-2"><i class="fas fa-eye me-1"></i>' + esc(tr('pages.workspaces.preview_heading', 'Preview of policy changes')) + '</div>' +
                '<div class="table-responsive"><table class="table table-sm align-middle mb-0 bg-body"><thead><tr><th>' + esc(tr('pages.workspaces.col_setting', 'Setting')) + '</th><th>' + esc(tr('pages.workspaces.col_change', 'Change')) + '</th><th>' + esc(tr('pages.workspaces.col_effect', 'Effect')) + '</th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
                '<div class="small mt-2">' + esc(tr('pages.workspaces.preview_no_boundary', 'The fixed isolation boundary is unchanged by this policy.')) + '</div>' +
                '</div>';
        }

        async function handlePreviewPolicy() {
            clearNotice();
            const form = el('wd-policy-form');
            if (form && !form.checkValidity()) {
                form.reportValidity();
                return;
            }
            const button = el('wd-policy-preview');
            const idle = button.innerHTML;
            setButtonBusy(button, true, tr('js.workspaces.working', 'Working...'));
            try {
                const settings = gatherPolicy();
                policyDraft = settings;
                const data = await api(baseApi + '/policy/preview', {
                    method: 'POST',
                    body: JSON.stringify({ settings }),
                });
                renderPolicyPreview(data.preview);
            } catch (err) {
                showNotice(notice, err.message, 'danger');
            } finally {
                setButtonBusy(button, false, '', idle);
            }
        }

        async function handleApplyPolicy() {
            clearNotice();
            const form = el('wd-policy-form');
            if (form && !form.checkValidity()) {
                form.reportValidity();
                return;
            }
            const button = el('wd-policy-apply');
            const idle = button.innerHTML;
            setButtonBusy(button, true, tr('js.workspaces.working', 'Working...'));
            try {
                const settings = gatherPolicy();
                const note = (el('wd-policy-note') && el('wd-policy-note').value.trim()) || null;
                const data = await api(baseApi + '/policy', {
                    method: 'PUT',
                    body: JSON.stringify({ settings, note, expected_version: ws.policy_version }),
                });
                if (!data.changed) {
                    showNotice(notice, tr('pages.workspaces.no_changes', 'No changes compared with the current policy.'), 'info');
                } else {
                    showNotice(notice, tr('js.workspaces.policy_applied', 'Policy version {version} applied.', { version: data.policy && data.policy.version }), 'success');
                    await loadDetail(true);
                    await loadAudit();
                }
            } catch (err) {
                showNotice(notice, err.message, 'danger');
            } finally {
                setButtonBusy(button, false, '', idle);
            }
        }

        async function handleRollback(targetVersion, button) {
            clearNotice();
            if (!window.confirm(tr('pages.workspaces.confirm_rollback', 'Create a new policy version from version {version}? Earlier versions are kept in the audit history.', { version: targetVersion }))) {
                return;
            }
            const idle = button.innerHTML;
            setButtonBusy(button, true, tr('js.workspaces.working', 'Working...'));
            try {
                const noteField = el('wd-policy-note');
                const note = (noteField && noteField.value.trim()) || null;
                const data = await api(baseApi + '/policy/rollback', {
                    method: 'POST',
                    body: JSON.stringify({ target_version: targetVersion, note }),
                });
                showNotice(notice, tr('js.workspaces.policy_rolled_back', 'Policy rolled back in a new version {version}.', { version: data.policy && data.policy.version }), 'success');
                await loadDetail(true);
                await loadAudit();
            } catch (err) {
                showNotice(notice, err.message, 'danger');
            } finally {
                setButtonBusy(button, false, '', idle);
            }
        }

        /* ----------------------------- Packages ----------------------------- */

        function renderPackages(data) {
            const body = el('wd-packages-body');
            if (!body) return;
            const decisions = data.decisions || [];
            const inventory = data.inventory || [];
            const decisionRows = decisions.map((decision) => {
                const remediation = decision.remediation
                    ? '<div class="small text-secondary mt-1">' + esc(decision.remediation.message || '') +
                      (Array.isArray(decision.remediation.suggested_versions) && decision.remediation.suggested_versions.length
                          ? ' ' + esc(tr('pages.workspaces.suggested_versions', 'Suggested fixed versions: {versions}', { versions: decision.remediation.suggested_versions.join(', ') }))
                          : '') +
                      '</div>'
                    : '';
                const findings = (decision.findings || []).map((finding) => '<div class="small">' + esc(finding.summary || finding.id || finding) + '</div>').join('');
                return (
                    '<tr>' +
                    '<td><div class="fw-semibold">' + esc(decision.name) + ' <span class="text-secondary">' + esc(decision.version) + '</span></div>' +
                    '<div class="small text-secondary">' + esc(decision.ecosystem) + (decision.is_rescan ? ' · rescan' : '') + '</div></td>' +
                    '<td>' + badge(decision.verdict, toneFor(decision.verdict)) + '<div class="small font-monospace text-secondary mt-1">' + esc(decision.reason_code) + '</div></td>' +
                    '<td class="small">' + esc(decision.explanation) + remediation + findings + '</td>' +
                    '<td class="small">' + esc(decision.scan_status || '') + (decision.cached ? ' · ' + esc(tr('pages.workspaces.cached', 'cached')) : '') + '<div class="text-secondary">' + esc(decision.source || '') + '</div>' +
                    (decision.source_verified ? badge(tr('pages.workspaces.source_verified', 'source verified'), 'success') : badge(tr('pages.workspaces.source_unverified', 'source unverified'), 'warning')) + '</td>' +
                    '<td class="small text-nowrap">' + esc(formatDate(decision.created_at)) + '</td>' +
                    '</tr>'
                );
            }).join('');
            const inventoryRows = inventory.map((item) =>
                '<tr><td>' + esc(item.name) + ' <span class="text-secondary">' + esc(item.version) + '</span></td><td>' + esc(item.ecosystem) + '</td><td>' + badge(item.status, toneFor(item.status)) + '</td><td class="small text-nowrap">' + esc(formatDate(item.updated_at)) + '</td></tr>'
            ).join('');
            body.innerHTML =
                '<div class="alert alert-secondary small">' +
                '<i class="fas fa-circle-info me-1"></i>' + esc(data.note || tr('pages.workspaces.packages_note', 'Package verdicts are deterministic policy outcomes. Parents are not asked to approve or override package findings. Scanning detects known issues only.')) +
                '</div>' +
                '<div class="d-flex align-items-center justify-content-between flex-wrap gap-2 mb-2">' +
                '<h6 class="mb-0">' + esc(tr('pages.workspaces.package_decisions', 'Package decisions')) + '</h6>' +
                '<span class="small text-secondary">' + esc(tr('pages.workspaces.unscanned_policy', 'Unscanned packages allowed by policy: {value}', { value: data.allow_unscanned ? tr('pages.workspaces.yes', 'yes') : tr('pages.workspaces.no', 'no') })) + '</span>' +
                '</div>' +
                (decisions.length
                    ? '<div class="table-responsive"><table class="table table-sm align-middle"><thead><tr><th>' + esc(tr('pages.workspaces.col_package', 'Package')) + '</th><th>' + esc(tr('pages.workspaces.col_verdict', 'Verdict')) + '</th><th>' + esc(tr('pages.workspaces.col_explanation', 'Explanation')) + '</th><th>' + esc(tr('pages.workspaces.col_scan', 'Scan / source')) + '</th><th>' + esc(tr('pages.workspaces.col_recorded', 'Recorded')) + '</th></tr></thead><tbody>' + decisionRows + '</tbody></table></div>'
                    : '<p class="small text-secondary">' + esc(tr('pages.workspaces.no_package_decisions', 'No package decisions have been recorded yet.')) + '</p>') +
                '<h6 class="mt-4 mb-2">' + esc(tr('pages.workspaces.package_inventory', 'Installed package inventory')) + '</h6>' +
                (inventory.length
                    ? '<div class="table-responsive"><table class="table table-sm align-middle mb-0"><thead><tr><th>' + esc(tr('pages.workspaces.col_package', 'Package')) + '</th><th>' + esc(tr('pages.workspaces.col_ecosystem', 'Ecosystem')) + '</th><th>' + esc(tr('pages.workspaces.col_status', 'Status')) + '</th><th>' + esc(tr('pages.workspaces.col_updated', 'Updated')) + '</th></tr></thead><tbody>' + inventoryRows + '</tbody></table></div>'
                    : '<p class="small text-secondary mb-0">' + esc(tr('pages.workspaces.no_inventory', 'No packages have entered the workspace yet.')) + '</p>');
        }

        async function loadPackages() {
            const data = await api(baseApi + '/packages');
            renderPackages(data);
        }

        /* ------------------------------ Reviews ----------------------------- */

        function findingHtml(finding) {
            const evidence = finding && finding.evidence ? finding.evidence : null;
            const evidenceHtml = evidence
                ? '<div class="mt-1 small"><span class="text-secondary">' + esc(tr('pages.workspaces.evidence', 'Evidence')) + ':</span> <code>' + esc(evidence.path || '') + (evidence.line ? ':' + esc(evidence.line) : '') + '</code>' +
                  (evidence.snippet ? '<pre class="ws-pre mt-1 mb-0">' + esc(evidence.snippet) + '</pre>' : '') + '</div>'
                : '';
            return (
                '<div class="ws-finding border rounded p-2 mb-2">' +
                '<div class="d-flex align-items-center gap-2 flex-wrap">' +
                badge(finding.category || tr('pages.workspaces.finding', 'Finding'), finding.category === 'content' ? 'warning' : 'danger') +
                '<strong class="small">' + esc(finding.title || '') + '</strong>' +
                (finding.source ? '<span class="small text-secondary ms-auto">' + esc(finding.source) + '</span>' : '') +
                '</div>' +
                (finding.explanation ? '<p class="small mb-0 mt-1">' + esc(finding.explanation) + '</p>' : '') +
                evidenceHtml +
                '</div>'
            );
        }

        function renderAttention(data) {
            const card = el('wd-attention-card');
            const body = el('wd-attention-body');
            if (!card || !body) return;
            const pending = (data.reviews || []).filter((review) => review.status === 'needs_parent_review');
            if (!pending.length) {
                card.classList.add('d-none');
                body.innerHTML = '';
                return;
            }
            card.classList.remove('d-none');
            body.innerHTML =
                '<p class="small text-secondary mb-3">' + esc(tr('pages.workspaces.parent_decision_help', 'Nothing is shared, exported or published automatically while this item is paused. Decide whether this specific outward action may proceed.')) + '</p>' +
                pending.map((review) =>
                    '<div class="ws-attention-item">' +
                    '<div class="fw-semibold mb-1">' + esc(review.action_label || review.action_type) + ' · ' + esc(review.project_name) + '</div>' +
                    '<p class="mb-2">' + esc(review.summary) + '</p>' +
                    (review.description ? '<p class="small text-secondary mb-2">' + esc(review.description) + '</p>' : '') +
                    '<div class="d-flex gap-2 flex-wrap">' +
                    '<button type="button" class="btn btn-sm btn-outline-success" data-ws-resolve="allow" data-review-id="' + review.id + '">' + esc(tr('pages.workspaces.allow_action', 'Allow this outward action')) + '</button>' +
                    '<button type="button" class="btn btn-sm btn-outline-secondary" data-ws-resolve="keep_paused" data-review-id="' + review.id + '">' + esc(tr('pages.workspaces.keep_paused', 'Keep paused')) + '</button>' +
                    '</div></div>'
                ).join('<hr class="my-3">');
            body.querySelectorAll('[data-ws-resolve]').forEach((button) => {
                button.addEventListener('click', () => handleResolve(button));
            });
        }

        function renderReviews(data) {
            const body = el('wd-reviews-body');
            if (!body) return;
            renderAttention(data);
            const reviews = data.reviews || [];
            if (!reviews.length) {
                body.innerHTML = '<p class="small text-secondary mb-0">' + esc(tr('pages.workspaces.no_reviews', 'No outward actions have been submitted for review yet. Work inside the workspace is not graded or punished; only outward actions pass these gates.')) + '</p>';
                return;
            }
            const cards = reviews.map((review) => {
                const findings = (review.findings || []).map(findingHtml).join('');
                const annotations = (review.annotations || []).map((annotation) =>
                    '<div class="ws-annotation border-start border-3 ps-2 mb-2">' +
                    '<div class="small text-secondary">' + esc(annotation.author || 'child') + ' · ' + esc(formatDate(annotation.created_at)) + '</div>' +
                    '<div class="small">' + esc(annotation.body) + '</div>' +
                    '</div>'
                ).join('');
                const contextText = review.context && Object.keys(review.context).length
                    ? '<details class="mt-2"><summary class="small text-secondary">' + esc(tr('pages.workspaces.request_context', 'Request context')) + '</summary><pre class="ws-pre mt-1">' + esc(JSON.stringify(review.context, null, 2)) + '</pre></details>'
                    : '';
                const canResolve = review.status === 'needs_parent_review';
                const resolveBox = canResolve
                    ? '<div class="ws-resolve-box border rounded p-3 mt-3 bg-body-tertiary">' +
                      '<div class="fw-semibold small mb-1">' + esc(tr('pages.workspaces.parent_decision', 'Parent decision')) + '</div>' +
                      '<p class="small text-secondary mb-2">' + esc(tr('pages.workspaces.parent_decision_help', 'Nothing is shared, exported or published automatically while this item is paused. Decide whether this specific outward action may proceed.')) + '</p>' +
                      '<label class="form-label small" for="wd-resolve-note-' + review.id + '">' + esc(tr('pages.workspaces.decision_note', 'Decision note (optional)')) + '</label>' +
                      '<textarea class="form-control form-control-sm mb-2" id="wd-resolve-note-' + review.id + '" rows="2" maxlength="500"></textarea>' +
                      '<div class="d-flex gap-2 flex-wrap">' +
                      '<button type="button" class="btn btn-sm btn-outline-success" data-ws-resolve="allow" data-review-id="' + review.id + '">' + esc(tr('pages.workspaces.allow_action', 'Allow this outward action')) + '</button>' +
                      '<button type="button" class="btn btn-sm btn-outline-secondary" data-ws-resolve="keep_paused" data-review-id="' + review.id + '">' + esc(tr('pages.workspaces.keep_paused', 'Keep paused')) + '</button>' +
                      '</div></div>'
                    : '';
                return (
                    '<div class="card ws-review-card mb-3" data-review-card="' + review.id + '">' +
                    '<div class="card-header d-flex align-items-center justify-content-between gap-2 flex-wrap">' +
                    '<div><strong>' + esc(review.action_label || review.action_type) + '</strong> <span class="text-secondary">· ' + esc(review.project_name) + '</span></div>' +
                    '<div class="d-flex gap-2 align-items-center">' + badge(review.status, toneFor(review.status)) + badge(review.outcome, toneFor(review.outcome)) + '</div>' +
                    '</div>' +
                    '<div class="card-body">' +
                    '<div class="small text-secondary mb-2">' +
                    (review.target ? esc(tr('pages.workspaces.target', 'Target')) + ': <code>' + esc(review.target) + '</code> · ' : '') +
                    esc(tr('pages.workspaces.requested_by', 'Requested by {who}', { who: review.requested_by || 'child' })) + ' · ' + esc(formatDate(review.created_at)) +
                    '</div>' +
                    (review.description ? '<p class="small mb-2">' + esc(review.description) + '</p>' : '') +
                    '<p class="mb-2">' + esc(review.summary) + '</p>' +
                    findings +
                    (review.resolution_note ? '<div class="small text-secondary mt-2">' + esc(tr('pages.workspaces.resolution_note', 'Resolution note')) + ': ' + esc(review.resolution_note) + '</div>' : '') +
                    resolveBox +
                    '<div class="mt-3">' +
                    '<div class="fw-semibold small mb-2">' + esc(tr('pages.workspaces.annotations_heading', 'Notes on this review')) + '</div>' +
                    (annotations || '<p class="small text-secondary">' + esc(tr('pages.workspaces.no_annotations', 'No notes yet. Notes are context only and cannot change the outcome.')) + '</p>') +
                    '<form class="d-flex gap-2 ws-annotation-form" data-review-id="' + review.id + '">' +
                    '<input type="text" class="form-control form-control-sm" maxlength="1000" placeholder="' + esc(tr('pages.workspaces.annotation_placeholder', 'Add context for this review (does not change the outcome)')) + '" aria-label="' + esc(tr('pages.workspaces.annotation_placeholder', 'Add context for this review (does not change the outcome)')) + '">' +
                    '<button type="submit" class="btn btn-sm btn-outline-primary text-nowrap">' + esc(tr('pages.workspaces.add_note', 'Add note')) + '</button>' +
                    '</form>' +
                    '</div>' +
                    (review.snapshot_digest ? '<div class="small text-secondary mt-2 font-monospace">' + esc(tr('pages.workspaces.snapshot', 'Snapshot')) + ': ' + esc(review.snapshot_digest) + '</div>' : '') +
                    contextText +
                    '</div></div>'
                );
            }).join('');
            body.innerHTML =
                '<div class="alert alert-secondary small"><i class="fas fa-circle-info me-1"></i>' + esc(tr('pages.workspaces.reviews_intro', 'Inside the workspace children can experiment freely. Outward actions and project requests pass deterministic static checks first; findings cite evidence and never trigger punishment or automatic deletion. Static checks can miss issues and are not a guarantee.')) + '</div>' +
                cards;

            body.querySelectorAll('[data-ws-resolve]').forEach((button) => {
                button.addEventListener('click', () => handleResolve(button));
            });
            body.querySelectorAll('.ws-annotation-form').forEach((annotationForm) => {
                annotationForm.addEventListener('submit', (event) => handleAnnotation(event, annotationForm));
            });
        }

        async function loadReviews() {
            const data = await api(baseApi + '/reviews');
            renderReviews(data);
        }

        async function handleResolve(button) {
            clearNotice();
            const reviewId = Number(button.dataset.reviewId);
            const decision = button.dataset.wsResolve;
            const noteField = el('wd-resolve-note-' + reviewId);
            const note = noteField ? noteField.value.trim() : '';
            const idle = button.innerHTML;
            setButtonBusy(button, true, tr('js.workspaces.working', 'Working...'));
            try {
                await api(baseApi + '/reviews/' + reviewId + '/resolve', {
                    method: 'POST',
                    body: JSON.stringify({ decision, note: note || null }),
                });
                showNotice(notice, decision === 'allow'
                    ? tr('js.workspaces.review_allowed', 'Outward action allowed and recorded in the audit trail.')
                    : tr('js.workspaces.review_paused', 'Outward action kept paused and recorded in the audit trail.'), 'success');
                await Promise.all([loadReviews(), loadGrants(), loadAudit()]);
            } catch (err) {
                showNotice(notice, err.message, 'danger');
                setButtonBusy(button, false, '', idle);
            }
        }

        async function handleAnnotation(event, form) {
            event.preventDefault();
            clearNotice();
            const input = form.querySelector('input');
            const bodyText = input.value.trim();
            if (!bodyText) {
                input.focus();
                return;
            }
            const button = form.querySelector('button');
            const idle = button.innerHTML;
            setButtonBusy(button, true, tr('js.workspaces.working', 'Working...'));
            try {
                const reviewId = form.dataset.reviewId;
                await api(baseApi + '/reviews/' + reviewId + '/annotations', {
                    method: 'POST',
                    body: JSON.stringify({ body: bodyText }),
                });
                showNotice(notice, tr('js.workspaces.annotation_added', 'Note added to the review record.'), 'success');
                await Promise.all([loadReviews(), loadAudit()]);
            } catch (err) {
                showNotice(notice, err.message, 'danger');
                setButtonBusy(button, false, '', idle);
            }
        }

        /* --------------------------- Network grants -------------------------- */

        function renderGrants(data) {
            const body = el('wd-grants-body');
            if (!body) return;
            const grants = data.grants || [];
            if (!grants.length) {
                body.innerHTML = '<div class="alert alert-secondary small mb-0">' + esc(tr('pages.workspaces.no_grants', 'No project network grants have been requested. General web browsing and project-level network grants use separate pathways.')) + '</div>';
                return;
            }
            body.innerHTML =
                '<div class="alert alert-secondary small"><i class="fas fa-circle-info me-1"></i>' + esc(tr('pages.workspaces.grants_intro', 'Project network grants are limited to public hostnames and expire automatically. They do not cover localhost, private networks, metadata services or arbitrary internet access.')) + '</div>' +
                grants.map((grant) =>
                    '<div class="border rounded p-3 mb-3">' +
                    '<div class="d-flex align-items-center justify-content-between gap-2 flex-wrap mb-2">' +
                    '<div><strong>' + esc(grant.project_name) + '</strong> ' + badge(grant.status, toneFor(grant.status)) + '</div>' +
                    (grant.status === 'active' && !grant.expired
                        ? '<button type="button" class="btn btn-sm btn-outline-danger" data-ws-revoke-grant="' + grant.id + '">' + esc(tr('pages.workspaces.revoke_grant', 'Revoke grant')) + '</button>'
                        : '') +
                    '</div>' +
                    '<div class="small mb-1">' + esc(tr('pages.workspaces.grant_destinations', 'Destinations')) + ': ' + (grant.destinations || []).map((host) => '<code>' + esc(host) + '</code>').join(' ') + '</div>' +
                    '<div class="small mb-1">' + esc(tr('pages.workspaces.grant_protocols', 'Protocols')) + ': ' + (grant.protocols || []).map((protocol) => badge(protocol, 'info')).join(' ') + ' · ' + esc(tr('pages.workspaces.grant_rate', '{rate} requests/min', { rate: grant.rate_limit_rpm })) + '</div>' +
                    '<div class="small text-secondary">' + esc(tr('pages.workspaces.grant_expires', 'Expires {when}', { when: formatDate(grant.expires_at) })) + (grant.revoked_at ? ' · ' + esc(tr('pages.workspaces.revoked_at', 'revoked {when}', { when: formatDate(grant.revoked_at) })) : '') + (grant.note ? ' · ' + esc(grant.note) : '') + '</div>' +
                    '</div>'
                ).join('');

            body.querySelectorAll('[data-ws-revoke-grant]').forEach((button) => {
                button.addEventListener('click', () => handleRevokeGrant(button));
            });
        }

        async function loadGrants() {
            const data = await api(baseApi + '/network-grants');
            renderGrants(data);
        }

        async function handleRevokeGrant(button) {
            clearNotice();
            if (!window.confirm(tr('pages.workspaces.confirm_revoke', 'Revoke this project network grant? The workspace supervisor applies the change on its next poll.'))) {
                return;
            }
            const grantId = button.dataset.wsRevokeGrant;
            const idle = button.innerHTML;
            setButtonBusy(button, true, tr('js.workspaces.working', 'Working...'));
            try {
                await api(baseApi + '/network-grants/' + grantId + '/revoke', {
                    method: 'POST',
                    body: JSON.stringify({ note: '' }),
                });
                showNotice(notice, tr('js.workspaces.grant_revoked', 'Project network grant revoked.'), 'success');
                await Promise.all([loadGrants(), loadAudit()]);
            } catch (err) {
                showNotice(notice, err.message, 'danger');
                setButtonBusy(button, false, '', idle);
            }
        }

        /* ------------------------------ Audit ------------------------------- */

        function renderAudit() {
            const body = el('wd-audit-body');
            if (!body) return;
            const summary = summaryData;
            const audit = auditData;
            if (!summary || !audit) {
                body.innerHTML = '<div class="text-secondary">' + esc(tr('pages.workspaces.loading', 'Loading...')) + '</div>';
                return;
            }
            const mode = summary.mode || summaryMode;
            document.querySelectorAll('#wd-summary-mode-group [data-summary-mode]').forEach((button) => {
                const active = button.dataset.summaryMode === mode;
                button.classList.toggle('active', active);
                button.classList.toggle('btn-secondary', active);
                button.classList.toggle('btn-outline-secondary', !active);
            });
            const lines = (summary.lines || []).map((line) =>
                '<li class="mb-2"><div>' + esc(line.text) + '</div>' +
                '<div class="mt-1">' + (line.evidence || []).map((id) => '<span class="badge text-bg-light border font-monospace me-1 ws-evidence-id">' + esc(id) + '</span>').join('') + '</div></li>'
            ).join('');
            const guarantees = (summary.guarantees || []).map((item) => '<li>' + esc(item) + '</li>').join('');
            const facts = summary.facts ? '<details class="mb-3"><summary class="small text-secondary">' + esc(tr('pages.workspaces.summary_facts', 'Summary facts ({mode})', { mode })) + '</summary><pre class="ws-pre mt-2 mb-0">' + esc(JSON.stringify(summary.facts, null, 2)) + '</pre></details>' : '';
            const events = audit.events || [];
            const eventRows = events.map((event) => {
                const dataText = event.data && Object.keys(event.data).length ? JSON.stringify(event.data, null, 2) : '';
                return (
                    '<tr>' +
                    '<td class="small text-nowrap">' + esc(formatDate(event.occurred_at)) + '</td>' +
                    '<td class="small">' + badge(event.origin || 'guardian', event.origin === 'supervisor' ? 'info' : 'secondary') + '</td>' +
                    '<td class="small">' + esc(event.event_type || '') + '</td>' +
                    '<td class="small">' + esc(event.actor || '') + ' · ' + esc(event.action || '') + '</td>' +
                    '<td class="small">' + badge(event.outcome || '', toneFor(event.outcome)) + '</td>' +
                    '<td class="small font-monospace">' + esc(event.sequence === null || event.sequence === undefined ? '—' : event.sequence) + '<div class="text-secondary">' + esc(event.event_id || '') + '</div></td>' +
                    '<td class="small">' + (event.rule_id ? '<span class="font-monospace">' + esc(event.rule_id) + '</span>' : '—') +
                    (event.target ? '<div class="text-secondary">' + esc(event.target) + '</div>' : '') +
                    (dataText ? '<details><summary class="text-secondary">' + esc(tr('pages.workspaces.event_data', 'data')) + '</summary><pre class="ws-pre mt-1 mb-0">' + esc(dataText) + '</pre></details>' : '') +
                    '</td>' +
                    '</tr>'
                );
            }).join('');
            const batches = audit.batches || [];
            body.innerHTML =
                '<div class="border rounded p-3 bg-body-tertiary">' +
                '<div class="small fw-semibold mb-2"><i class="fas fa-message me-1"></i>' + esc(tr('pages.workspaces.summary_heading', 'Deterministic activity summary')) + '</div>' +
                '<p class="mb-2">' + esc(summary.summary || '') + '</p>' +
                (lines ? '<ul class="small mb-2 ps-3">' + lines + '</ul>' : '') +
                facts +
                (guarantees ? '<ul class="small text-secondary mb-0 ps-3">' + guarantees + '</ul>' : '') +
                '</div>' +
                '<details class="mt-3">' +
                '<summary class="small text-secondary">' + esc(tr('pages.workspaces.full_audit_record', 'Full audit record')) + '</summary>' +
                '<div class="row g-2 mt-2 mb-3 small">' +
                '<div class="col-md-4"><div class="border rounded p-2 h-100"><div class="text-secondary">' + esc(tr('pages.workspaces.last_sequence', 'Last supervisor sequence')) + '</div><div class="font-monospace">' + esc(audit.last_sequence) + '</div></div></div>' +
                '<div class="col-md-4"><div class="border rounded p-2 h-100"><div class="text-secondary">' + esc(tr('pages.workspaces.last_batch_hash', 'Last signed batch hash')) + '</div><div class="font-monospace text-break">' + esc(audit.last_batch_hash || '—') + '</div></div></div>' +
                '<div class="col-md-4"><div class="border rounded p-2 h-100"><div class="text-secondary">' + esc(tr('pages.workspaces.signed_batches', 'Signed batches received')) + '</div><div>' + esc(batches.length) + ' · ' + (audit.append_only ? badge(tr('pages.workspaces.append_only', 'append-only'), 'success') : '') + '</div></div></div>' +
                '</div>' +
                '<div class="d-flex align-items-center justify-content-between flex-wrap gap-2 mb-2">' +
                '<h6 class="mb-0">' + esc(tr('pages.workspaces.audit_events', 'Audit events')) + '</h6>' +
                '<span class="small text-secondary">' + esc(tr('pages.workspaces.audit_note', 'Shown newest first. The child sees the same record through the supervisor; notes are separate records, never edits.')) + '</span>' +
                '</div>' +
                (events.length
                    ? '<div class="table-responsive"><table class="table table-sm align-middle mb-0"><thead><tr><th>' + esc(tr('pages.workspaces.col_time', 'Time')) + '</th><th>' + esc(tr('pages.workspaces.col_origin', 'Origin')) + '</th><th>' + esc(tr('pages.workspaces.col_type', 'Type')) + '</th><th>' + esc(tr('pages.workspaces.col_actor_action', 'Actor / action')) + '</th><th>' + esc(tr('pages.workspaces.col_outcome', 'Outcome')) + '</th><th>' + esc(tr('pages.workspaces.col_sequence', 'Sequence / event')) + '</th><th>' + esc(tr('pages.workspaces.col_rule', 'Rule / target')) + '</th></tr></thead><tbody>' + eventRows + '</tbody></table></div>'
                    : '<p class="small text-secondary mb-0">' + esc(tr('pages.workspaces.no_events', 'No audit events recorded yet.')) + '</p>') +
                '</details>';
        }

        async function loadAudit() {
            const results = await Promise.all([
                api(baseApi + '/summary?mode=' + encodeURIComponent(summaryMode)),
                api(baseApi + '/audit?limit=200'),
            ]);
            summaryData = results[0].summary;
            auditData = results[1];
            renderAudit();
        }

        async function loadSummaryOnly() {
            const data = await api(baseApi + '/summary?mode=' + encodeURIComponent(summaryMode));
            summaryData = data.summary;
            renderAudit();
        }

        /* ------------------------------ Loading ------------------------------ */

        async function loadDetail(resetPolicy) {
            const data = await api(baseApi);
            ws = data;
            if (resetPolicy) {
                policyDraft = deepClone(getPath(ws, 'policy.settings', {}));
            }
            renderHeader();
            renderOverview();
            if (resetPolicy || firstDetailLoad) {
                renderPolicy();
            }
            firstDetailLoad = false;
        }

        async function refreshAll() {
            clearNotice();
            const results = await Promise.allSettled([
                loadDetail(true),
                loadPackages(),
                loadReviews(),
                loadGrants(),
                loadAudit(),
            ]);
            const failed = results.find((result) => result.status === 'rejected');
            if (failed) {
                showNotice(notice, failed.reason && failed.reason.message ? failed.reason.message : tr('js.workspaces.request_failed', 'Request failed. Please try again.'), 'danger');
            }
        }

        const refreshButton = el('wd-refresh');
        if (refreshButton) {
            refreshButton.addEventListener('click', async () => {
                refreshButton.disabled = true;
                await refreshAll();
                refreshButton.disabled = false;
            });
        }

        let advancedVisible = false;
        const toggleAdvanced = el('wd-toggle-advanced');
        function setAdvancedVisible(visible) {
            advancedVisible = Boolean(visible);
            document.querySelectorAll('[data-ws-advanced]').forEach((node) => {
                node.classList.toggle('d-none', !advancedVisible);
            });
            if (toggleAdvanced) {
                toggleAdvanced.setAttribute('aria-expanded', advancedVisible ? 'true' : 'false');
                toggleAdvanced.innerHTML = '<i class="fas fa-sliders me-1"></i> ' + esc(advancedVisible
                    ? tr('pages.workspaces.hide_advanced', 'Hide advanced controls')
                    : tr('pages.workspaces.show_advanced', 'Show advanced controls'));
            }
        }
        if (toggleAdvanced) {
            toggleAdvanced.addEventListener('click', () => setAdvancedVisible(!advancedVisible));
        }

        const modeGroup = el('wd-summary-mode-group');
        if (modeGroup) {
            modeGroup.addEventListener('click', async (event) => {
                const button = event.target.closest('[data-summary-mode]');
                if (!button) return;
                clearNotice();
                summaryMode = button.dataset.summaryMode;
                try {
                    await loadSummaryOnly();
                } catch (err) {
                    showNotice(notice, err.message, 'danger');
                }
            });
        }

        renderHeader();
        renderOverview();
        renderPolicy();
        firstDetailLoad = false;
        refreshAll();
    }

    function boot() {
        const listRoot = document.getElementById('ws-list');
        if (listRoot) {
            bootList(listRoot);
            return;
        }
        const dataEl = document.getElementById('workspace-initial-data');
        if (dataEl) {
            bootDetail(dataEl);
        }
    }

    if (window.guardianWorkspacesLoaded) {
        boot();
        return;
    }
    window.guardianWorkspacesLoaded = true;
    document.addEventListener('guardian:page-ready', boot);
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', boot);
    } else {
        boot();
    }
})();
