/**
 * Device Files tab: browse, preview, search, upload and download.
 *
 * File bytes never travel over the agent WebSocket. The browser creates short
 * lived jobs through the session API and polls their status; the agent
 * transfers content directly to the server using one-time bearer tokens.
 */
(function () {
    'use strict';

    const TRANSFER_STORAGE_PREFIX = 'guardian-file-transfers:';
    const POLL_MS = 550;
    const PREVIEW_POLL_MS = 500;
    const TRANSFER_POLL_MS = 650;
    const PAGE_LIMIT = 50;
    const SEARCH_LIMIT = 100;
    const MAX_STORED_TRANSFERS = 12;
    const MAX_NAME_BYTES = 255;
    const TERMINAL_STATUSES = new Set(['completed', 'failed', 'canceled', 'expired']);
    const ACTIVE_TRANSFER_OPERATIONS = new Set(['download', 'upload', 'preview']);

    const ERROR_ALIASES = {
        forbidden: 'permission_denied',
        http_401: 'unauthorized',
        http_403: 'permission_denied',
        http_404: 'not_found',
        http_413: 'file_too_large',
        not_authenticated: 'unauthorized',
        session_expired: 'unauthorized',
        offline: 'device_offline',
        not_supported: 'unsupported_platform',
        unsupported: 'agent_unsupported',
    };

    const inflightLocations = new Map();
    let lastBootedRoot = null;
    const activePages = new Map();

    // ------------------------------------------------------------------
    // Small helpers
    // ------------------------------------------------------------------

    function jsText(key, params) {
        const fullKey = `device-files.${key}`;
        const raw = typeof window.guardianI18n === 'function'
            ? window.guardianI18n(fullKey, params)
            : fullKey;
        return raw === fullKey ? null : raw;
    }

    function tr(key, params) {
        const text = jsText(key, params);
        return text === null ? key : text;
    }

    function el(page, id) {
        return page.root.querySelector(`#${id}`);
    }

    function isAbort(err) {
        return Boolean(err) && (err.name === 'AbortError' || err.code === 20);
    }

    function isTerminal(status) {
        return TERMINAL_STATUSES.has(status);
    }

    function makeError(code) {
        const err = new Error(code || 'generic');
        err.code = code || 'generic';
        return err;
    }

    function errorText(err) {
        const raw = err && typeof err === 'object' && err.code ? String(err.code) : '';
        const code = ERROR_ALIASES[raw] || raw || 'generic';
        const text = jsText(`error_${code}`);
        if (text !== null) return text;
        const fallback = jsText('error_generic');
        return fallback !== null ? fallback : tr('error_generic');
    }

    function errorFromJob(job) {
        if (!job) return makeError('generic');
        if (job.status === 'canceled') return makeError('canceled');
        if (job.status === 'expired') return makeError('expired');
        const code = job.error && typeof job.error.code === 'string' ? job.error.code : '';
        return makeError(code || 'generic');
    }

    function delay(ms, signal) {
        return new Promise((resolve, reject) => {
            if (signal && signal.aborted) {
                reject(new DOMException('Aborted', 'AbortError'));
                return;
            }
            const timer = window.setTimeout(() => {
                if (signal) signal.removeEventListener('abort', onAbort);
                resolve();
            }, ms);
            function onAbort() {
                window.clearTimeout(timer);
                reject(new DOMException('Aborted', 'AbortError'));
            }
            if (signal) signal.addEventListener('abort', onAbort, { once: true });
        });
    }

    function formatBytes(value) {
        if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return '—';
        if (value < 1024) return `${Math.round(value)} B`;
        const units = ['KB', 'MB', 'GB', 'TB'];
        let size = value / 1024;
        let index = 0;
        while (size >= 1024 && index < units.length - 1) {
            size /= 1024;
            index += 1;
        }
        const digits = size >= 100 ? 0 : 1;
        try {
            return `${new Intl.NumberFormat(undefined, { maximumFractionDigits: digits }).format(size)} ${units[index]}`;
        } catch (_err) {
            return `${size.toFixed(digits)} ${units[index]}`;
        }
    }

    function formatDate(value) {
        if (!value) return '';
        const date = new Date(value);
        if (Number.isNaN(date.getTime())) return '';
        try {
            return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(date);
        } catch (_err) {
            return date.toLocaleString();
        }
    }

    function openDialog(dialog) {
        if (!dialog) return;
        if (typeof dialog.showModal === 'function') {
            if (!dialog.open) dialog.showModal();
            return;
        }
        dialog.setAttribute('open', '');
    }

    function closeDialog(dialog) {
        if (!dialog) return;
        if (typeof dialog.close === 'function') {
            if (dialog.open) dialog.close();
            return;
        }
        dialog.removeAttribute('open');
    }

    function csrfToken() {
        return window.csrfToken
            || (document.querySelector('meta[name="csrf-token"]')?.content || '');
    }

    function dialogIsOpen(dialog) {
        if (!dialog) return false;
        return Boolean(dialog.open) || dialog.hasAttribute('open');
    }

    // ------------------------------------------------------------------
    // API helpers
    // ------------------------------------------------------------------

    async function api(page, path, options) {
        const opts = options || {};
        const method = opts.method || 'GET';
        const headers = Object.assign({ Accept: 'application/json' }, opts.headers || {});
        const fetchOptions = {
            method,
            credentials: 'same-origin',
            headers,
            signal: opts.signal || page.signal,
        };
        if (method !== 'GET') {
            headers['X-CSRFToken'] = csrfToken();
        }
        if (opts.body !== undefined) {
            if (opts.body instanceof FormData) {
                fetchOptions.body = opts.body;
            } else {
                headers['Content-Type'] = 'application/json';
                fetchOptions.body = JSON.stringify(opts.body);
            }
        }
        let response;
        try {
            response = await fetch(page.apiBase + path, fetchOptions);
        } catch (err) {
            if (isAbort(err)) throw err;
            throw makeError('network');
        }
        let data = null;
        let text = '';
        try {
            text = await response.text();
        } catch (err) {
            if (isAbort(err)) throw err;
        }
        if (text) {
            try {
                data = JSON.parse(text);
            } catch (_err) {
                data = null;
            }
        }
        if (!response.ok || !data || data.success === false) {
            const code = (data && typeof data.code === 'string' && data.code)
                ? data.code
                : `http_${response.status}`;
            const err = makeError(code);
            err.status = response.status;
            err.serverMessage = data && typeof data.message === 'string' ? data.message : '';
            throw err;
        }
        return data;
    }

    function cancelJobKeepalive(page, jobId) {
        if (!jobId) return;
        try {
            fetch(`${page.apiBase}/jobs/${encodeURIComponent(jobId)}/cancel`, {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRFToken': csrfToken(),
                },
                body: '{}',
                keepalive: true,
            }).catch(() => {});
        } catch (_err) {
            // Ignore keepalive failures during teardown.
        }
    }

    // ------------------------------------------------------------------
    // Notices and page state
    // ------------------------------------------------------------------

    function showNotice(page, message, kind) {
        const box = el(page, 'files-inline-alert');
        const text = el(page, 'files-inline-alert-text');
        if (!box || !text) return;
        text.textContent = message || '';
        box.classList.toggle('is-info', kind === 'info');
        box.hidden = !message;
    }

    function hideNotice(page) {
        const box = el(page, 'files-inline-alert');
        const text = el(page, 'files-inline-alert-text');
        if (box) box.hidden = true;
        if (text) text.textContent = '';
    }

    function currentStorage(page) {
        if (!page.storageId) return null;
        return page.roots.find((entry) => entry.id === page.storageId) || null;
    }

    function createPageState(root, systemId, signal) {
        return {
            root,
            systemId,
            apiBase: `/api/devices/${encodeURIComponent(systemId)}/files`,
            signal,
            started: false,
            caps: null,
            capsSeq: 0,
            roots: [],
            rootsPermissionMessage: '',
            storageId: '',
            lastStorageId: '',
            storage: null,
            path: '',
            crumbs: [],
            entries: [],
            total: null,
            offset: 0,
            limit: PAGE_LIMIT,
            nextOffset: null,
            mode: 'browse',
            searchQuery: '',
            searchScanned: 0,
            searchTruncated: false,
            order: 'asc',
            viewState: 'idle',
            loading: false,
            loadingKind: null,
            location: null,
            locationSeq: 0,
            lastAttempt: null,
            stateAction: null,
            transfers: new Map(),
            transfersRestored: false,
            preview: null,
            previewSeq: 0,
            upload: {
                xhr: null,
                busy: false,
                file: null,
                nameEdited: false,
                cancelRequested: false,
            },
        };
    }

    // ------------------------------------------------------------------
    // Rendering: storage, breadcrumbs, rows, states
    // ------------------------------------------------------------------

    function hideSkeleton(page) {
        const skeleton = el(page, 'files-list-skeleton');
        const list = el(page, 'files-list');
        if (skeleton) skeleton.hidden = true;
        if (list) list.setAttribute('aria-busy', 'false');
    }

    function showSkeleton(page) {
        const skeleton = el(page, 'files-list-skeleton');
        const list = el(page, 'files-list');
        if (skeleton) skeleton.hidden = false;
        if (list) list.setAttribute('aria-busy', 'true');
        const table = el(page, 'files-table');
        if (table) table.hidden = true;
        hideListState(page);
        hidePagination(page);
    }

    function hideListState(page) {
        const state = el(page, 'files-list-state');
        if (state) state.hidden = true;
        page.stateAction = null;
    }

    function showListState(page, options) {
        const opts = options || {};
        const state = el(page, 'files-list-state');
        if (!state) return;
        hideSkeleton(page);
        const table = el(page, 'files-table');
        if (table) table.hidden = true;
        hidePagination(page);
        state.hidden = false;
        const icon = el(page, 'files-list-state-icon');
        if (icon) icon.className = `fas ${opts.icon || 'fa-folder-open'}`;
        const title = el(page, 'files-list-state-title');
        if (title) title.textContent = opts.title || '';
        const desc = el(page, 'files-list-state-desc');
        if (desc) desc.textContent = opts.desc || '';
        const action = el(page, 'files-list-state-action');
        if (action) {
            if (opts.actionLabel && typeof opts.onAction === 'function') {
                action.textContent = opts.actionLabel;
                action.disabled = false;
                action.classList.remove('d-none');
                page.stateAction = opts.onAction;
            } else {
                action.classList.add('d-none');
                page.stateAction = null;
            }
        }
    }

    function hidePagination(page) {
        const pagination = el(page, 'files-pagination');
        if (pagination) pagination.hidden = true;
    }

    function hideStatePanel(page) {
        const panel = el(page, 'files-state-panel');
        if (panel) panel.hidden = true;
        const loading = el(page, 'files-initial-loading');
        if (loading) loading.hidden = true;
        const unavailable = el(page, 'files-unavailable');
        if (unavailable) unavailable.hidden = true;
    }

    function showUnavailable(page, options) {
        stopLocationJob(page);
        page.capsSeq += 1;
        page.loading = false;
        page.loadingKind = null;
        page.viewState = 'unavailable';
        const panel = el(page, 'files-state-panel');
        const loading = el(page, 'files-initial-loading');
        const unavailable = el(page, 'files-unavailable');
        const workspace = el(page, 'files-workspace');
        if (panel) panel.hidden = false;
        if (loading) loading.hidden = true;
        if (unavailable) unavailable.hidden = false;
        if (workspace) workspace.hidden = true;
        const icon = el(page, 'files-unavailable-icon');
        if (icon) icon.className = `fas ${options.icon || 'fa-folder-minus'}`;
        const title = el(page, 'files-unavailable-title');
        if (title) title.textContent = options.title || '';
        const desc = el(page, 'files-unavailable-desc');
        if (desc) desc.textContent = options.desc || '';
        const retry = el(page, 'files-state-refresh-btn');
        if (retry) retry.hidden = !options.showRetry;
        const settings = el(page, 'files-android-settings-btn');
        if (settings) settings.classList.add('d-none');
        updateControls(page);
    }

    function updateOrderButton(page) {
        const button = el(page, 'files-order-btn');
        if (!button) return;
        const icon = button.querySelector('i');
        const isAsc = page.order !== 'desc';
        if (icon) icon.className = `fas ${isAsc ? 'fa-arrow-down-a-z' : 'fa-arrow-up-z-a'}`;
        const label = isAsc ? tr('sort_ascending') : tr('sort_descending');
        button.setAttribute('aria-label', label);
        button.title = label;
    }

    function renderStorageOptions(page) {
        const select = el(page, 'files-storage-select');
        if (!select) return;
        select.replaceChildren();
        page.roots.forEach((storage) => {
            const option = document.createElement('option');
            option.value = storage.id;
            let label = storage.name || storage.id;
            if (storage.access_state === 'permission_required') {
                label += ` — ${tr('storage_access_needed')}`;
            } else if (storage.access_state === 'unavailable') {
                label += ` — ${tr('storage_unavailable')}`;
            }
            option.textContent = label;
            select.appendChild(option);
        });
        select.disabled = page.roots.length === 0;
    }

    function chooseInitialStorage(page) {
        if (!page.roots.length) return null;
        if (page.lastStorageId) {
            const previous = page.roots.find((entry) => entry.id === page.lastStorageId);
            if (previous) return previous;
        }
        return (
            page.roots.find((entry) => entry.access_state === 'ready' && entry.readable !== false)
            || page.roots.find((entry) => entry.access_state === 'ready')
            || page.roots.find((entry) => entry.access_state === 'permission_required')
            || page.roots[0]
        );
    }

    function renderBreadcrumbs(page) {
        const nav = el(page, 'files-breadcrumbs');
        if (!nav) return;
        nav.replaceChildren();
        let crumbs = Array.isArray(page.crumbs) ? page.crumbs : [];
        if (!crumbs.length && page.storage) {
            crumbs = [{ name: page.storage.name || page.storage.id, path: '' }];
        }
        crumbs.forEach((crumb, index) => {
            if (!crumb || typeof crumb.name !== 'string') return;
            const item = document.createElement('li');
            item.className = 'breadcrumb-item';
            if (index === crumbs.length - 1) {
                const span = document.createElement('span');
                span.setAttribute('aria-current', 'location');
                span.textContent = crumb.name;
                item.appendChild(span);
            } else {
                const button = document.createElement('button');
                button.type = 'button';
                button.textContent = crumb.name;
                button.title = crumb.name;
                button.addEventListener('click', () => {
                    const target = typeof crumb.path === 'string' ? crumb.path : '';
                    navigateToFolder(page, target);
                });
                item.appendChild(button);
            }
            nav.appendChild(item);
        });
    }

    function entryIcon(entry) {
        if (entry.kind === 'directory') return 'fa-folder';
        switch (entry.preview_kind) {
            case 'image': return 'fa-file-image';
            case 'audio': return 'fa-file-audio';
            case 'video': return 'fa-file-video';
            case 'pdf': return 'fa-file-pdf';
            case 'text': return 'fa-file-lines';
            default: return 'fa-file';
        }
    }

    function createIconAction(iconClass, label) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'guardian-files__action';
        button.setAttribute('aria-label', label);
        button.title = label;
        const icon = document.createElement('i');
        icon.className = `fas ${iconClass}`;
        icon.setAttribute('aria-hidden', 'true');
        button.appendChild(icon);
        return button;
    }

    function renderEntries(page, entries) {
        const list = el(page, 'files-list');
        const table = el(page, 'files-table');
        if (!list || !table) return;
        list.replaceChildren();
        hideListState(page);
        hideSkeleton(page);
        const downloadAllowed = Boolean(page.caps && page.caps.permissions && page.caps.permissions.download);
        entries.forEach((entry) => {
            if (!entry || typeof entry.name !== 'string' || typeof entry.path !== 'string') return;
            const row = document.createElement('div');
            row.className = 'guardian-files__row';
            row.setAttribute('role', 'listitem');

            const main = document.createElement('button');
            main.type = 'button';
            main.className = 'guardian-files__entry-main';
            main.dataset.kind = entry.kind === 'directory' ? 'directory' : 'file';

            const iconWrap = document.createElement('span');
            iconWrap.className = 'guardian-files__entry-icon';
            iconWrap.setAttribute('aria-hidden', 'true');
            const icon = document.createElement('i');
            icon.className = `fas ${entryIcon(entry)}`;
            iconWrap.appendChild(icon);

            const textWrap = document.createElement('span');
            textWrap.className = 'guardian-files__entry-text';
            const name = document.createElement('span');
            name.className = 'guardian-files__entry-name';
            name.textContent = entry.name;
            name.title = entry.name;
            const mobileMeta = document.createElement('span');
            mobileMeta.className = 'guardian-files__entry-meta-mobile';
            const metaParts = [];
            if (entry.readable === false) metaParts.push(tr('entry_unreadable'));
            if (entry.kind === 'directory') metaParts.push(tr('folder_label'));
            else metaParts.push(formatBytes(entry.size));
            const modifiedText = formatDate(entry.modified);
            if (modifiedText) metaParts.push(modifiedText);
            mobileMeta.textContent = metaParts.join(' · ');
            textWrap.append(name, mobileMeta);
            main.append(iconWrap, textWrap);

            const canOpenFolder = entry.kind === 'directory' && entry.readable !== false;
            const canPreviewFile = entry.kind === 'file' && entry.readable !== false
                && entry.preview_kind && entry.preview_kind !== 'none' && downloadAllowed;

            if (canOpenFolder) {
                main.addEventListener('click', () => navigateToFolder(page, entry.path));
            } else if (canPreviewFile) {
                main.addEventListener('click', () => openPreviewForEntry(page, entry));
            } else {
                main.disabled = true;
                main.setAttribute('aria-disabled', 'true');
            }

            const sizeCell = document.createElement('span');
            sizeCell.className = 'guardian-files__cell guardian-files__col-size';
            sizeCell.textContent = entry.kind === 'directory' ? '—' : formatBytes(entry.size);

            const modifiedCell = document.createElement('span');
            modifiedCell.className = 'guardian-files__cell guardian-files__col-modified';
            modifiedCell.textContent = modifiedText || '—';

            const actions = document.createElement('span');
            actions.className = 'guardian-files__row-actions guardian-files__col-actions';

            if (entry.kind === 'directory') {
                const openButton = createIconAction('fa-chevron-right', tr('action_open_folder'));
                openButton.disabled = entry.readable === false;
                openButton.addEventListener('click', () => navigateToFolder(page, entry.path));
                actions.appendChild(openButton);
            } else if (entry.readable !== false) {
                if (canPreviewFile) {
                    const previewButton = createIconAction('fa-eye', tr('action_preview'));
                    previewButton.addEventListener('click', () => openPreviewForEntry(page, entry));
                    actions.appendChild(previewButton);
                }
                if (downloadAllowed) {
                    const downloadButton = createIconAction('fa-download', tr('action_download'));
                    downloadButton.addEventListener('click', async () => {
                        if (downloadButton.disabled) return;
                        downloadButton.disabled = true;
                        try {
                            await startDownloadForEntry(page, entry);
                        } finally {
                            downloadButton.disabled = false;
                        }
                    });
                    actions.appendChild(downloadButton);
                }
            }

            row.append(main, sizeCell, modifiedCell, actions);
            list.appendChild(row);
        });
        table.hidden = entries.length === 0;
    }

    function renderRowsOrEmpty(page, entries, emptyOptions) {
        if (!entries.length) {
            showListState(page, Object.assign({
                icon: 'fa-folder-open',
                title: tr('empty_folder_title'),
                desc: tr('empty_folder_desc'),
            }, emptyOptions || {}));
            return;
        }
        renderEntries(page, entries);
    }

    function updateSearchSummary(page) {
        const summary = el(page, 'files-search-summary');
        const text = el(page, 'files-search-summary-text');
        const clear = el(page, 'files-search-clear-btn');
        if (!summary || !text || !clear) return;
        if (page.loading && page.loadingKind === 'search') {
            summary.hidden = false;
            text.textContent = tr('searching', { query: page.pendingSearchQuery || '' });
            clear.hidden = false;
            clear.disabled = false;
            return;
        }
        if (page.mode === 'search' && !page.loading && page.viewState === 'ready') {
            summary.hidden = false;
            const key = page.searchTruncated ? 'search_summary_truncated' : 'search_summary';
            text.textContent = tr(key, {
                query: page.searchQuery,
                count: page.entries.length,
                scanned: page.searchScanned,
            });
            clear.hidden = false;
            clear.disabled = false;
            return;
        }
        summary.hidden = true;
        text.textContent = '';
    }

    function updatePagination(page) {
        const footer = el(page, 'files-pagination');
        if (!footer) return;
        if (page.mode !== 'browse' || page.viewState !== 'ready' || page.loading
            || !page.entries.length) {
            footer.hidden = true;
            return;
        }
        footer.hidden = false;
        const start = page.offset + 1;
        const end = page.offset + page.entries.length;
        const label = el(page, 'files-count-label');
        if (label) {
            if (typeof page.total === 'number') {
                label.textContent = tr('count_range', { start, end, total: page.total });
            } else {
                label.textContent = tr('count_page', { start, end });
            }
        }
        const prev = el(page, 'files-prev-btn');
        const next = el(page, 'files-next-btn');
        if (prev) prev.disabled = page.offset <= 0 || page.loading;
        if (next) {
            next.disabled = page.nextOffset === null || page.nextOffset === undefined
                || page.nextOffset <= page.offset || page.entries.length === 0 || page.loading;
        }
    }

    function renderBrowseView(page) {
        hideSkeleton(page);
        hideListState(page);
        page.viewState = 'ready';
        renderBreadcrumbs(page);
        updateSearchSummary(page);
        renderRowsOrEmpty(page, page.entries, {
            icon: 'fa-folder-open',
            title: tr('empty_folder_title'),
            desc: tr('empty_folder_desc'),
        });
        updatePagination(page);
        updateControls(page);
    }

    function renderSearchView(page) {
        hideSkeleton(page);
        hideListState(page);
        page.viewState = 'ready';
        renderBreadcrumbs(page);
        updateSearchSummary(page);
        renderRowsOrEmpty(page, page.entries, {
            icon: 'fa-magnifying-glass',
            title: tr('empty_search_title'),
            desc: tr('empty_search_desc', { query: page.searchQuery }),
            actionLabel: tr('clear_search'),
            onAction: () => clearSearch(page),
        });
        hidePagination(page);
        updateControls(page);
    }

    function showLocationError(page, err, retryAction, titleKey) {
        page.loading = false;
        page.loadingKind = null;
        page.viewState = 'error';
        updateSearchSummary(page);
        showListState(page, {
            icon: 'fa-triangle-exclamation',
            title: tr(titleKey || 'state_load_error_title'),
            desc: errorText(err),
            actionLabel: tr('try_again'),
            onAction: retryAction,
        });
        updateControls(page);
    }

    // ------------------------------------------------------------------
    // Controls
    // ------------------------------------------------------------------

    function updateControls(page) {
        const caps = page.caps;
        const workspace = el(page, 'files-workspace');
        const workspaceVisible = Boolean(workspace && !workspace.hidden);
        const permissions = (caps && caps.permissions) || {};
        const storage = currentStorage(page);
        const readyStorage = Boolean(
            storage && storage.access_state === 'ready' && storage.readable !== false
        );
        const canBrowse = Boolean(
            workspaceVisible && caps && caps.supported && caps.agent_online && permissions.browse
        );
        const loading = Boolean(page.loading);
        const readyView = canBrowse && page.viewState === 'ready' && !loading;
        const browseControls = readyView && page.mode === 'browse' && readyStorage;

        const storageSelect = el(page, 'files-storage-select');
        if (storageSelect) {
            storageSelect.disabled = !canBrowse || !page.roots.length || (loading && page.loadingKind === 'roots');
        }
        const searchInput = el(page, 'files-search-input');
        const searchSubmit = el(page, 'files-search-form')
            ? el(page, 'files-search-form').querySelector('button[type="submit"]')
            : null;
        if (searchInput) searchInput.disabled = !canBrowse || !readyStorage;
        if (searchSubmit) searchSubmit.disabled = !canBrowse || !readyStorage;
        const showHidden = el(page, 'files-show-hidden');
        if (showHidden) showHidden.disabled = !browseControls;
        const sortSelect = el(page, 'files-sort-select');
        if (sortSelect) sortSelect.disabled = !browseControls;
        const orderButton = el(page, 'files-order-btn');
        if (orderButton) orderButton.disabled = !browseControls;

        const uploadButton = el(page, 'files-upload-open-btn');
        const uploadAllowed = Boolean(
            caps && caps.supported && caps.agent_online && permissions.browse && permissions.upload
        );
        if (uploadButton) {
            uploadButton.classList.toggle('d-none', !uploadAllowed || !workspaceVisible);
            const uploadEnabled = Boolean(
                uploadAllowed && workspaceVisible && readyStorage
                && storage.writable !== false && page.mode === 'browse'
                && page.viewState === 'ready' && !loading
            );
            uploadButton.disabled = !uploadEnabled;
        }
        updateOrderButton(page);
    }

    function applyCapabilitiesState(page) {
        const caps = page.caps || {};
        const permissions = caps.permissions || {};
        if (!caps.supported) {
            showUnavailable(page, {
                icon: 'fa-folder-minus',
                title: tr('state_unsupported_title'),
                desc: tr('state_unsupported_desc'),
                showRetry: false,
            });
            return false;
        }
        if (!permissions.browse) {
            if (permissions.upload) {
                showUnavailable(page, {
                    icon: 'fa-folder-lock',
                    title: tr('state_no_browse_title'),
                    desc: tr('state_no_browse_desc'),
                    showRetry: false,
                });
            } else {
                showUnavailable(page, {
                    icon: 'fa-lock',
                    title: tr('state_no_permission_title'),
                    desc: tr('state_no_permission_desc'),
                    showRetry: false,
                });
            }
            return false;
        }
        if (!caps.agent_online) {
            showUnavailable(page, {
                icon: 'fa-plug-circle-xmark',
                title: tr('state_offline_title'),
                desc: tr('state_offline_desc'),
                showRetry: true,
            });
            return false;
        }
        return true;
    }

    // ------------------------------------------------------------------
    // Capability and roots loading
    // ------------------------------------------------------------------

    async function loadCapabilities(page) {
        stopLocationJob(page);
        page.capsSeq += 1;
        const seq = page.capsSeq;
        page.loading = false;
        page.loadingKind = null;
        page.viewState = 'idle';
        const panel = el(page, 'files-state-panel');
        const initial = el(page, 'files-initial-loading');
        const unavailable = el(page, 'files-unavailable');
        const workspace = el(page, 'files-workspace');
        if (panel) panel.hidden = false;
        if (initial) initial.hidden = false;
        if (unavailable) unavailable.hidden = true;
        if (workspace) workspace.hidden = true;
        updateControls(page);

        try {
            const data = await api(page, '/capabilities', { signal: page.signal });
            if (seq !== page.capsSeq || page.signal.aborted) return;
            page.caps = data.capabilities || {};
            if (!applyCapabilitiesState(page)) return;
            hideStatePanel(page);
            if (workspace) workspace.hidden = false;
            updateOrderButton(page);
            updateControls(page);
            await loadRoots(page);
        } catch (err) {
            if (isAbort(err) || seq !== page.capsSeq || page.signal.aborted) return;
            showUnavailable(page, {
                icon: 'fa-triangle-exclamation',
                title: tr('state_load_error_title'),
                desc: errorText(err),
                showRetry: true,
            });
        }
    }

    // ------------------------------------------------------------------
    // Location jobs (roots, browse, search) with cancellation
    // ------------------------------------------------------------------

    function stopWatching(tr) {
        if (!tr || !tr.watchController) return;
        const controller = tr.watchController;
        tr.watchController = null;
        controller.abort();
    }

    function stopLocationJob(page) {
        const loc = page.location;
        page.location = null;
        page.locationSeq += 1;
        if (!loc) return;
        if (loc.pageAbortHandler) {
            page.signal.removeEventListener('abort', loc.pageAbortHandler);
        }
        loc.canceledByStop = true;
        loc.controller.abort();
        if (loc.jobId && !loc.finished) {
            cancelJobKeepalive(page, loc.jobId);
        }
    }

    async function runLocationJob(page, operation, spec, seq) {
        const controller = new AbortController();
        const loc = { controller, jobId: null, finished: false, canceledByStop: false };
        page.location = loc;
        const onPageAbort = () => {
            if (page.location === loc) stopLocationJob(page);
        };
        loc.pageAbortHandler = onPageAbort;
        page.signal.addEventListener('abort', onPageAbort, { once: true });
        try {
            const created = await api(page, '/jobs', {
                method: 'POST',
                body: Object.assign({ operation }, spec),
                signal: controller.signal,
            });
            const first = created.job;
            if (!first || !first.id) throw makeError('generic');
            if (seq !== page.locationSeq || controller.signal.aborted) {
                cancelJobKeepalive(page, first.id);
                return null;
            }
            loc.jobId = first.id;
            let job = first;
            while (!isTerminal(job.status)) {
                await delay(POLL_MS, controller.signal);
                if (seq !== page.locationSeq || controller.signal.aborted) return null;
                const data = await api(page, `/jobs/${encodeURIComponent(first.id)}`, {
                    signal: controller.signal,
                });
                job = data.job;
            }
            loc.finished = true;
            loc.jobId = null;
            if (page.location === loc) page.location = null;
            return seq === page.locationSeq ? job : null;
        } catch (err) {
            if (loc.jobId && !loc.finished && !loc.canceledByStop) {
                cancelJobKeepalive(page, loc.jobId);
            }
            if (page.location === loc) page.location = null;
            if (isAbort(err) || seq !== page.locationSeq) return null;
            throw err;
        } finally {
            page.signal.removeEventListener('abort', onPageAbort);
            if (page.location === loc) page.location = null;
        }
    }

    async function loadRoots(page) {
        stopLocationJob(page);
        const seq = ++page.locationSeq;
        page.loading = true;
        page.loadingKind = 'roots';
        page.viewState = 'loading';
        page.roots = [];
        page.storage = null;
        page.storageId = '';
        page.path = '';
        page.crumbs = [];
        page.entries = [];
        page.total = null;
        page.offset = 0;
        page.nextOffset = null;
        page.mode = 'browse';
        page.searchQuery = '';
        page.searchScanned = 0;
        page.searchTruncated = false;
        page.lastAttempt = null;
        page.searchQuery = '';
        showNotice(page, '', 'info');
        const select = el(page, 'files-storage-select');
        if (select) select.replaceChildren();
        const searchInput = el(page, 'files-search-input');
        if (searchInput) searchInput.value = '';
        renderBreadcrumbs(page);
        updateSearchSummary(page);
        showSkeleton(page);
        updateControls(page);

        try {
            const job = await runLocationJob(page, 'roots', {}, seq);
            if (seq !== page.locationSeq || page.signal.aborted || !job) return;
            page.loading = false;
            page.loadingKind = null;
            if (job.status !== 'completed') {
                showLocationError(page, errorFromJob(job), () => loadRoots(page));
                return;
            }
            const result = job.result || {};
            page.roots = Array.isArray(result.storages) ? result.storages : [];
            page.rootsPermissionMessage = typeof result.permission_message === 'string'
                ? result.permission_message
                : '';
            renderStorageOptions(page);
            if (!page.roots.length) {
                page.viewState = 'empty';
                updateSearchSummary(page);
                renderBreadcrumbs(page);
                showListState(page, {
                    icon: 'fa-hard-drive',
                    title: tr('no_storages_title'),
                    desc: tr('no_storages_desc'),
                    actionLabel: tr('try_again'),
                    onAction: () => loadRoots(page),
                });
                updateControls(page);
                return;
            }
            const chosen = chooseInitialStorage(page);
            if (select && chosen) select.value = chosen.id;
            if (chosen) await activateStorage(page, chosen.id);
            else {
                page.viewState = 'error';
                showLocationError(page, makeError('generic'), () => loadRoots(page));
            }
        } catch (err) {
            if (seq !== page.locationSeq || page.signal.aborted) return;
            page.loading = false;
            page.loadingKind = null;
            showLocationError(page, err, () => {
                if (err && (err.code === 'device_offline' || err.code === 'agent_unsupported')) {
                    loadCapabilities(page);
                } else {
                    loadRoots(page);
                }
            });
        }
    }

    function showAccessState(page, storage) {
        hideSkeleton(page);
        updateSearchSummary(page);
        let desc = tr('access_desc');
        const extra = (storage && storage.message) || page.rootsPermissionMessage;
        if (extra) desc = `${desc} ${extra}`;
        showListState(page, {
            icon: 'fa-lock',
            title: tr('access_title'),
            desc,
            actionLabel: tr('open_android_settings'),
            onAction: () => requestAndroidAccess(page),
        });
        updateControls(page);
    }

    function showRootUnavailableState(page, storage) {
        hideSkeleton(page);
        updateSearchSummary(page);
        const desc = (storage && storage.message) || tr('root_unavailable_desc');
        showListState(page, {
            icon: 'fa-plug-circle-xmark',
            title: tr('root_unavailable_title'),
            desc,
            actionLabel: tr('try_again'),
            onAction: () => loadRoots(page),
        });
        updateControls(page);
    }

    async function activateStorage(page, storageId) {
        stopLocationJob(page);
        page.locationSeq += 1;
        const storage = page.roots.find((entry) => entry.id === storageId) || null;
        page.storage = storage;
        page.storageId = storage ? storage.id : '';
        if (storage) page.lastStorageId = storage.id;
        const select = el(page, 'files-storage-select');
        if (select && storage) select.value = storage.id;
        page.path = '';
        page.crumbs = [];
        page.entries = [];
        page.total = null;
        page.offset = 0;
        page.nextOffset = null;
        page.mode = 'browse';
        page.searchQuery = '';
        page.searchScanned = 0;
        page.searchTruncated = false;
        page.loading = false;
        page.loadingKind = null;
        page.lastAttempt = null;
        const searchInput = el(page, 'files-search-input');
        if (searchInput && searchInput.value) searchInput.value = '';
        hideListState(page);
        hideSkeleton(page);
        hidePagination(page);
        updateSearchSummary(page);
        renderBreadcrumbs(page);
        updateControls(page);

        if (!storage) {
            showLocationError(page, makeError('generic'), () => loadRoots(page));
            return;
        }
        if (storage.access_state === 'permission_required') {
            page.viewState = 'access';
            showAccessState(page, storage);
            return;
        }
        if (storage.access_state === 'unavailable' || storage.readable === false) {
            page.viewState = 'access';
            showRootUnavailableState(page, storage);
            return;
        }
        await loadBrowse(page, { path: '', offset: 0 });
    }

    async function requestAndroidAccess(page) {
        const button = el(page, 'files-list-state-action');
        if (button) button.disabled = true;
        try {
            const data = await api(page, '/access/request', {
                method: 'POST',
                body: {},
                signal: page.signal,
            });
            if (page.signal.aborted) return;
            showNotice(page, tr(data.opened ? 'access_opened' : 'access_not_opened'), 'info');
        } catch (err) {
            if (isAbort(err) || page.signal.aborted) return;
            showNotice(page, errorText(err), 'error');
        } finally {
            if (button && page.root.isConnected) button.disabled = false;
        }
    }

    function currentBrowseSpec(page, path, offset) {
        const showHidden = el(page, 'files-show-hidden');
        const sortSelect = el(page, 'files-sort-select');
        return {
            storage_id: page.storageId,
            path,
            show_hidden: Boolean(showHidden && showHidden.checked),
            sort: (sortSelect && sortSelect.value) || 'name',
            order: page.order === 'desc' ? 'desc' : 'asc',
            offset,
            limit: page.limit,
        };
    }

    async function loadBrowse(page, options) {
        const opts = options || {};
        const path = typeof opts.path === 'string' ? opts.path : '';
        const offset = typeof opts.offset === 'number' && opts.offset >= 0 ? opts.offset : 0;
        if (!page.storage || page.storage.access_state !== 'ready' || page.storage.readable === false) return;
        hideNotice(page);
        stopLocationJob(page);
        const seq = ++page.locationSeq;
        page.loading = true;
        page.loadingKind = 'browse';
        page.viewState = 'loading';
        page.lastAttempt = { path, offset };
        renderBreadcrumbs(page);
        updateSearchSummary(page);
        showSkeleton(page);
        updateControls(page);

        try {
            const job = await runLocationJob(
                page, 'browse', currentBrowseSpec(page, path, offset), seq
            );
            if (seq !== page.locationSeq || page.signal.aborted || !job) return;
            page.loading = false;
            page.loadingKind = null;
            if (job.status !== 'completed') {
                showLocationError(page, errorFromJob(job), () => loadBrowse(page, { path, offset }));
                return;
            }
            const result = job.result || {};
            page.mode = 'browse';
            page.path = typeof result.path === 'string' ? result.path : path;
            page.crumbs = Array.isArray(result.breadcrumbs) ? result.breadcrumbs : [];
            page.entries = Array.isArray(result.entries) ? result.entries : [];
            page.total = typeof result.total === 'number' ? result.total : null;
            page.nextOffset = typeof result.next_offset === 'number' ? result.next_offset : null;
            page.offset = offset;
            page.lastAttempt = null;
            renderBrowseView(page);
        } catch (err) {
            if (seq !== page.locationSeq || page.signal.aborted) return;
            showLocationError(page, err, () => {
                if (err && err.code === 'device_offline') loadCapabilities(page);
                else loadBrowse(page, { path, offset });
            });
        }
    }

    function navigateToFolder(page, path) {
        const target = typeof path === 'string' ? path : '';
        const searchInput = el(page, 'files-search-input');
        if (searchInput && searchInput.value) searchInput.value = '';
        updateSearchSummary(page);
        loadBrowse(page, { path: target, offset: 0 });
    }

    async function startSearch(page, query) {
        const trimmed = typeof query === 'string' ? query.trim() : '';
        if (!page.storage || page.storage.access_state !== 'ready' || page.storage.readable === false) return;
        if (!trimmed) {
            showNotice(page, tr('search_empty'), 'error');
            return;
        }
        hideNotice(page);
        stopLocationJob(page);
        const seq = ++page.locationSeq;
        page.loading = true;
        page.loadingKind = 'search';
        page.pendingSearchQuery = trimmed;
        const showHidden = el(page, 'files-show-hidden');
        const spec = {
            storage_id: page.storageId,
            path: page.path || '',
            query: trimmed,
            show_hidden: Boolean(showHidden && showHidden.checked),
            limit: SEARCH_LIMIT,
        };
        updateSearchSummary(page);
        showSkeleton(page);
        updateControls(page);

        const failSearch = (err) => {
            page.loading = false;
            page.loadingKind = null;
            page.pendingSearchQuery = '';
            updateControls(page);
            showLocationError(page, err, () => {
                if (err && err.code === 'device_offline') loadCapabilities(page);
                else startSearch(page, trimmed);
            }, 'search_error_title');
        };

        try {
            const job = await runLocationJob(page, 'search', spec, seq);
            if (seq !== page.locationSeq || page.signal.aborted || !job) return;
            page.loading = false;
            page.loadingKind = null;
            page.pendingSearchQuery = '';
            if (job.status !== 'completed') {
                failSearch(errorFromJob(job));
                return;
            }
            const result = job.result || {};
            page.mode = 'search';
            page.searchQuery = typeof result.query === 'string' ? result.query : trimmed;
            page.entries = Array.isArray(result.entries) ? result.entries : [];
            page.searchScanned = typeof result.scanned === 'number' ? result.scanned : 0;
            page.searchTruncated = Boolean(result.truncated);
            page.lastAttempt = null;
            renderSearchView(page);
        } catch (err) {
            if (seq !== page.locationSeq || page.signal.aborted) return;
            failSearch(err);
        }
    }

    function clearSearch(page) {
        const wasLoadingSearch = page.loading && page.loadingKind === 'search';
        const previousMode = page.mode;
        const input = el(page, 'files-search-input');
        if (input) input.value = '';
        page.pendingSearchQuery = '';
        if (wasLoadingSearch && previousMode === 'browse') {
            stopLocationJob(page);
            page.loading = false;
            page.loadingKind = null;
            updateSearchSummary(page);
            if (page.viewState === 'error' && page.lastAttempt) {
                const retry = page.lastAttempt;
                loadBrowse(page, { path: retry.path, offset: retry.offset });
            } else if (page.viewState === 'ready') {
                renderBrowseView(page);
            } else if (page.storage && page.storage.access_state === 'ready'
                && page.storage.readable !== false) {
                loadBrowse(page, { path: page.path || '', offset: page.offset || 0 });
            } else {
                updateControls(page);
            }
            return;
        }
        if (wasLoadingSearch) {
            stopLocationJob(page);
            page.loading = false;
            page.loadingKind = null;
        }
        if (previousMode === 'search') {
            page.mode = 'browse';
        }
        updateSearchSummary(page);
        if (page.storage && page.storage.access_state === 'ready' && page.storage.readable !== false) {
            loadBrowse(page, { path: page.path || '', offset: 0 });
        } else {
            renderBrowseView(page);
        }
    }

    function refreshCurrent(page) {
        if (!page.caps || !el(page, 'files-workspace') || el(page, 'files-workspace').hidden) {
            loadCapabilities(page);
            return;
        }
        const input = el(page, 'files-search-input');
        if ((page.mode === 'search' || page.loadingKind === 'search')
            && input && input.value.trim()) {
            startSearch(page, input.value.trim());
            return;
        }
        if (page.storage && page.storage.access_state === 'ready' && page.storage.readable !== false) {
            if (page.viewState === 'error' && page.lastAttempt) {
                const retry = page.lastAttempt;
                loadBrowse(page, { path: retry.path, offset: retry.offset });
            } else {
                loadBrowse(page, { path: page.path || '', offset: page.offset || 0 });
            }
            return;
        }
        if (page.storage && page.storage.access_state === 'permission_required') {
            loadRoots(page);
            return;
        }
        loadCapabilities(page);
    }

    // ------------------------------------------------------------------
    // Transfers (download / upload / preview jobs that outlive a view)
    // ------------------------------------------------------------------

    function transferStorageKey(page) {
        return `${TRANSFER_STORAGE_PREFIX}${page.systemId}`;
    }

    function readStoredTransfers(page) {
        try {
            const raw = window.sessionStorage.getItem(transferStorageKey(page));
            if (!raw) return [];
            const parsed = JSON.parse(raw);
            if (!Array.isArray(parsed)) return [];
            return parsed
                .filter((item) => item && typeof item.id === 'string'
                    && /^[0-9a-f]{32}$/.test(item.id)
                    && ACTIVE_TRANSFER_OPERATIONS.has(item.operation))
                .slice(-MAX_STORED_TRANSFERS)
                .map((item) => ({
                    id: item.id,
                    operation: item.operation,
                    name: typeof item.name === 'string' ? item.name.slice(0, 255) : '',
                    storageId: typeof item.storageId === 'string' ? item.storageId.slice(0, 128) : '',
                    folderPath: typeof item.folderPath === 'string' ? item.folderPath.slice(0, 4096) : '',
                }));
        } catch (_err) {
            return [];
        }
    }

    function persistTransfers(page) {
        try {
            const items = Array.from(page.transfers.values()).map((item) => ({
                id: item.id,
                operation: item.operation,
                name: item.name || '',
                storageId: item.storageId || '',
                folderPath: item.folderPath || '',
            }));
            if (!items.length) {
                window.sessionStorage.removeItem(transferStorageKey(page));
            } else {
                window.sessionStorage.setItem(transferStorageKey(page), JSON.stringify(items));
            }
        } catch (_err) {
            // Storage quota or privacy mode: transfers still work for this view.
        }
    }

    function trimTransfers(page) {
        while (page.transfers.size >= MAX_STORED_TRANSFERS) {
            let victimId = null;
            for (const [id, item] of page.transfers.entries()) {
                if (!item.job || isTerminal(item.job.status)) {
                    victimId = id;
                    break;
                }
            }
            if (!victimId) victimId = page.transfers.keys().next().value;
            if (!victimId) break;
            const victim = page.transfers.get(victimId);
            stopWatching(victim);
            page.transfers.delete(victimId);
        }
    }

    function operationLabel(operation) {
        if (operation === 'upload') return tr('transfer_operation_upload');
        if (operation === 'download') return tr('transfer_operation_download');
        return tr('transfer_operation_preview');
    }

    function progressInfo(progress) {
        if (!progress || typeof progress !== 'object') return { percent: null, label: '' };
        let percent = typeof progress.percent === 'number' && Number.isFinite(progress.percent)
            ? Math.max(0, Math.min(100, Math.round(progress.percent)))
            : null;
        const total = typeof progress.total === 'number' && progress.total > 0 ? progress.total : null;
        const current = typeof progress.current === 'number' && progress.current >= 0 ? progress.current : 0;
        if (percent === null && total) {
            percent = Math.max(0, Math.min(100, Math.round((current / total) * 100)));
        }
        let label = '';
        if (total && percent !== null) {
            label = tr('transfer_progress', {
                percent,
                done: formatBytes(current),
                total: formatBytes(total),
            });
        } else if (percent !== null) {
            label = tr('transfer_percent', { percent });
        }
        return { percent, label, total };
    }

    function isActiveTransfer(item) {
        if (item.job) return !isTerminal(item.job.status);
        return Boolean(item.watchController) && !item.unavailable;
    }

    function buildTransferItem(page, item) {
        const li = document.createElement('li');
        li.className = 'guardian-files__transfer';
        li.dataset.transferId = item.id;

        const head = document.createElement('div');
        head.className = 'guardian-files__transfer-head';

        const iconWrap = document.createElement('span');
        iconWrap.className = 'guardian-files__transfer-icon';
        iconWrap.setAttribute('aria-hidden', 'true');
        const icon = document.createElement('i');
        if (item.operation === 'upload') icon.className = 'fas fa-arrow-up-from-bracket';
        else if (item.operation === 'download') icon.className = 'fas fa-arrow-down';
        else icon.className = 'fas fa-eye';
        iconWrap.appendChild(icon);

        const text = document.createElement('div');
        text.className = 'guardian-files__transfer-text';
        const name = document.createElement('div');
        name.className = 'guardian-files__transfer-name';
        name.textContent = item.name || operationLabel(item.operation);
        name.title = name.textContent;
        const desc = document.createElement('div');
        desc.className = 'guardian-files__transfer-desc';

        const job = item.job;
        let descText = '';
        let descClass = '';
        if (item.unavailable) {
            descText = tr('transfer_unavailable');
            descClass = 'is-error';
        } else if (item.connectionIssue) {
            descText = tr('transfer_connection_retry');
        } else if (!job) {
            descText = tr('transfer_status_queued');
        } else if (job.status === 'queued') {
            descText = tr('transfer_status_queued');
        } else if (job.status === 'running') {
            const key = item.operation === 'upload'
                ? 'transfer_status_uploading'
                : item.operation === 'preview'
                    ? 'transfer_status_previewing'
                    : 'transfer_status_downloading';
            descText = tr(key);
            const progress = progressInfo(job.progress);
            if (progress.label) descText = `${descText} · ${progress.label}`;
        } else if (job.status === 'completed') {
            const key = item.operation === 'upload'
                ? 'transfer_status_done_upload'
                : item.operation === 'preview'
                    ? 'transfer_status_done_preview'
                    : 'transfer_status_done_download';
            descText = tr(key);
            descClass = 'is-success';
        } else if (job.status === 'failed') {
            descText = tr('transfer_failed', { reason: errorText(errorFromJob(job)) });
            descClass = 'is-error';
        } else if (job.status === 'canceled') {
            descText = tr('transfer_status_canceled');
        } else if (job.status === 'expired') {
            descText = tr('transfer_status_expired');
        } else {
            descText = tr('transfer_status_queued');
        }
        if (descClass) desc.className = `guardian-files__transfer-desc ${descClass}`;
        else desc.className = 'guardian-files__transfer-desc';
        desc.textContent = descText;

        text.append(name, desc);
        head.append(iconWrap, text);
        li.appendChild(head);

        const active = isActiveTransfer(item);

        if (active && job && job.status === 'running') {
            const progress = progressInfo(job.progress);
            if (progress.total && progress.percent !== null) {
                const bar = document.createElement('div');
                bar.className = 'progress guardian-files__progress';
                bar.setAttribute('role', 'progressbar');
                bar.setAttribute('aria-valuemin', '0');
                bar.setAttribute('aria-valuemax', '100');
                bar.setAttribute('aria-valuenow', String(progress.percent));
                bar.setAttribute('aria-label', tr('transfer_progress_label', { name: name.textContent }));
                const fill = document.createElement('div');
                fill.className = 'progress-bar';
                fill.style.width = `${progress.percent}%`;
                bar.appendChild(fill);
                li.appendChild(bar);
            }
        }

        const actions = document.createElement('div');
        actions.className = 'guardian-files__transfer-actions';

        function addButton(label, handler, extraClass) {
            const button = document.createElement('button');
            button.type = 'button';
            button.className = `btn btn-sm ${extraClass || 'btn-outline-secondary'}`;
            button.textContent = label;
            button.addEventListener('click', handler);
            actions.appendChild(button);
            return button;
        }

        if (active) {
            const cancelButton = addButton(tr('transfer_cancel'), () => cancelTransfer(page, item));
            cancelButton.disabled = Boolean(item.canceling || item.retrying);
        } else {
            if (job && job.status === 'completed' && job.content_url) {
                if (item.operation === 'download') {
                    const link = document.createElement('a');
                    link.className = 'btn btn-sm guardian-btn-sage fw-bold';
                    link.href = `${job.content_url}?download=1`;
                    link.setAttribute('download', item.name || '');
                    link.textContent = tr('transfer_save');
                    actions.appendChild(link);
                } else if (item.operation === 'preview') {
                    const previewButton = addButton(
                        tr('transfer_open_preview'),
                        () => openPreviewFromTransfer(page, item),
                        'guardian-btn-sage fw-bold'
                    );
                    previewButton.disabled = Boolean(item.retrying);
                }
            }
            if (job && job.retryable && (job.status === 'failed' || job.status === 'canceled')) {
                const retryButton = addButton(tr('transfer_retry'), () => retryTransfer(page, item));
                retryButton.disabled = Boolean(item.retrying || item.canceling);
            }
            if (job || item.unavailable) {
                addButton(tr('transfer_dismiss'), () => dismissTransfer(page, item));
            }
        }

        if (actions.children.length) li.appendChild(actions);
        return li;
    }

    function renderTransfers(page) {
        const list = el(page, 'files-transfers-list');
        const empty = el(page, 'files-transfers-empty');
        const badge = el(page, 'files-transfers-count');
        if (!list || !empty) return;
        const items = Array.from(page.transfers.values()).reverse();
        list.replaceChildren();
        let activeCount = 0;
        items.forEach((item) => {
            if (isActiveTransfer(item)) activeCount += 1;
            list.appendChild(buildTransferItem(page, item));
        });
        empty.hidden = items.length > 0;
        list.hidden = items.length === 0;
        if (badge) {
            badge.hidden = activeCount === 0;
            badge.textContent = String(activeCount);
        }
    }

    function triggerBrowserDownload(page, item) {
        if (!item.job || !item.job.content_url) return;
        try {
            const anchor = document.createElement('a');
            anchor.href = `${item.job.content_url}?download=1`;
            anchor.download = item.name || '';
            anchor.rel = 'noopener';
            anchor.style.display = 'none';
            document.body.appendChild(anchor);
            anchor.click();
            anchor.remove();
        } catch (_err) {
            // The transfer panel keeps a manual save link as a fallback.
        }
    }

    function maybeRefreshUploadFolder(page, item) {
        if (!page.caps || !page.caps.permissions || !page.caps.permissions.browse) return;
        if (page.mode !== 'browse' || page.viewState !== 'ready' || page.loading) return;
        if (!page.storage || page.storage.access_state !== 'ready') return;
        if (page.storageId !== item.storageId || (page.path || '') !== (item.folderPath || '')) return;
        loadBrowse(page, { path: page.path || '', offset: page.offset || 0 });
    }

    function handleTransferFinished(page, item) {
        if (!item || item.notified) return;
        item.notified = true;
        const job = item.job;
        if (!job) return;
        if (job.status === 'completed') {
            if (item.operation === 'upload') {
                showNotice(page, tr('transfer_upload_completed', { name: item.name || '' }), 'info');
                persistTransfers(page);
                maybeRefreshUploadFolder(page, item);
            } else if (item.operation === 'download') {
                showNotice(page, tr('download_ready_notice', { name: item.name || '' }), 'info');
                if (!item.autoOpened) {
                    item.autoOpened = true;
                    triggerBrowserDownload(page, item);
                }
                persistTransfers(page);
            } else {
                persistTransfers(page);
            }
        } else if (job.status === 'failed') {
            showNotice(page, tr('transfer_failed_notice', {
                name: item.name || operationLabel(item.operation),
                reason: errorText(errorFromJob(job)),
            }), 'error');
            persistTransfers(page);
        } else {
            persistTransfers(page);
        }
    }

    async function watchTransfer(page, item, signal) {
        let delayMs = item.job ? TRANSFER_POLL_MS : 0;
        let failures = 0;
        while (!signal.aborted) {
            if (delayMs) {
                try {
                    await delay(delayMs, signal);
                } catch (err) {
                    if (isAbort(err)) return;
                    return;
                }
            }
            delayMs = TRANSFER_POLL_MS;
            if (signal.aborted) return;
            let data;
            try {
                data = await api(page, `/jobs/${encodeURIComponent(item.id)}`, { signal });
            } catch (err) {
                if (isAbort(err) || signal.aborted) return;
                const permanent = err.code === 'not_found' || err.code === 'permission_denied'
                    || err.code === 'unauthorized' || err.status === 404 || err.status === 403;
                if (permanent) {
                    if (item.restored) {
                        page.transfers.delete(item.id);
                        persistTransfers(page);
                    } else {
                        item.unavailable = true;
                        item.connectionIssue = false;
                        item.job = Object.assign({}, item.job || {
                            id: item.id,
                            operation: item.operation,
                            progress: { current: 0, total: null, percent: null },
                        }, {
                            status: 'failed',
                            retryable: false,
                            content_url: null,
                            error: { code: err.code || 'not_found', message: '' },
                        });
                    }
                    renderTransfers(page);
                    return;
                }
                if (err.code === 'network' || (typeof err.status === 'number' && err.status >= 500)
                    || err.code === 'http_500' || err.code === 'http_502' || err.code === 'http_503'
                    || err.code === 'http_504') {
                    failures += 1;
                    item.connectionIssue = true;
                    renderTransfers(page);
                    delayMs = Math.min(5000, 1000 + failures * 750);
                    continue;
                }
                item.unavailable = true;
                item.connectionIssue = false;
                item.job = Object.assign({}, item.job || {
                    id: item.id,
                    operation: item.operation,
                    progress: { current: 0, total: null, percent: null },
                }, {
                    status: 'failed',
                    retryable: false,
                    content_url: null,
                    error: { code: err.code || 'generic', message: '' },
                });
                renderTransfers(page);
                return;
            }
            if (signal.aborted || page.signal.aborted) return;
            failures = 0;
            item.connectionIssue = false;
            item.unavailable = false;
            item.job = data.job;
            if (data.job && data.job.result && data.job.result.name) {
                item.name = data.job.result.name;
            }
            if (data.job && !isTerminal(data.job.status)) {
                if (item.restored && !item.sawActive) {
                    item.sawActive = true;
                    item.notified = false;
                }
                renderTransfers(page);
                continue;
            }
            renderTransfers(page);
            if (data.job && isTerminal(data.job.status)) {
                if (item.restored && !item.sawActive) {
                    persistTransfers(page);
                    return;
                }
                handleTransferFinished(page, item);
                return;
            }
        }
    }

    function ensureWatching(page, item) {
        stopWatching(item);
        const controller = new AbortController();
        item.watchController = controller;
        const onPageAbort = () => controller.abort();
        page.signal.addEventListener('abort', onPageAbort, { once: true });
        watchTransfer(page, item, controller.signal)
            .catch(() => {})
            .finally(() => {
                page.signal.removeEventListener('abort', onPageAbort);
                if (item.watchController === controller) item.watchController = null;
            });
    }

    function defaultTransferName(page, operation, name) {
        if (name) return name;
        if (operation === 'preview') return tr('transfer_operation_preview');
        return operationLabel(operation);
    }

    function registerTransfer(page, job, meta, restored) {
        if (!job || !job.id) return null;
        trimTransfers(page);
        const operation = meta.operation || job.operation || 'download';
        const item = {
            id: job.id,
            operation,
            name: defaultTransferName(page, operation, meta.name),
            storageId: meta.storageId || '',
            folderPath: meta.folderPath || '',
            job,
            restored: Boolean(restored),
            notified: Boolean(restored),
            autoOpened: false,
            watchController: null,
            connectionIssue: false,
            canceling: false,
            retrying: false,
            unavailable: false,
        };
        if (job.result && job.result.name) item.name = job.result.name;
        page.transfers.set(job.id, item);
        persistTransfers(page);
        renderTransfers(page);
        if (isTerminal(job.status)) {
            if (!restored) handleTransferFinished(page, item);
        } else {
            ensureWatching(page, item);
        }
        return item;
    }

    async function restoreTransfers(page) {
        const stored = readStoredTransfers(page);
        if (!stored.length) {
            renderTransfers(page);
            return;
        }
        stored.forEach((meta) => {
            page.transfers.set(meta.id, {
                id: meta.id,
                operation: meta.operation,
                name: meta.name,
                storageId: meta.storageId,
                folderPath: meta.folderPath,
                job: null,
                restored: true,
                notified: true,
                autoOpened: false,
                watchController: null,
                connectionIssue: false,
                canceling: false,
                retrying: false,
                unavailable: false,
            });
        });
        renderTransfers(page);
        Array.from(page.transfers.values()).forEach((item) => ensureWatching(page, item));
    }

    async function createTransfer(page, body, meta) {
        try {
            const data = await api(page, '/jobs', {
                method: 'POST',
                body,
                signal: page.signal,
            });
            const job = data.job;
            registerTransfer(page, job, {
                operation: body.operation,
                name: meta && meta.name,
                storageId: body.storage_id || (meta && meta.storageId) || '',
                folderPath: meta && meta.folderPath !== undefined ? meta.folderPath : (page.path || ''),
            }, false);
            return job;
        } catch (err) {
            if (isAbort(err) || page.signal.aborted) return null;
            showNotice(page, errorText(err), 'error');
            return null;
        }
    }

    async function startDownloadForEntry(page, entry) {
        if (!page.caps || !page.caps.permissions || !page.caps.permissions.download) {
            showNotice(page, errorText(makeError('permission_denied')), 'error');
            return null;
        }
        if (!page.storageId) return null;
        return createTransfer(page, {
            operation: 'download',
            storage_id: page.storageId,
            path: entry.path,
        }, {
            name: entry.name,
            storageId: page.storageId,
            folderPath: page.path || '',
        });
    }

    async function cancelTransfer(page, item) {
        if (item.canceling) return;
        item.canceling = true;
        renderTransfers(page);
        try {
            const data = await api(page, `/jobs/${encodeURIComponent(item.id)}/cancel`, {
                method: 'POST',
                body: {},
                signal: page.signal,
            });
            if (page.signal.aborted) return;
            item.job = data.job;
            item.notified = true;
            item.connectionIssue = false;
            item.unavailable = false;
            item.autoOpened = true;
            stopWatching(item);
            persistTransfers(page);
        } catch (err) {
            if (isAbort(err) || page.signal.aborted) return;
            item.canceling = false;
            renderTransfers(page);
            showNotice(page, errorText(err), 'error');
            return;
        }
        item.canceling = false;
        renderTransfers(page);
        handleTransferFinished(page, item);
    }

    async function retryTransfer(page, item) {
        if (item.retrying) return;
        item.retrying = true;
        renderTransfers(page);
        try {
            const data = await api(page, `/jobs/${encodeURIComponent(item.id)}/retry`, {
                method: 'POST',
                body: {},
                signal: page.signal,
            });
            if (page.signal.aborted) return;
            item.job = data.job;
            item.restored = false;
            item.notified = false;
            item.autoOpened = false;
            item.unavailable = false;
            item.connectionIssue = false;
            if (data.job && data.job.result && data.job.result.name) {
                item.name = data.job.result.name;
            }
            item.retrying = false;
            persistTransfers(page);
            renderTransfers(page);
            if (isTerminal(item.job.status)) {
                handleTransferFinished(page, item);
            } else {
                ensureWatching(page, item);
            }
        } catch (err) {
            if (isAbort(err) || page.signal.aborted) return;
            item.retrying = false;
            renderTransfers(page);
            showNotice(page, errorText(err), 'error');
        }
    }

    function dismissTransfer(page, item) {
        stopWatching(item);
        page.transfers.delete(item.id);
        persistTransfers(page);
        renderTransfers(page);
    }

    // ------------------------------------------------------------------
    // Preview
    // ------------------------------------------------------------------

    function disposePreview(page, cancelActive) {
        const pv = page.preview;
        if (!pv) return;
        page.preview = null;
        if (pv.pageAbortHandler) {
            page.signal.removeEventListener('abort', pv.pageAbortHandler);
            pv.pageAbortHandler = null;
        }
        if (pv.controller) pv.controller.abort();
        if (cancelActive && pv.activeJobId) {
            cancelJobKeepalive(page, pv.activeJobId);
        }
        pv.activeJobId = null;
        pv.active = false;
    }

    function resetPreviewDom(page) {
        const title = el(page, 'files-preview-title');
        const meta = el(page, 'files-preview-meta');
        const body = el(page, 'files-preview-body');
        const download = el(page, 'files-preview-download');
        const cancel = el(page, 'files-preview-cancel');
        if (title) title.textContent = '';
        if (meta) meta.textContent = '';
        if (body) body.replaceChildren();
        if (download) {
            download.classList.add('d-none');
            download.removeAttribute('href');
            download.removeAttribute('download');
        }
        if (cancel) cancel.classList.add('d-none');
    }

    function closePreview(page) {
        disposePreview(page, true);
        resetPreviewDom(page);
        closeDialog(el(page, 'files-preview-dialog'));
    }

    function createPreviewSession(page) {
        disposePreview(page, true);
        resetPreviewDom(page);
        const controller = new AbortController();
        const pv = {
            controller,
            activeJobId: null,
            active: true,
            pageAbortHandler: null,
        };
        pv.pageAbortHandler = () => controller.abort();
        page.signal.addEventListener('abort', pv.pageAbortHandler, { once: true });
        page.preview = pv;
        return pv;
    }

    function setPreviewLoading(page, text, pv) {
        const body = el(page, 'files-preview-body');
        if (!body) return;
        const existing = body.querySelector('[data-preview-loading]');
        if (existing) {
            const label = existing.querySelector('[data-preview-loading-text]');
            if (label) label.textContent = text;
            return;
        }
        const wrap = document.createElement('div');
        wrap.className = 'guardian-files__preview-loading';
        wrap.setAttribute('data-preview-loading', 'true');
        const spinner = document.createElement('span');
        spinner.className = 'spinner-border spinner-border-sm text-success';
        spinner.setAttribute('aria-hidden', 'true');
        const label = document.createElement('span');
        label.setAttribute('data-preview-loading-text', 'true');
        label.setAttribute('role', 'status');
        label.textContent = text;
        wrap.append(spinner, label);
        body.replaceChildren(wrap);
    }

    function updatePreviewLoading(page, pv, job) {
        if (page.preview !== pv) return;
        const progress = progressInfo(job && job.progress);
        let text = tr('preview_loading');
        if (job && job.status === 'running' && progress.percent !== null) {
            text = tr('preview_loading_progress', { percent: progress.percent });
        }
        setPreviewLoading(page, text, pv);
    }

    function showPreviewFallback(page, pv, message, options) {
        if (page.preview !== pv) return;
        const opts = options || {};
        const body = el(page, 'files-preview-body');
        if (!body) return;
        const wrap = document.createElement('div');
        wrap.className = 'guardian-files__preview-fallback';
        const icon = document.createElement('i');
        icon.className = 'fas fa-file';
        icon.setAttribute('aria-hidden', 'true');
        const text = document.createElement('p');
        text.textContent = message;
        wrap.append(icon, text);
        if (opts.retrySpec) {
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'btn btn-sm btn-outline-secondary';
            button.textContent = tr('transfer_retry');
            button.addEventListener('click', () => {
                if (page.preview === pv) startPreview(page, opts.retrySpec);
            });
            wrap.appendChild(button);
        }
        body.replaceChildren(wrap);
    }

    async function renderPreviewContent(page, pv, job, result, finalName) {
        const kind = result.preview_kind || 'none';
        const body = el(page, 'files-preview-body');
        if (!body || page.preview !== pv) return;
        if (kind === 'none' || !job.content_url) {
            showPreviewFallback(page, pv, tr('preview_unsupported'));
            return;
        }
        const contentUrl = job.content_url;

        if (kind === 'text') {
            const response = await fetch(contentUrl, {
                method: 'GET',
                credentials: 'same-origin',
                headers: { Accept: 'text/plain' },
                signal: pv.controller.signal,
            });
            if (!response.ok) throw makeError(`http_${response.status}`);
            const text = await response.text();
            if (page.preview !== pv || pv.controller.signal.aborted) return;
            if (!text) {
                showPreviewFallback(page, pv, tr('preview_empty_file'));
                return;
            }
            const stack = document.createElement('div');
            stack.className = 'guardian-files__preview-stack';
            const pre = document.createElement('pre');
            pre.className = 'guardian-files__preview-text';
            pre.textContent = text;
            stack.appendChild(pre);
            if (response.headers.get('X-Preview-Truncated') === '1') {
                const note = document.createElement('p');
                note.className = 'guardian-files__preview-note';
                note.textContent = tr('preview_truncated');
                stack.appendChild(note);
            }
            body.replaceChildren(stack);
            return;
        }

        if (kind === 'image' || kind === 'audio' || kind === 'video') {
            let media;
            if (kind === 'image') {
                media = document.createElement('img');
                media.className = 'guardian-files__preview-media';
                media.src = contentUrl;
                media.alt = tr('preview_media_alt', { name: finalName });
            } else if (kind === 'audio') {
                media = document.createElement('audio');
                media.className = 'guardian-files__preview-audio';
                media.controls = true;
                media.preload = 'metadata';
                media.src = contentUrl;
            } else {
                media = document.createElement('video');
                media.className = 'guardian-files__preview-media';
                media.controls = true;
                media.preload = 'metadata';
                media.playsInline = true;
                media.setAttribute('playsinline', '');
                media.src = contentUrl;
            }
            media.addEventListener('error', () => {
                if (page.preview !== pv) return;
                showPreviewFallback(page, pv, tr('preview_media_failed'));
            });
            body.replaceChildren(media);
            return;
        }

        if (kind === 'pdf') {
            const frame = document.createElement('iframe');
            frame.className = 'guardian-files__preview-frame';
            frame.src = contentUrl;
            frame.title = tr('preview_iframe_title', { name: finalName });
            body.replaceChildren(frame);
            return;
        }

        showPreviewFallback(page, pv, tr('preview_unsupported'));
    }

    async function showCompletedPreview(page, pv, job, result, fallbackName, fallbackSize) {
        if (page.preview !== pv) return;
        const finalName = result.name || fallbackName || tr('transfer_operation_preview');
        const title = el(page, 'files-preview-title');
        const meta = el(page, 'files-preview-meta');
        const cancel = el(page, 'files-preview-cancel');
        if (title) title.textContent = finalName;
        if (meta) {
            const size = typeof result.size === 'number' ? result.size : fallbackSize;
            meta.textContent = typeof size === 'number' ? formatBytes(size) : '';
        }
        if (cancel) cancel.classList.add('d-none');
        if (job.content_url) {
            const download = el(page, 'files-preview-download');
            if (download) {
                download.href = `${job.content_url}?download=1`;
                download.setAttribute('download', finalName);
                download.classList.remove('d-none');
            }
        }
        setPreviewLoading(page, tr('preview_loading'), pv);
        try {
            await renderPreviewContent(page, pv, job, result, finalName);
        } catch (err) {
            if (isAbort(err) || page.preview !== pv) return;
            showPreviewFallback(page, pv, tr('preview_failed'));
        }
    }

    function openPreviewForEntry(page, entry) {
        if (!page.caps || !page.caps.permissions || !page.caps.permissions.download) {
            showNotice(page, errorText(makeError('permission_denied')), 'error');
            return;
        }
        if (!page.storageId) return;
        startPreview(page, {
            storageId: page.storageId,
            path: entry.path,
            name: entry.name,
            size: entry.size,
        });
    }

    async function startPreview(page, spec) {
        if (!page.caps || !page.caps.permissions || !page.caps.permissions.download) {
            showNotice(page, errorText(makeError('permission_denied')), 'error');
            return;
        }
        const pv = createPreviewSession(page);
        const initialName = spec.name || tr('transfer_operation_preview');
        const title = el(page, 'files-preview-title');
        const meta = el(page, 'files-preview-meta');
        const cancel = el(page, 'files-preview-cancel');
        if (title) title.textContent = initialName;
        if (meta) meta.textContent = typeof spec.size === 'number' ? formatBytes(spec.size) : '';
        if (cancel) cancel.classList.remove('d-none');
        setPreviewLoading(page, tr('preview_loading'), pv);
        openDialog(el(page, 'files-preview-dialog'));

        const retrySpec = {
            storageId: spec.storageId,
            path: spec.path,
            name: spec.name,
            size: spec.size,
        };

        try {
            const created = await api(page, '/jobs', {
                method: 'POST',
                body: {
                    operation: 'preview',
                    storage_id: spec.storageId,
                    path: spec.path,
                },
                signal: pv.controller.signal,
            });
            const first = created.job;
            if (!first || !first.id) throw makeError('generic');
            if (page.preview !== pv || pv.controller.signal.aborted) {
                cancelJobKeepalive(page, first.id);
                return;
            }
            pv.activeJobId = first.id;
            let job = first;
            updatePreviewLoading(page, pv, job);
            while (!isTerminal(job.status)) {
                await delay(PREVIEW_POLL_MS, pv.controller.signal);
                if (page.preview !== pv || pv.controller.signal.aborted) return;
                const data = await api(page, `/jobs/${encodeURIComponent(first.id)}`, {
                    signal: pv.controller.signal,
                });
                if (page.preview !== pv) return;
                job = data.job;
                if (isTerminal(job.status)) break;
                updatePreviewLoading(page, pv, job);
            }
            if (page.preview !== pv) return;
            pv.activeJobId = null;
            pv.active = false;
            if (cancel) cancel.classList.add('d-none');
            if (job.status === 'completed') {
                await showCompletedPreview(page, pv, job, job.result || {}, initialName, spec.size);
            } else if (page.preview === pv) {
                const message = job.status === 'canceled'
                    ? tr('preview_canceled')
                    : errorText(errorFromJob(job));
                showPreviewFallback(page, pv, message, { retrySpec });
            }
        } catch (err) {
            if (page.preview !== pv || isAbort(err)) return;
            if (pv.activeJobId) {
                const jobId = pv.activeJobId;
                pv.activeJobId = null;
                pv.active = false;
                cancelJobKeepalive(page, jobId);
            }
            if (cancel) cancel.classList.add('d-none');
            showPreviewFallback(page, pv, errorText(err), { retrySpec });
        }
    }

    function openPreviewFromTransfer(page, item) {
        const job = item.job;
        if (!job || job.status !== 'completed' || !job.content_url) {
            showNotice(page, tr('transfer_unavailable'), 'error');
            return;
        }
        const pv = createPreviewSession(page);
        const result = job.result || {};
        const name = result.name || item.name || tr('transfer_operation_preview');
        const title = el(page, 'files-preview-title');
        const meta = el(page, 'files-preview-meta');
        const cancel = el(page, 'files-preview-cancel');
        if (title) title.textContent = name;
        if (meta) meta.textContent = typeof result.size === 'number' ? formatBytes(result.size) : '';
        if (cancel) cancel.classList.add('d-none');
        openDialog(el(page, 'files-preview-dialog'));
        showCompletedPreview(page, pv, job, result, name,
            typeof result.size === 'number' ? result.size : undefined);
    }

    // ------------------------------------------------------------------
    // Upload dialog
    // ------------------------------------------------------------------

    function canUploadNow(page) {
        if (!page.caps || !page.caps.supported || !page.caps.agent_online) return false;
        const permissions = page.caps.permissions || {};
        if (!permissions.browse || !permissions.upload) return false;
        if (page.mode !== 'browse' || page.viewState !== 'ready' || page.loading) return false;
        const storage = currentStorage(page);
        if (!storage || storage.access_state !== 'ready' || storage.readable === false
            || storage.writable === false) {
            return false;
        }
        return Boolean(page.storageId);
    }

    function hideUploadError(page) {
        const error = el(page, 'files-upload-error');
        if (error) {
            error.hidden = true;
            error.textContent = '';
        }
    }

    function showUploadError(page, message) {
        const error = el(page, 'files-upload-error');
        if (!error) return;
        error.textContent = message || '';
        error.hidden = !message;
    }

    function hideUploadProgress(page) {
        const wrap = el(page, 'files-upload-progress-wrap');
        if (wrap) wrap.hidden = true;
        const bar = el(page, 'files-upload-progress');
        if (bar) bar.setAttribute('aria-valuenow', '0');
        const fill = el(page, 'files-upload-progress-bar');
        if (fill) fill.style.width = '0%';
        const value = el(page, 'files-upload-progress-value');
        if (value) value.textContent = '0%';
    }

    function updateUploadProgress(page, percent, label) {
        const clamped = Math.max(0, Math.min(100, Math.round(percent)));
        const wrap = el(page, 'files-upload-progress-wrap');
        if (wrap) wrap.hidden = false;
        const labelNode = el(page, 'files-upload-progress-label');
        if (labelNode) labelNode.textContent = label || tr('upload_phase_sending');
        const value = el(page, 'files-upload-progress-value');
        if (value) value.textContent = `${clamped}%`;
        const bar = el(page, 'files-upload-progress');
        if (bar) bar.setAttribute('aria-valuenow', String(clamped));
        const fill = el(page, 'files-upload-progress-bar');
        if (fill) fill.style.width = `${clamped}%`;
    }

    function setUploadBusy(page, busy) {
        page.upload.busy = busy;
        ['files-upload-input', 'files-upload-name', 'files-conflict-policy', 'files-upload-submit-btn']
            .forEach((id) => {
                const node = el(page, id);
                if (node) node.disabled = busy;
            });
        const cancel = el(page, 'files-upload-cancel-btn');
        if (cancel) cancel.textContent = busy ? tr('cancel_upload') : tr('cancel');
        const form = el(page, 'files-upload-form');
        if (form) form.setAttribute('aria-busy', busy ? 'true' : 'false');
    }

    function resetUploadDialog(page) {
        const form = el(page, 'files-upload-form');
        if (form) form.reset();
        const conflict = el(page, 'files-conflict-policy');
        if (conflict) conflict.value = 'rename';
        hideUploadError(page);
        hideUploadProgress(page);
        page.upload.cancelRequested = false;
        page.upload.file = null;
        page.upload.nameEdited = false;
        setUploadBusy(page, false);
    }

    function openUploadDialog(page) {
        if (!canUploadNow(page)) return;
        resetUploadDialog(page);
        const storage = currentStorage(page);
        const destination = el(page, 'files-upload-destination');
        if (destination && storage) {
            destination.textContent = tr('upload_to', {
                storage: storage.name || storage.id,
                path: page.path || tr('upload_root_path'),
            });
        }
        openDialog(el(page, 'files-upload-dialog'));
        window.requestAnimationFrame(() => {
            if (page.signal.aborted) return;
            const input = el(page, 'files-upload-input');
            if (input) input.focus();
        });
    }

    function handleUploadClose(page) {
        if (page.upload.busy) {
            const xhr = page.upload.xhr;
            if (xhr) {
                page.upload.cancelRequested = true;
                try {
                    xhr.abort();
                } catch (_err) {
                    // onabort handles cleanup.
                }
            }
            return;
        }
        closeDialog(el(page, 'files-upload-dialog'));
        resetUploadDialog(page);
    }

    function onUploadFileSelected(page) {
        const input = el(page, 'files-upload-input');
        const file = input && input.files && input.files[0];
        if (!file) {
            page.upload.file = null;
            return;
        }
        page.upload.file = file;
        const nameInput = el(page, 'files-upload-name');
        if (nameInput && (!page.upload.nameEdited || !nameInput.value.trim())) {
            nameInput.value = file.name || '';
            page.upload.nameEdited = false;
        }
        hideUploadError(page);
    }

    function validateUploadName(name) {
        if (!name) return 'upload_name_required';
        if (name === '.' || name === '..' || name.includes('/') || name.includes('\\')) {
            return 'upload_name_invalid';
        }
        if (/[\u0000-\u001f\u007f]/.test(name)) return 'upload_name_invalid';
        let bytes = name.length;
        try {
            if (typeof TextEncoder === 'function') bytes = new TextEncoder().encode(name).length;
        } catch (_err) {
            // Fall back to character length for environments without TextEncoder.
        }
        if (bytes > MAX_NAME_BYTES) return 'upload_name_too_long';
        return null;
    }

    function submitUpload(page) {
        if (page.upload.busy) return;
        if (!canUploadNow(page)) {
            showUploadError(page, errorText(makeError('not_ready')));
            return;
        }
        const input = el(page, 'files-upload-input');
        const file = (input && input.files && input.files[0]) || page.upload.file;
        if (!file) {
            showUploadError(page, tr('upload_no_file'));
            if (input) input.focus();
            return;
        }
        const nameInput = el(page, 'files-upload-name');
        const rawName = nameInput ? nameInput.value.trim() : '';
        const nameProblem = validateUploadName(rawName);
        if (nameProblem) {
            showUploadError(page, tr(nameProblem));
            if (nameInput) nameInput.focus();
            return;
        }
        const limits = (page.caps && page.caps.limits) || {};
        if (typeof limits.max_transfer_bytes === 'number' && file.size > limits.max_transfer_bytes) {
            showUploadError(page, tr('upload_file_too_large', {
                limit: formatBytes(limits.max_transfer_bytes),
            }));
            return;
        }
        const storage = currentStorage(page);
        if (!storage) {
            showUploadError(page, errorText(makeError('not_ready')));
            return;
        }
        const conflict = el(page, 'files-conflict-policy');
        const formData = new FormData();
        formData.append('storage_id', storage.id);
        formData.append('path', page.path || '');
        formData.append('name', rawName);
        formData.append('conflict_policy', (conflict && conflict.value) || 'rename');
        formData.append('file', file, rawName);

        const xhr = new XMLHttpRequest();
        page.upload.xhr = xhr;
        page.upload.cancelRequested = false;
        page.upload.file = file;
        setUploadBusy(page, true);
        hideUploadError(page);
        updateUploadProgress(page, 0, tr('upload_phase_sending'));

        xhr.open('POST', `${page.apiBase}/uploads`, true);
        xhr.withCredentials = true;
        xhr.setRequestHeader('Accept', 'application/json');
        xhr.setRequestHeader('X-CSRFToken', csrfToken());

        xhr.upload.onprogress = (event) => {
            if (page.upload.xhr !== xhr) return;
            if (event.lengthComputable && event.total > 0) {
                const percent = Math.min(100, Math.floor((event.loaded / event.total) * 100));
                const label = percent >= 100 ? tr('upload_phase_processing') : tr('upload_phase_sending');
                updateUploadProgress(page, percent, label);
            }
        };

        xhr.onload = () => {
            if (page.upload.xhr !== xhr) return;
            page.upload.xhr = null;
            let data = null;
            try {
                data = xhr.responseText ? JSON.parse(xhr.responseText) : null;
            } catch (_err) {
                data = null;
            }
            if (xhr.status >= 200 && xhr.status < 300 && data && data.success && data.job) {
                const meta = {
                    operation: 'upload',
                    name: rawName,
                    storageId: storage.id,
                    folderPath: page.path || '',
                };
                page.upload.file = null;
                page.upload.cancelRequested = false;
                setUploadBusy(page, false);
                hideUploadProgress(page);
                closeDialog(el(page, 'files-upload-dialog'));
                resetUploadDialog(page);
                registerTransfer(page, data.job, meta, false);
            } else {
                const code = (data && typeof data.code === 'string' && data.code)
                    ? data.code
                    : `http_${xhr.status}`;
                const err = makeError(code);
                err.status = xhr.status;
                err.serverMessage = data && typeof data.message === 'string' ? data.message : '';
                setUploadBusy(page, false);
                hideUploadProgress(page);
                showUploadError(page, errorText(err));
            }
        };

        xhr.onerror = () => {
            if (page.upload.xhr !== xhr) return;
            page.upload.xhr = null;
            if (page.upload.cancelRequested) {
                page.upload.cancelRequested = false;
                setUploadBusy(page, false);
                hideUploadProgress(page);
                closeDialog(el(page, 'files-upload-dialog'));
                resetUploadDialog(page);
                if (!page.signal.aborted) showNotice(page, tr('upload_canceled'), 'info');
                return;
            }
            setUploadBusy(page, false);
            hideUploadProgress(page);
            showUploadError(page, errorText(makeError('network')));
        };

        xhr.onabort = () => {
            if (page.upload.xhr !== xhr) return;
            const wasCancel = page.upload.cancelRequested;
            page.upload.xhr = null;
            page.upload.cancelRequested = false;
            setUploadBusy(page, false);
            hideUploadProgress(page);
            if (page.signal.aborted) {
                resetUploadDialog(page);
                return;
            }
            closeDialog(el(page, 'files-upload-dialog'));
            resetUploadDialog(page);
            if (wasCancel) showNotice(page, tr('upload_canceled'), 'info');
        };

        xhr.send(formData);
    }

    // ------------------------------------------------------------------
    // Lifecycle
    // ------------------------------------------------------------------

    function bindEvents(page) {
        const signal = page.signal;
        const on = (node, type, handler, options) => {
            if (!node) return;
            node.addEventListener(type, handler, Object.assign({ signal }, options || {}));
        };

        on(el(page, 'files-refresh-btn'), 'click', () => refreshCurrent(page));
        on(el(page, 'files-state-refresh-btn'), 'click', () => loadCapabilities(page));
        on(el(page, 'files-upload-open-btn'), 'click', () => openUploadDialog(page));
        on(el(page, 'files-inline-alert-close'), 'click', () => hideNotice(page));
        on(el(page, 'files-storage-select'), 'change', (event) => {
            const value = event.target && event.target.value;
            if (value) activateStorage(page, value);
        });
        on(el(page, 'files-search-form'), 'submit', (event) => {
            event.preventDefault();
            const input = el(page, 'files-search-input');
            const query = input ? input.value.trim() : '';
            if (!query) {
                showNotice(page, tr('search_empty'), 'error');
                if (input) input.focus();
                return;
            }
            startSearch(page, query);
        });
        on(el(page, 'files-show-hidden'), 'change', () => {
            if (page.mode === 'search' && page.searchQuery && !page.loading) {
                startSearch(page, page.searchQuery);
            } else if (page.mode === 'browse' && !page.loading) {
                loadBrowse(page, { path: page.path || '', offset: 0 });
            }
        });
        on(el(page, 'files-sort-select'), 'change', () => {
            if (page.mode === 'browse' && !page.loading) {
                loadBrowse(page, { path: page.path || '', offset: 0 });
            }
        });
        on(el(page, 'files-order-btn'), 'click', () => {
            page.order = page.order === 'asc' ? 'desc' : 'asc';
            updateOrderButton(page);
            if (page.mode === 'browse' && !page.loading) {
                loadBrowse(page, { path: page.path || '', offset: 0 });
            }
        });
        on(el(page, 'files-search-clear-btn'), 'click', () => clearSearch(page));
        on(el(page, 'files-prev-btn'), 'click', () => {
            if (page.loading || page.mode !== 'browse') return;
            const previousOffset = Math.max(0, (page.offset || 0) - page.limit);
            loadBrowse(page, { path: page.path || '', offset: previousOffset });
        });
        on(el(page, 'files-next-btn'), 'click', () => {
            if (page.loading || page.mode !== 'browse') return;
            if (page.nextOffset === null || page.nextOffset === undefined) return;
            loadBrowse(page, { path: page.path || '', offset: page.nextOffset });
        });
        on(el(page, 'files-list-state-action'), 'click', () => {
            if (typeof page.stateAction === 'function') page.stateAction();
        });
        on(el(page, 'files-android-settings-btn'), 'click', () => requestAndroidAccess(page));

        const previewDialog = el(page, 'files-preview-dialog');
        on(el(page, 'files-preview-close'), 'click', () => closePreview(page));
        on(el(page, 'files-preview-close-btn'), 'click', () => closePreview(page));
        on(el(page, 'files-preview-cancel'), 'click', () => closePreview(page));
        on(previewDialog, 'click', (event) => {
            if (event.target === previewDialog) closePreview(page);
        });
        on(previewDialog, 'close', () => {
            disposePreview(page, true);
            resetPreviewDom(page);
        });

        const uploadDialog = el(page, 'files-upload-dialog');
        on(el(page, 'files-upload-close'), 'click', () => handleUploadClose(page));
        on(el(page, 'files-upload-cancel-btn'), 'click', () => handleUploadClose(page));
        on(el(page, 'files-upload-form'), 'submit', (event) => {
            event.preventDefault();
            submitUpload(page);
        });
        on(el(page, 'files-upload-input'), 'change', () => onUploadFileSelected(page));
        on(el(page, 'files-upload-name'), 'input', () => {
            page.upload.nameEdited = true;
            hideUploadError(page);
        });
        on(uploadDialog, 'cancel', (event) => {
            if (page.upload.busy) event.preventDefault();
        });
        on(uploadDialog, 'close', () => {
            if (!page.upload.busy) resetUploadDialog(page);
        });
        on(uploadDialog, 'click', (event) => {
            if (event.target === uploadDialog && !page.upload.busy) {
                handleUploadClose(page);
            }
        });
    }

    function ensureStarted(page) {
        if (page.started || page.signal.aborted) return;
        page.started = true;
        if (!page.transfersRestored) {
            page.transfersRestored = true;
            restoreTransfers(page);
        }
        loadCapabilities(page);
    }

    function isFilesPaneVisible(root) {
        const pane = root.querySelector('#files-tab');
        return Boolean(pane && !pane.classList.contains('d-none'));
    }

    function initPage(root) {
        if (!root) return null;
        const existing = activePages.get(root);
        if (existing) return existing;
        const section = root.querySelector('#guardian-files');
        if (!section) return null;
        const systemId = section.dataset.systemId || root.dataset.systemId || '';
        if (!systemId) return null;
        const abortController = new AbortController();
        const page = createPageState(root, systemId, abortController.signal);
        page.abortController = abortController;
        activePages.set(root, page);
        lastBootedRoot = root;
        bindEvents(page);
        renderTransfers(page);
        updateOrderButton(page);
        if (isFilesPaneVisible(root)) ensureStarted(page);
        return page;
    }

    function bootPage() {
        const root = document.getElementById('device-detail-root');
        if (!root) return null;
        if (activePages.has(root)) return activePages.get(root);
        return initPage(root);
    }

    function teardownPages() {
        for (const page of Array.from(activePages.values())) {
            try {
                stopLocationJob(page);
                for (const item of page.transfers.values()) stopWatching(item);
                disposePreview(page, true);
                const previewDialog = el(page, 'files-preview-dialog');
                if (previewDialog) closeDialog(previewDialog);
                resetPreviewDom(page);
                const uploadDialog = el(page, 'files-upload-dialog');
                const upload = page.upload;
                if (upload.xhr) {
                    const xhr = upload.xhr;
                    upload.xhr = null;
                    upload.cancelRequested = true;
                    try {
                        xhr.abort();
                    } catch (_err) {
                        // Ignore abort failures while tearing down.
                    }
                }
                if (uploadDialog) closeDialog(uploadDialog);
                upload.busy = false;
                if (page.abortController) page.abortController.abort();
            } catch (_err) {
                // Teardown must continue for every page even if one cleanup fails.
            }
        }
        activePages.clear();
        lastBootedRoot = null;
    }

    function handleTabShown(event) {
        if (!event || !event.detail || event.detail.targetId !== '#files-tab') return;
        let page = bootPage();
        if (!page) return;
        ensureStarted(page);
    }

    if (window.guardianFilesScriptLoaded) return;
    window.guardianFilesScriptLoaded = true;

    if (window.GuardianSPA && typeof window.GuardianSPA.onRoute === 'function') {
        window.GuardianSPA.onRoute(teardownPages);
    }
    document.addEventListener('guardian:page-ready', () => {
        bootPage();
    });
    document.addEventListener('guardian:route', () => {
        teardownPages();
    });
    document.addEventListener('guardian:tab-shown', handleTabShown);
    window.addEventListener('guardian:tab-shown', handleTabShown);

    if (document.readyState !== 'loading') {
        bootPage();
    } else {
        document.addEventListener('DOMContentLoaded', () => bootPage());
    }
})();
