/**
 * Frigate-style canvas timeline for desktop device screenshot history.
 *
 * Exposes window.GuardianScreenshotTimeline.create({ systemId, signal, onAlert }).
 * The factory returns null when the timeline markup is not present (for example
 * when screen history is disabled for the device).
 */
(function () {
    'use strict';

    const MAX_DETAIL_ITEMS = 1000;
    const MAX_DETAIL_PAGES = 12;
    const OVERVIEW_REFRESH_DEBOUNCE_MS = 2000;
    const RESET_RELOAD_DEBOUNCE_MS = 300;
    const DETAIL_DEBOUNCE_MS = 220;
    const POLL_INTERVAL_MS = 15000;
    const TRANSIENT_NOTE_MS = 4000;
    const DEFAULT_VIEWPORT_ITEMS = 800;

    const TICK_STEPS_MS = [
        1000, 5000, 10000, 15000, 30000,
        60000, 120000, 300000, 600000, 900000, 1800000,
        3600000, 7200000, 10800000, 21600000,
        43200000, 86400000, 172800000, 604800000, 2592000000,
    ];

    function t(key, fallback) {
        if (typeof window.guardianI18n === 'function') {
            const value = window.guardianI18n(key);
            if (typeof value === 'string' && value && value !== key) return value;
        }
        return fallback !== undefined ? fallback : key;
    }

    function parseTime(value) {
        if (value === null || value === undefined || value === '') return null;
        const ms = Date.parse(value);
        return Number.isFinite(ms) ? ms : null;
    }

    function sameDay(aMs, bMs) {
        const a = new Date(aMs);
        const b = new Date(bMs);
        return a.getFullYear() === b.getFullYear()
            && a.getMonth() === b.getMonth()
            && a.getDate() === b.getDate();
    }

    function formatClock(ms, options) {
        const opts = options || {};
        const timeOpts = { hour: '2-digit', minute: '2-digit' };
        if (opts.seconds) timeOpts.second = '2-digit';
        if (opts.date) {
            return new Date(ms).toLocaleString([], {
                month: 'short',
                day: 'numeric',
                ...timeOpts,
            });
        }
        return new Date(ms).toLocaleTimeString([], timeOpts);
    }

    function formatOverlayTime(ms) {
        if (sameDay(ms, Date.now())) {
            return new Date(ms).toLocaleTimeString([], {
                hour: '2-digit',
                minute: '2-digit',
                second: '2-digit',
            });
        }
        return new Date(ms).toLocaleString([], {
            month: 'short',
            day: 'numeric',
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
        });
    }

    function formatDateTime(ms) {
        return new Date(ms).toLocaleString([], {
            month: 'short',
            day: 'numeric',
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
        });
    }

    function formatAxisLabel(ms, stepMs, spanMs) {
        if (spanMs >= 24 * 3600 * 1000) {
            return new Date(ms).toLocaleString([], {
                month: 'short',
                day: 'numeric',
                hour: '2-digit',
                minute: '2-digit',
            });
        }
        const opts = { hour: '2-digit', minute: '2-digit' };
        if (stepMs < 60000) opts.second = '2-digit';
        return new Date(ms).toLocaleTimeString([], opts);
    }

    function chooseTickStep(spanMs, maxTicks) {
        const target = Math.max(1, maxTicks);
        for (const step of TICK_STEPS_MS) {
            if (spanMs / step <= target) return step;
        }
        const last = TICK_STEPS_MS[TICK_STEPS_MS.length - 1];
        return Math.max(last, Math.ceil(spanMs / target / last) * last);
    }

    function fillRoundRect(ctx, x, y, w, h, r) {
        const radius = Math.max(0, Math.min(r, w / 2, h / 2));
        ctx.beginPath();
        ctx.moveTo(x + radius, y);
        ctx.arcTo(x + w, y, x + w, y + h, radius);
        ctx.arcTo(x + w, y + h, x, y + h, radius);
        ctx.arcTo(x, y + h, x, y, radius);
        ctx.arcTo(x, y, x + w, y, radius);
        ctx.closePath();
        ctx.fill();
    }

    function drawDiamond(ctx, x, y, r, color) {
        ctx.save();
        ctx.globalAlpha = 0.95;
        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.moveTo(x, y - r);
        ctx.lineTo(x + r, y);
        ctx.lineTo(x, y + r);
        ctx.lineTo(x - r, y);
        ctx.closePath();
        ctx.fill();
        ctx.restore();
    }

    function isAbortError(error) {
        return Boolean(error && (error.name === 'AbortError' || error.code === 20));
    }

    class ScreenshotTimeline {
        constructor(options) {
            const opts = options || {};
            this.systemId = String(opts.systemId || '');
            this.signal = opts.signal || null;
            this.onAlert = typeof opts.onAlert === 'function' ? opts.onAlert : function () {};

            this.domAbort = new AbortController();
            this.domSignal = this.domAbort.signal;
            this.requestAbort = new AbortController();
            this.destroyed = false;

            this.el = {
                root: document.getElementById('screenshot-timeline-root'),
                canvas: document.getElementById('screenshot-timeline-canvas'),
                minimap: document.getElementById('screenshot-timeline-minimap'),
                tooltip: document.getElementById('screenshot-timeline-tooltip'),
                tooltipImg: document.getElementById('screenshot-timeline-tooltip-img'),
                tooltipTime: document.getElementById('screenshot-timeline-tooltip-time'),
                tooltipWindow: document.getElementById('screenshot-timeline-tooltip-window'),
                note: document.getElementById('screenshot-timeline-note'),
                loading: document.getElementById('screen-history-loading'),
                empty: document.getElementById('screen-history-empty'),
                container: document.getElementById('screen-history-timeline-container'),
                previewImg: document.getElementById('timeline-preview-img'),
                overlayTime: document.getElementById('timeline-overlay-time'),
                overlayWindow: document.getElementById('timeline-overlay-window'),
                overlayUser: document.getElementById('timeline-overlay-user'),
                downloadLink: document.getElementById('timeline-download-link'),
                timeStart: document.getElementById('timeline-time-start'),
                activeTime: document.getElementById('timeline-active-time'),
                timeEnd: document.getElementById('timeline-time-end'),
                prevBtn: document.getElementById('timeline-prev-btn'),
                playBtn: document.getElementById('timeline-play-btn'),
                playLabel: document.getElementById('timeline-play-label'),
                nextBtn: document.getElementById('timeline-next-btn'),
                speedSelect: document.getElementById('timeline-speed-select'),
                counterLabel: document.getElementById('timeline-counter-label'),
                zoomInBtn: document.getElementById('timeline-zoom-in-btn'),
                zoomOutBtn: document.getElementById('timeline-zoom-out-btn'),
                fitBtn: document.getElementById('timeline-fit-btn'),
                liveBtn: document.getElementById('timeline-live-btn'),
            };

            this.ctx = this.el.canvas ? this.el.canvas.getContext('2d') : null;
            this.minimapCtx = this.el.minimap ? this.el.minimap.getContext('2d') : null;
            this.mainWidth = 0;
            this.mainHeight = 0;
            this.pixelRatio = 1;

            this.items = [];
            this.itemMap = new Map();
            this.itemIndex = new Map();
            this.preloadedIds = new Set();
            this.overview = this.createEmptyOverview();
            this.viewport = null;
            this.selectedId = null;
            this.followLive = true;
            this.hover = null;
            this.tooltipItemId = null;
            this.detailRange = null;
            this.detailRequestKey = null;
            this.detailController = null;
            this.detailTimer = null;
            this.overviewTimer = null;
            this.overviewRefreshing = false;
            this.resetTimer = null;
            this.pollTimer = null;
            this.noteTimer = null;
            this.transientNoteKey = null;
            this.playTimer = null;
            this.eventSource = null;
            this.resizeObserver = null;
            this.renderQueued = false;
            this.reloading = false;
            this.hasConnectedOnce = false;
            this.sseHealthy = false;
            this.drag = null;
            this.minimapDrag = false;

            this.bindEvents();

            if (this.signal) {
                if (this.signal.aborted) {
                    this.destroy();
                    return;
                }
                this.onExternalAbort = () => this.destroy();
                this.signal.addEventListener('abort', this.onExternalAbort, { once: true });
            }
        }

        createEmptyOverview() {
            return {
                startMs: null,
                endMs: null,
                bucketSeconds: 60,
                buckets: [],
                total: 0,
                minMs: null,
                maxMs: null,
                maxBucketCount: 1,
            };
        }

        timelineUrl() {
            return `/api/devices/${encodeURIComponent(this.systemId)}/screenshots/timeline`;
        }

        bindEvents() {
            const sig = this.domSignal;
            const el = this.el;
            const on = (node, type, handler, opts) => {
                if (!node) return;
                node.addEventListener(type, handler, { ...(opts || {}), signal: sig });
            };

            on(el.prevBtn, 'click', () => this.stepSelection(-1));
            on(el.nextBtn, 'click', () => this.stepSelection(1));
            on(el.playBtn, 'click', () => {
                if (this.playTimer) this.stopAutoplay();
                else this.startAutoplay();
            });
            on(el.speedSelect, 'change', () => {
                if (this.playTimer) {
                    const wasPlaying = true;
                    this.stopAutoplay();
                    if (wasPlaying) this.startAutoplay();
                }
            });
            on(el.zoomInBtn, 'click', () => this.zoomBy(1.5));
            on(el.zoomOutBtn, 'click', () => this.zoomBy(1 / 1.5));
            on(el.fitBtn, 'click', () => this.fitAll());
            on(el.liveBtn, 'click', () => this.jumpToLive());

            on(el.canvas, 'pointerdown', (event) => this.onCanvasPointerDown(event));
            on(el.canvas, 'pointermove', (event) => this.onCanvasPointerMove(event));
            on(el.canvas, 'pointerup', (event) => this.onCanvasPointerUp(event));
            on(el.canvas, 'pointercancel', (event) => this.onCanvasPointerUp(event));
            on(el.canvas, 'pointerleave', () => this.onCanvasPointerLeave());
            on(el.canvas, 'wheel', (event) => this.onCanvasWheel(event), { passive: false });

            on(el.minimap, 'pointerdown', (event) => this.onMinimapPointerDown(event));
            on(el.minimap, 'pointermove', (event) => this.onMinimapPointerMove(event));
            on(el.minimap, 'pointerup', (event) => this.onMinimapPointerUp(event));
            on(el.minimap, 'pointercancel', (event) => this.onMinimapPointerUp(event));

            on(window, 'keydown', (event) => this.onGlobalKeydown(event));
            on(document, 'visibilitychange', () => {
                if (document.visibilityState === 'visible' && !this.destroyed) {
                    this.refreshFromServerIfChanged();
                }
            });

            if (typeof ResizeObserver === 'function') {
                this.resizeObserver = new ResizeObserver(() => {
                    if (!this.destroyed) this.requestRender();
                });
                if (el.root) this.resizeObserver.observe(el.root);
                if (el.minimap && el.minimap.parentElement) this.resizeObserver.observe(el.minimap.parentElement);
            } else {
                on(window, 'resize', () => {
                    if (!this.destroyed) this.requestRender();
                });
            }
        }

        onGlobalKeydown(event) {
            if (this.destroyed) return;
            if (event.ctrlKey || event.metaKey || event.altKey) return;
            const activityTab = document.getElementById('activity-tab');
            if (!activityTab || activityTab.classList.contains('d-none')) return;
            const active = document.activeElement;
            if (active && (
                active.tagName === 'INPUT'
                || active.tagName === 'TEXTAREA'
                || active.tagName === 'SELECT'
                || active.isContentEditable
            )) {
                return;
            }

            if (event.code === 'Space') {
                event.preventDefault();
                if (this.el.playBtn) this.el.playBtn.click();
            } else if (event.code === 'ArrowLeft') {
                event.preventDefault();
                this.stepSelection(-1);
            } else if (event.code === 'ArrowRight') {
                event.preventDefault();
                this.stepSelection(1);
            } else if (event.code === 'Home') {
                event.preventDefault();
                this.selectBoundary('first');
            } else if (event.code === 'End') {
                event.preventDefault();
                this.selectBoundary('last');
            } else if (event.code === 'Equal' || event.code === 'NumpadAdd') {
                event.preventDefault();
                this.zoomBy(1.5);
            } else if (event.code === 'Minus' || event.code === 'NumpadSubtract') {
                event.preventDefault();
                this.zoomBy(1 / 1.5);
            } else if (event.code === 'Digit0' || event.code === 'Numpad0') {
                event.preventDefault();
                this.fitAll();
            }
        }

        selectBoundary(which) {
            if (!this.items.length) return;
            this.stopAutoplay();
            const item = which === 'first' ? this.items[0] : this.items[this.items.length - 1];
            this.ensureItemVisible(item);
            this.selectItem(item, { fromUser: true });
            if (which === 'last') {
                // Selecting the newest frame should keep the live control available.
                this.followLive = true;
                this.updateLiveButton();
            }
        }

        // ---- Data loading -------------------------------------------------

        async fetchJSON(url, options) {
            const opts = { credentials: 'same-origin', ...(options || {}) };
            if (!opts.signal) opts.signal = this.requestAbort.signal;
            const response = await fetch(url, opts);
            let data = null;
            try {
                data = await response.json();
            } catch (error) {
                data = null;
            }
            if (!response.ok || !data || data.success === false) {
                const message = (data && data.message) || `Request failed (${response.status})`;
                throw new Error(message);
            }
            return data;
        }

        async load() {
            if (this.destroyed) return;
            this.connectEvents();
            await this.reload({ initial: true, silent: false });
        }

        async refresh() {
            if (this.destroyed) return;
            await this.reload({ initial: false, silent: true });
        }

        async reload(options) {
            const opts = options || {};
            const initial = Boolean(opts.initial);
            const silent = Boolean(opts.silent);
            if (this.destroyed || this.reloading) return;
            this.reloading = true;
            if (initial) {
                this.resetTimelineState();
                if (!silent) this.setLoading(true);
            }
            try {
                const data = await this.fetchJSON(this.timelineUrl());
                if (this.destroyed) return;
                this.applyOverviewData(data);
                if (!this.overview.total) {
                    this.stopAutoplay();
                    this.clearLoadedItems();
                    this.selectedId = null;
                    this.viewport = null;
                    this.detailRange = null;
                    this.detailRequestKey = null;
                    this.cancelDetailRequest();
                    this.renderActiveFrame(null);
                    this.setLoading(false);
                    this.setEmptyState(true);
                    this.updateTimeLabels();
                    this.updateNote();
                    this.updateLiveButton();
                    this.renderAll();
                    return;
                }
                this.pruneLoadedItems();
                if (initial || !this.viewport) {
                    this.viewport = this.computeDefaultViewport();
                } else {
                    this.viewport = this.clampViewport(this.viewport);
                }
                if (this.followLive) this.alignViewportToLiveEdge();
                this.detailRequestKey = null;
                this.setLoading(false);
                this.setEmptyState(false);
                this.updateTimeLabels();
                this.updateNote();
                this.requestRender();
                await this.loadDetailForViewport();
            } catch (error) {
                if (isAbortError(error) || this.destroyed) return;
                this.setLoading(false);
                if (initial) this.setEmptyState(true);
                this.onAlert(error.message || t('device-detail.timeline_load_failed', 'Failed to load screenshots'), false);
            } finally {
                this.reloading = false;
            }
        }

        resetTimelineState() {
            this.stopAutoplay();
            this.cancelDetailRequest();
            if (this.detailTimer) {
                clearTimeout(this.detailTimer);
                this.detailTimer = null;
            }
            this.clearLoadedItems();
            this.selectedId = null;
            this.viewport = null;
            this.detailRange = null;
            this.detailRequestKey = null;
            this.followLive = true;
            this.hover = null;
            this.tooltipItemId = null;
            this.hideTooltip();
            this.setTransientNote(null);
            this.updateLiveButton();
        }

        clearLoadedItems() {
            this.items = [];
            this.itemMap.clear();
            this.itemIndex.clear();
            this.preloadedIds.clear();
        }

        applyOverviewData(data) {
            const bucketSeconds = Math.max(1, Number(data && data.bucket_seconds) || 60);
            const bucketMs = bucketSeconds * 1000;
            const rawBuckets = Array.isArray(data && data.buckets) ? data.buckets : [];
            const buckets = [];
            let maxCount = 1;
            for (const raw of rawBuckets) {
                const bucketStart = parseTime(raw && raw.start);
                if (bucketStart === null) continue;
                const count = Math.max(0, Number(raw.count) || 0);
                if (count > maxCount) maxCount = count;
                buckets.push({
                    startMs: bucketStart,
                    endMs: bucketStart + bucketMs,
                    count,
                    firstId: raw.first_id !== undefined ? raw.first_id : null,
                    lastId: raw.last_id !== undefined ? raw.last_id : null,
                });
            }
            buckets.sort((a, b) => a.startMs - b.startMs);

            let startMs = parseTime(data && data.start);
            let endMs = parseTime(data && data.end);
            const minMs = parseTime(data && data.min_captured_at);
            const maxMs = parseTime(data && data.max_captured_at);
            if (startMs === null || endMs === null) {
                if (minMs !== null && maxMs !== null) {
                    startMs = startMs === null ? minMs : startMs;
                    endMs = endMs === null ? maxMs + bucketMs : endMs;
                } else if (buckets.length) {
                    startMs = startMs === null ? buckets[0].startMs : startMs;
                    endMs = endMs === null ? buckets[buckets.length - 1].endMs : endMs;
                }
            }
            if (startMs !== null && endMs !== null && endMs <= startMs) {
                endMs = startMs + bucketMs;
            }
            this.overview = {
                startMs,
                endMs,
                bucketSeconds,
                buckets,
                total: Math.max(0, Number(data && data.total) || 0),
                minMs,
                maxMs,
                maxBucketCount: maxCount,
            };
        }

        computeDefaultViewport() {
            const overview = this.overview;
            if (overview.startMs === null || overview.endMs === null) return null;
            if (overview.total <= DEFAULT_VIEWPORT_ITEMS || !overview.buckets.length) {
                return { startMs: overview.startMs, endMs: overview.endMs };
            }
            let accumulated = 0;
            let startMs = overview.endMs;
            for (let i = overview.buckets.length - 1; i >= 0; i--) {
                const bucket = overview.buckets[i];
                if (accumulated > 0 && accumulated + bucket.count > DEFAULT_VIEWPORT_ITEMS) break;
                accumulated += bucket.count;
                startMs = bucket.startMs;
            }
            if (startMs >= overview.endMs) startMs = overview.endMs - overview.bucketSeconds * 1000;
            return this.clampViewport({ startMs, endMs: overview.endMs });
        }

        clampViewport(viewport) {
            if (!viewport) return null;
            const { startMs: fullStart, endMs: fullEnd } = this.overview;
            if (fullStart === null || fullEnd === null) return { startMs: viewport.startMs, endMs: viewport.endMs };
            const fullSpan = Math.max(1, fullEnd - fullStart);
            const bucketMs = Math.max(1, this.overview.bucketSeconds) * 1000;
            const minSpan = Math.min(Math.max(60000, bucketMs), fullSpan);
            const span = Math.max(minSpan, Math.min(fullSpan, viewport.endMs - viewport.startMs));
            if (span >= fullSpan) return { startMs: fullStart, endMs: fullEnd };
            let startMs = viewport.startMs;
            if (startMs < fullStart) startMs = fullStart;
            if (startMs + span > fullEnd) startMs = fullEnd - span;
            return { startMs, endMs: startMs + span };
        }

        alignViewportToLiveEdge() {
            if (!this.viewport || this.overview.startMs === null || this.overview.endMs === null) return;
            const fullSpan = Math.max(1, this.overview.endMs - this.overview.startMs);
            const bucketMs = Math.max(1, this.overview.bucketSeconds) * 1000;
            const minSpan = Math.min(Math.max(60000, bucketMs), fullSpan);
            const currentSpan = this.viewport.endMs - this.viewport.startMs;
            const span = Math.min(fullSpan, Math.max(currentSpan, minSpan));
            this.viewport = this.clampViewport({
                startMs: this.overview.endMs - span,
                endMs: this.overview.endMs,
            });
        }

        pruneLoadedItems() {
            if (this.overview.startMs === null || this.overview.endMs === null) return;
            let changed = false;
            for (const [id, item] of this.itemMap) {
                if (item.tsMs < this.overview.startMs || item.tsMs > this.overview.endMs) {
                    this.itemMap.delete(id);
                    changed = true;
                }
            }
            if (changed) {
                this.rebuildItemList();
                if (this.selectedId !== null && !this.itemMap.has(this.selectedId)) {
                    this.selectedId = null;
                }
            }
        }

        scheduleDetailLoad(immediate) {
            if (this.detailTimer) {
                clearTimeout(this.detailTimer);
                this.detailTimer = null;
            }
            if (immediate) {
                this.loadDetailForViewport();
                return;
            }
            this.detailTimer = setTimeout(() => {
                this.detailTimer = null;
                if (!this.destroyed) this.loadDetailForViewport();
            }, DETAIL_DEBOUNCE_MS);
        }

        cancelDetailRequest() {
            if (this.detailController) {
                try {
                    this.detailController.abort();
                } catch (error) {
                    // Ignore abort errors.
                }
                this.detailController = null;
            }
        }

        async loadDetailForViewport() {
            if (this.destroyed || !this.viewport || !this.overview.total) return;
            if (this.detailTimer) {
                clearTimeout(this.detailTimer);
                this.detailTimer = null;
            }
            const { startMs, endMs } = this.viewport;
            const requestKey = `${Math.round(startMs)}:${Math.round(endMs)}`;
            if (this.detailRequestKey === requestKey && this.detailRange
                && this.detailRange.startMs === startMs && this.detailRange.endMs === endMs) {
                return;
            }
            this.cancelDetailRequest();
            const controller = new AbortController();
            this.detailController = controller;
            this.detailRequestKey = requestKey;

            const collected = [];
            let truncated = false;
            try {
                const fromIso = new Date(startMs).toISOString();
                const toIso = new Date(endMs).toISOString();
                let cursor = null;
                for (let page = 0; page < MAX_DETAIL_PAGES; page++) {
                    const params = new URLSearchParams({
                        from: fromIso,
                        to: toIso,
                        per_page: '100',
                    });
                    if (cursor) params.set('before', cursor);
                    const url = `/api/devices/${encodeURIComponent(this.systemId)}/screenshots?${params.toString()}`;
                    const data = await this.fetchJSON(url, { signal: controller.signal });
                    const pageItems = Array.isArray(data.items) ? data.items : [];
                    collected.push(...pageItems);
                    cursor = data.next_cursor || null;
                    if (collected.length >= MAX_DETAIL_ITEMS) {
                        truncated = Boolean(cursor || data.has_more);
                        break;
                    }
                    if (!cursor || !pageItems.length) break;
                }
                if (this.destroyed || controller.signal.aborted) return;
                this.mergeItems(collected);
                this.detailRange = { startMs, endMs, truncated };
                if (this.followLive) {
                    const newest = this.items[this.items.length - 1];
                    if (newest) this.selectItem(newest, { fromUser: false });
                } else if (this.selectedId === null || !this.itemMap.has(this.selectedId)) {
                    const fallback = this.nearestItem((startMs + endMs) / 2)
                        || this.items[this.items.length - 1]
                        || null;
                    if (fallback) this.selectItem(fallback, { fromUser: false });
                }
                this.updateNote();
                this.requestRender();
            } catch (error) {
                if (isAbortError(error) || this.destroyed) return;
                if (this.detailRequestKey === requestKey) this.detailRequestKey = null;
                console.warn('Screenshot timeline detail load failed', error);
            }
        }

        normalizeItem(raw) {
            if (!raw) return null;
            const id = Number(raw.id);
            if (!Number.isFinite(id)) return null;
            const tsMs = parseTime(raw.captured_at);
            if (tsMs === null) return null;
            return {
                id,
                screenshotId: raw.screenshot_id || '',
                capturedAt: raw.captured_at,
                tsMs,
                linuxUsername: raw.linux_username || '',
                windowTitle: raw.active_window_title || '',
                contentHash: raw.content_hash || '',
                width: raw.width !== undefined ? raw.width : null,
                height: raw.height !== undefined ? raw.height : null,
            };
        }

        mergeItems(rawItems) {
            if (!Array.isArray(rawItems) || !rawItems.length) return false;
            let changed = false;
            for (const raw of rawItems) {
                const item = this.normalizeItem(raw);
                if (!item) continue;
                this.itemMap.set(item.id, item);
                changed = true;
            }
            if (changed) this.rebuildItemList();
            return changed;
        }

        rebuildItemList() {
            this.items = Array.from(this.itemMap.values()).sort(
                (a, b) => (a.tsMs - b.tsMs) || (a.id - b.id),
            );
            this.itemIndex = new Map();
            for (let i = 0; i < this.items.length; i++) {
                this.itemIndex.set(this.items[i].id, i);
            }
        }

        findBucket(timeMs) {
            const buckets = this.overview.buckets;
            let lo = 0;
            let hi = buckets.length - 1;
            while (lo <= hi) {
                const mid = (lo + hi) >> 1;
                const bucket = buckets[mid];
                if (timeMs < bucket.startMs) hi = mid - 1;
                else if (timeMs >= bucket.endMs) lo = mid + 1;
                else return bucket;
            }
            return null;
        }

        nearestItem(timeMs) {
            const items = this.items;
            if (!items.length) return null;
            let lo = 0;
            let hi = items.length - 1;
            while (lo < hi) {
                const mid = (lo + hi) >> 1;
                if (items[mid].tsMs < timeMs) lo = mid + 1;
                else hi = mid;
            }
            const after = items[lo];
            const before = lo > 0 ? items[lo - 1] : null;
            if (!before) return after;
            return (timeMs - before.tsMs) <= (after.tsMs - timeMs) ? before : after;
        }

        nearestItemInRange(timeMs, minMs, maxMs) {
            let best = null;
            let bestDelta = Infinity;
            for (const item of this.items) {
                if (item.tsMs < minMs) continue;
                if (item.tsMs >= maxMs) break;
                const delta = Math.abs(item.tsMs - timeMs);
                if (delta < bestDelta) {
                    best = item;
                    bestDelta = delta;
                }
            }
            return best;
        }

        selectedItem() {
            if (this.selectedId === null) return null;
            return this.itemMap.get(this.selectedId) || null;
        }

        async ensureItemsNear(timeMs) {
            const bucket = this.findBucket(timeMs);
            if (!bucket || bucket.count <= 0) return null;
            const paramsBase = {
                from: new Date(bucket.startMs).toISOString(),
                to: new Date(bucket.endMs).toISOString(),
                per_page: '100',
            };
            try {
                const collected = [];
                let cursor = null;
                for (let page = 0; page < 4; page++) {
                    const params = new URLSearchParams(paramsBase);
                    if (cursor) params.set('before', cursor);
                    const url = `/api/devices/${encodeURIComponent(this.systemId)}/screenshots?${params.toString()}`;
                    const data = await this.fetchJSON(url);
                    if (this.destroyed) return null;
                    const pageItems = Array.isArray(data.items) ? data.items : [];
                    collected.push(...pageItems);
                    cursor = data.next_cursor || null;
                    if (!cursor || !pageItems.length || collected.length >= 400) break;
                }
                this.mergeItems(collected);
                this.requestRender();
                return this.nearestItemInRange(timeMs, bucket.startMs, bucket.endMs)
                    || this.nearestItem(timeMs);
            } catch (error) {
                if (!isAbortError(error)) console.warn('Screenshot bucket fetch failed', error);
                return null;
            }
        }

        // ---- Selection & playback ----------------------------------------

        syncFollowLive(item) {
            const newest = this.items[this.items.length - 1];
            const bucketMs = Math.max(1, this.overview.bucketSeconds) * 1000;
            this.followLive = Boolean(
                item
                && newest
                && item.id === newest.id
                && this.viewport
                && this.viewport.endMs >= this.overview.endMs - bucketMs,
            );
        }

        selectItem(item, options) {
            if (!item) return;
            const opts = options || {};
            const changed = this.selectedId !== item.id;
            this.selectedId = item.id;
            this.renderActiveFrame(item);
            if (opts.fromUser) this.syncFollowLive(item);
            this.updateLiveButton();
            this.requestRender();
            if (changed && !opts.fromUser) this.setTransientNote(null);
        }

        async selectAtTime(timeMs, options) {
            const opts = options || {};
            if (!this.items.length) await this.ensureItemsNear(timeMs);
            if (!this.items.length) return;
            const bucket = this.findBucket(timeMs);
            let item = null;
            if (bucket && bucket.count > 0) {
                item = this.nearestItemInRange(timeMs, bucket.startMs, bucket.endMs);
                if (!item) item = await this.ensureItemsNear(timeMs);
            }
            if (!item) item = this.nearestItem(timeMs);
            if (!item) return;
            this.selectItem(item, { fromUser: false });
            this.syncFollowLive(item);
            this.updateLiveButton();
            if (opts.fromClick) this.updateGapNoteForTime(timeMs);
        }

        updateGapNoteForTime(timeMs) {
            const bucket = this.findBucket(timeMs);
            if (bucket && bucket.count > 0) {
                this.setTransientNote(null);
            } else {
                this.setTransientNote('device-detail.timeline_nearest_frame_note');
            }
        }

        stepSelection(delta) {
            if (!this.items.length) return;
            this.stopAutoplay();
            let index = this.selectedId !== null ? this.itemIndex.get(this.selectedId) : undefined;
            if (index === undefined) index = delta > 0 ? -1 : this.items.length;
            let nextIndex = index + delta;
            if (nextIndex < 0) nextIndex = 0;
            if (nextIndex >= this.items.length) nextIndex = this.items.length - 1;
            const item = this.items[nextIndex];
            this.ensureItemVisible(item);
            this.selectItem(item, { fromUser: true });
        }

        ensureItemVisible(item) {
            if (!item || !this.viewport) return;
            const viewport = this.viewport;
            const span = viewport.endMs - viewport.startMs;
            const margin = Math.min(span * 0.05, 5000);
            if (item.tsMs >= viewport.startMs + margin && item.tsMs <= viewport.endMs - margin) return;
            const newStart = item.tsMs - span * 0.5;
            this.setViewport(newStart, newStart + span);
        }

        startAutoplay() {
            if (this.items.length <= 1) return;
            this.stopAutoplay();
            let index = this.selectedId !== null ? this.itemIndex.get(this.selectedId) : undefined;
            if (index === undefined || index >= this.items.length - 1) {
                const first = this.items[0];
                this.ensureItemVisible(first);
                this.selectItem(first, { fromUser: true });
            }
            let speed = 1000;
            if (this.el.speedSelect) {
                const parsed = parseInt(this.el.speedSelect.value, 10);
                if (Number.isFinite(parsed)) speed = Math.max(100, parsed);
            }
            this.playTimer = setInterval(() => {
                if (this.destroyed || !this.items.length) {
                    this.stopAutoplay();
                    return;
                }
                const currentIndex = this.selectedId !== null ? this.itemIndex.get(this.selectedId) : undefined;
                if (currentIndex === undefined || currentIndex >= this.items.length - 1) {
                    this.stopAutoplay();
                    return;
                }
                const next = this.items[currentIndex + 1];
                this.ensureItemVisible(next);
                this.selectItem(next, { fromUser: true });
            }, speed);
            this.updatePlayButton();
        }

        stopAutoplay() {
            if (this.playTimer) {
                clearInterval(this.playTimer);
                this.playTimer = null;
            }
            this.updatePlayButton();
        }

        updatePlayButton() {
            const playing = Boolean(this.playTimer);
            const button = this.el.playBtn;
            if (button) {
                button.classList.toggle('btn-warning', !playing);
                button.classList.toggle('btn-secondary', playing);
                const icon = button.querySelector('i');
                if (icon) icon.className = playing ? 'fas fa-pause me-1' : 'fas fa-play me-1';
            }
            if (this.el.playLabel) {
                this.el.playLabel.textContent = playing
                    ? t('device-detail.timeline_pause', 'Pause')
                    : t('device-detail.timeline_play', 'Play');
            }
        }

        renderActiveFrame(item) {
            const el = this.el;
            if (!item) {
                if (el.previewImg) el.previewImg.removeAttribute('src');
                if (el.overlayTime) el.overlayTime.textContent = '--:--:--';
                if (el.overlayWindow) {
                    el.overlayWindow.textContent = t('device-detail.timeline_no_active_window', 'No active window');
                    el.overlayWindow.title = '';
                }
                if (el.overlayUser) el.overlayUser.textContent = '--';
                if (el.downloadLink) el.downloadLink.href = '#';
                if (el.activeTime) el.activeTime.textContent = '--:--';
                if (el.counterLabel) el.counterLabel.textContent = `0 / ${this.overview.total || 0}`;
                this.updateAria(null);
                return;
            }

            if (el.previewImg) el.previewImg.src = `/api/screenshots/${item.id}`;
            if (el.overlayTime) {
                el.overlayTime.textContent = '';
                const icon = document.createElement('i');
                icon.className = 'fas fa-clock me-1 text-warning';
                el.overlayTime.append(icon, document.createTextNode(formatOverlayTime(item.tsMs)));
            }
            const windowTitle = item.windowTitle
                || t('device-detail.timeline_no_active_window', 'No active window');
            if (el.overlayWindow) {
                el.overlayWindow.textContent = windowTitle;
                el.overlayWindow.title = windowTitle;
            }
            if (el.overlayUser) el.overlayUser.textContent = item.linuxUsername || 'unknown';
            if (el.downloadLink) el.downloadLink.href = `/api/screenshots/${item.id}`;
            if (el.activeTime) el.activeTime.textContent = formatOverlayTime(item.tsMs);

            const index = this.itemIndex.get(item.id);
            const total = Math.max(this.overview.total || 0, this.items.length);
            if (el.counterLabel) {
                el.counterLabel.textContent = `${index !== undefined ? index + 1 : 1} / ${total}`;
            }
            this.updateAria(item);

            if (index !== undefined) {
                for (const offset of [-1, 1]) {
                    const neighbor = this.items[index + offset];
                    if (!neighbor || this.preloadedIds.has(neighbor.id)) continue;
                    if (this.preloadedIds.size > 240) this.preloadedIds.clear();
                    this.preloadedIds.add(neighbor.id);
                    const image = new Image();
                    image.decoding = 'async';
                    image.src = `/api/screenshots/${neighbor.id}`;
                }
            }
        }

        updateAria(item) {
            const canvas = this.el.canvas;
            if (!canvas) return;
            const maxIndex = Math.max(0, this.items.length - 1);
            let index = 0;
            if (item) {
                const idx = this.itemIndex.get(item.id);
                index = idx !== undefined ? Math.max(0, idx) : 0;
            }
            canvas.setAttribute('aria-valuemin', '0');
            canvas.setAttribute('aria-valuemax', String(maxIndex));
            canvas.setAttribute('aria-valuenow', String(index));
            let valueText = '';
            if (item) {
                valueText = formatDateTime(item.tsMs);
                if (item.windowTitle) valueText += ` — ${item.windowTitle}`;
            }
            canvas.setAttribute('aria-valuetext', valueText);
        }

        setViewport(startMs, endMs, options) {
            const opts = options || {};
            const viewport = this.clampViewport({ startMs, endMs });
            if (!viewport) return;
            this.viewport = viewport;
            this.updateTimeLabels();
            this.requestRender();
            if (opts.scheduleDetail !== false) this.scheduleDetailLoad();
        }

        zoomBy(factor) {
            if (!this.viewport) return;
            const selected = this.selectedItem();
            const anchor = selected ? selected.tsMs : (this.viewport.startMs + this.viewport.endMs) / 2;
            this.zoomAt(factor, anchor, { fromUser: true });
        }

        zoomAt(factor, anchorMs, options) {
            if (!this.viewport || this.overview.startMs === null || this.overview.endMs === null) return;
            const opts = options || {};
            const fullSpan = Math.max(1, this.overview.endMs - this.overview.startMs);
            const span = this.viewport.endMs - this.viewport.startMs;
            const bucketMs = Math.max(1, this.overview.bucketSeconds) * 1000;
            const minSpan = Math.min(Math.max(60000, bucketMs), fullSpan);
            const newSpan = Math.min(fullSpan, Math.max(minSpan, span / factor));
            if (Math.abs(newSpan - span) < 1) return;
            const ratio = Math.min(1, Math.max(0, (anchorMs - this.viewport.startMs) / span));
            const newStart = anchorMs - ratio * newSpan;
            const viewport = this.clampViewport({ startMs: newStart, endMs: newStart + newSpan });
            if (opts.fromUser !== false) this.followLive = false;
            this.updateLiveButton();
            this.setViewport(viewport.startMs, viewport.endMs);
        }

        fitAll() {
            if (this.overview.startMs === null || this.overview.endMs === null) return;
            this.followLive = false;
            this.updateLiveButton();
            this.setViewport(this.overview.startMs, this.overview.endMs);
        }

        jumpToLive() {
            if (this.overview.startMs === null || this.overview.endMs === null) return;
            const fullSpan = Math.max(1, this.overview.endMs - this.overview.startMs);
            const bucketMs = Math.max(1, this.overview.bucketSeconds) * 1000;
            const minSpan = Math.min(Math.max(60000, bucketMs), fullSpan);
            let span = this.viewport ? this.viewport.endMs - this.viewport.startMs : fullSpan;
            span = Math.min(fullSpan, Math.max(span, minSpan));
            this.followLive = true;
            this.updateLiveButton();
            this.setViewport(this.overview.endMs - span, this.overview.endMs);
            const newest = this.items[this.items.length - 1];
            if (newest) this.selectItem(newest, { fromUser: false });
            this.updateLiveButton();
        }

        updateLiveButton() {
            const button = this.el.liveBtn;
            if (!button) return;
            button.classList.toggle('active', this.followLive);
            button.setAttribute('aria-pressed', this.followLive ? 'true' : 'false');
        }

        updateTimeLabels() {
            if (!this.viewport || this.overview.startMs === null) {
                if (this.el.timeStart) this.el.timeStart.textContent = '--:--';
                if (this.el.timeEnd) this.el.timeEnd.textContent = '--:--';
                return;
            }
            const span = this.viewport.endMs - this.viewport.startMs;
            const withDate = span >= 24 * 3600 * 1000;
            if (this.el.timeStart) this.el.timeStart.textContent = formatClock(this.viewport.startMs, { date: withDate });
            if (this.el.timeEnd) this.el.timeEnd.textContent = formatClock(this.viewport.endMs, { date: withDate });
        }

        // ---- Notes --------------------------------------------------------

        setTransientNote(key) {
            this.transientNoteKey = key || null;
            if (this.noteTimer) {
                clearTimeout(this.noteTimer);
                this.noteTimer = null;
            }
            if (key) {
                this.noteTimer = setTimeout(() => {
                    this.noteTimer = null;
                    this.transientNoteKey = null;
                    this.updateNote();
                }, TRANSIENT_NOTE_MS);
            }
            this.updateNote();
        }

        updateNote() {
            const note = this.el.note;
            if (!note) return;
            let message = '';
            if (this.transientNoteKey === 'device-detail.timeline_nearest_frame_note') {
                message = t(
                    'device-detail.timeline_nearest_frame_note',
                    'No screenshot at this time — showing the nearest frame.',
                );
            } else if (this.detailRange && this.detailRange.truncated) {
                message = t(
                    'device-detail.timeline_zoom_for_frames',
                    'Zoom in to load every frame in this range.',
                );
            }
            if (message) {
                note.textContent = message;
                note.classList.remove('d-none');
            } else {
                note.textContent = '';
                note.classList.add('d-none');
            }
        }

        // ---- Loading/empty state -----------------------------------------

        setLoading(visible) {
            if (this.el.loading) this.el.loading.style.display = visible ? 'block' : 'none';
            if (visible) {
                if (this.el.empty) this.el.empty.style.display = 'none';
                if (this.el.container) this.el.container.classList.add('d-none');
            }
        }

        setEmptyState(isEmpty) {
            if (this.el.empty) this.el.empty.style.display = isEmpty ? 'block' : 'none';
            if (this.el.container) this.el.container.classList.toggle('d-none', isEmpty);
            if (!isEmpty) this.requestRender();
        }

        // ---- Canvas interactions -----------------------------------------

        localPoint(event, canvas) {
            const rect = canvas.getBoundingClientRect();
            return {
                x: event.clientX - rect.left,
                y: event.clientY - rect.top,
                width: rect.width,
                height: rect.height,
            };
        }

        timeToX(timeMs) {
            if (!this.viewport || this.mainWidth <= 0) return 0;
            const span = this.viewport.endMs - this.viewport.startMs;
            return ((timeMs - this.viewport.startMs) / span) * this.mainWidth;
        }

        xToTime(x) {
            if (!this.viewport || this.mainWidth <= 0) return null;
            const ratio = Math.min(1, Math.max(0, x / this.mainWidth));
            return this.viewport.startMs + ratio * (this.viewport.endMs - this.viewport.startMs);
        }

        onCanvasPointerDown(event) {
            if (!this.viewport) return;
            if (event.button !== 0 && event.button !== 1) return;
            event.preventDefault();
            try {
                this.el.canvas.focus({ preventScroll: true });
            } catch (error) {
                // Ignore focus failures on older browsers.
            }
            const panMode = event.button === 1 || event.shiftKey;
            this.stopAutoplay();
            this.hideTooltip();
            this.drag = {
                mode: panMode ? 'pan' : 'scrub',
                pointerId: event.pointerId,
                startX: event.clientX,
                startViewport: this.viewport ? { ...this.viewport } : null,
                moved: false,
            };
            try {
                this.el.canvas.setPointerCapture(event.pointerId);
            } catch (error) {
                // Ignore pointer capture failures.
            }
            if (panMode) {
                this.el.canvas.style.cursor = 'grabbing';
            } else {
                const point = this.localPoint(event, this.el.canvas);
                this.scrubAtX(point.x);
            }
        }

        onCanvasPointerMove(event) {
            const point = this.localPoint(event, this.el.canvas);
            if (this.drag && this.drag.pointerId === event.pointerId) {
                this.drag.moved = true;
                if (this.drag.mode === 'pan') {
                    if (this.drag.startViewport && point.width > 0) {
                        const dx = event.clientX - this.drag.startX;
                        const span = this.drag.startViewport.endMs - this.drag.startViewport.startMs;
                        const deltaMs = -(dx / point.width) * span;
                        this.followLive = false;
                        this.updateLiveButton();
                        this.setViewport(
                            this.drag.startViewport.startMs + deltaMs,
                            this.drag.startViewport.endMs + deltaMs,
                        );
                    }
                } else {
                    this.scrubAtX(point.x);
                }
                return;
            }
            if (!this.viewport) return;
            const timeMs = this.xToTime(point.x);
            if (timeMs === null) return;
            this.hover = { timeMs, x: point.x };
            const item = this.nearestItem(timeMs);
            if (item) {
                this.showTooltip(item, event.clientX);
            } else {
                this.hideTooltip();
            }
            this.requestRender();
        }

        onCanvasPointerUp(event) {
            if (!this.drag) return;
            if (event && event.pointerId !== undefined && this.drag.pointerId !== event.pointerId) return;
            const drag = this.drag;
            this.drag = null;
            if (this.el.canvas) {
                this.el.canvas.style.cursor = '';
                try {
                    this.el.canvas.releasePointerCapture(drag.pointerId);
                } catch (error) {
                    // Ignore release failures.
                }
            }
            if (drag.mode === 'scrub' && event && event.type === 'pointerup' && event.clientX !== undefined) {
                const point = this.localPoint(event, this.el.canvas);
                const timeMs = this.xToTime(point.x);
                if (timeMs !== null) this.selectAtTime(timeMs, { fromClick: true });
            }
        }

        onCanvasPointerLeave() {
            if (this.drag) return;
            this.hover = null;
            this.hideTooltip();
            this.requestRender();
        }

        onCanvasWheel(event) {
            if (!this.viewport || this.overview.startMs === null) return;
            event.preventDefault();
            const point = this.localPoint(event, this.el.canvas);
            const timeMs = this.xToTime(point.x);
            if (timeMs === null) return;
            const delta = event.deltaY !== 0 ? event.deltaY : event.deltaX;
            if (!delta) return;
            const factor = Math.min(2, Math.max(0.5, Math.exp(-delta * 0.002)));
            this.zoomAt(factor, timeMs, { fromUser: true });
            this.hover = { timeMs: this.xToTime(point.x) || timeMs, x: point.x };
            this.requestRender();
        }

        scrubAtX(x) {
            if (!this.viewport || !this.items.length) return;
            const timeMs = this.xToTime(x);
            if (timeMs === null) return;
            const item = this.nearestItem(timeMs);
            if (!item) return;
            if (item.id === this.selectedId) return;
            this.selectItem(item, { fromUser: true });
        }

        showTooltip(item, clientX) {
            const tooltip = this.el.tooltip;
            if (!tooltip || !item) return;
            tooltip.classList.remove('d-none');
            if (this.el.tooltipTime) this.el.tooltipTime.textContent = formatDateTime(item.tsMs);
            if (this.el.tooltipWindow) {
                this.el.tooltipWindow.textContent = item.windowTitle
                    || t('device-detail.timeline_no_active_window', 'No active window');
            }
            if (this.el.tooltipImg && this.tooltipItemId !== item.id) {
                this.tooltipItemId = item.id;
                this.el.tooltipImg.src = `/api/screenshots/${item.id}/thumbnail`;
            }
            const root = this.el.root;
            if (!root) return;
            const rootRect = root.getBoundingClientRect();
            const width = tooltip.offsetWidth || 196;
            let left = clientX - rootRect.left - width / 2;
            left = Math.max(4, Math.min(left, rootRect.width - width - 4));
            tooltip.style.left = `${left}px`;
        }

        hideTooltip() {
            if (this.el.tooltip) this.el.tooltip.classList.add('d-none');
        }

        onMinimapPointerDown(event) {
            if (!this.viewport || this.overview.startMs === null) return;
            if (event.button !== 0) return;
            event.preventDefault();
            this.minimapDrag = true;
            try {
                this.el.minimap.setPointerCapture(event.pointerId);
            } catch (error) {
                // Ignore pointer capture failures.
            }
            this.panFromMinimapEvent(event);
        }

        onMinimapPointerMove(event) {
            if (this.minimapDrag) this.panFromMinimapEvent(event);
        }

        onMinimapPointerUp(event) {
            if (!this.minimapDrag) return;
            this.minimapDrag = false;
            try {
                this.el.minimap.releasePointerCapture(event.pointerId);
            } catch (error) {
                // Ignore release failures.
            }
            this.scheduleDetailLoad();
        }

        panFromMinimapEvent(event) {
            const rect = this.el.minimap.getBoundingClientRect();
            if (rect.width <= 0 || !this.viewport) return;
            const ratio = Math.min(1, Math.max(0, (event.clientX - rect.left) / rect.width));
            const timeMs = this.overview.startMs + ratio * (this.overview.endMs - this.overview.startMs);
            const span = this.viewport.endMs - this.viewport.startMs;
            this.followLive = false;
            this.updateLiveButton();
            this.setViewport(timeMs - span / 2, timeMs + span / 2);
        }

        // ---- Live updates -------------------------------------------------

        connectEvents() {
            if (this.destroyed || this.eventSource) return;
            if (typeof window.EventSource !== 'function') {
                this.startPollingFallback();
                return;
            }
            let source;
            try {
                source = new EventSource(`/api/devices/${encodeURIComponent(this.systemId)}/screenshots/events`);
            } catch (error) {
                this.startPollingFallback();
                return;
            }
            this.eventSource = source;
            source.addEventListener('ready', () => {
                if (this.destroyed) return;
                this.sseHealthy = true;
                this.stopPollingFallback();
                if (this.hasConnectedOnce) this.refreshFromServerIfChanged();
                this.hasConnectedOnce = true;
            });
            source.addEventListener('screenshot', (event) => {
                if (this.destroyed) return;
                this.sseHealthy = true;
                try {
                    const payload = JSON.parse(event.data || '{}');
                    if (payload && payload.screenshot) this.handleIncomingScreenshot(payload.screenshot);
                } catch (error) {
                    console.warn('Invalid screenshot event payload', error);
                }
            });
            source.addEventListener('reset', () => {
                if (this.destroyed) return;
                this.sseHealthy = true;
                this.scheduleResetReload();
            });
            source.onopen = () => {
                if (this.destroyed) return;
                this.sseHealthy = true;
                this.stopPollingFallback();
            };
            source.onerror = () => {
                if (this.destroyed) return;
                this.sseHealthy = false;
                this.startPollingFallback();
            };
        }

        scheduleResetReload() {
            if (this.resetTimer) return;
            this.resetTimer = setTimeout(() => {
                this.resetTimer = null;
                if (this.destroyed) return;
                // The server reset may remove rows we still have cached (clear/prune),
                // so drop loaded frames before re-reading the overview and viewport.
                this.clearLoadedItems();
                this.selectedId = null;
                this.detailRange = null;
                this.detailRequestKey = null;
                this.cancelDetailRequest();
                this.renderActiveFrame(null);
                this.reload({ initial: false, silent: true });
            }, RESET_RELOAD_DEBOUNCE_MS);
        }

        scheduleOverviewRefresh() {
            if (this.overviewTimer) clearTimeout(this.overviewTimer);
            this.overviewTimer = setTimeout(() => {
                this.overviewTimer = null;
                if (!this.destroyed) this.refreshOverview();
            }, OVERVIEW_REFRESH_DEBOUNCE_MS);
        }

        handleIncomingScreenshot(raw) {
            const item = this.normalizeItem(raw);
            if (!item || this.itemMap.has(item.id)) return;
            this.itemMap.set(item.id, item);
            this.rebuildItemList();

            const overview = this.overview;
            if (overview.startMs === null || overview.endMs === null) {
                overview.total += 1;
                this.setEmptyState(false);
                this.scheduleResetReload();
                return;
            }
            const bucketMs = Math.max(1, overview.bucketSeconds) * 1000;
            const bucketStart = Math.floor(item.tsMs / bucketMs) * bucketMs;
            let bucket = overview.buckets.find((entry) => entry.startMs === bucketStart);
            if (bucket) {
                bucket.count += 1;
                bucket.lastId = item.id;
            } else {
                bucket = {
                    startMs: bucketStart,
                    endMs: bucketStart + bucketMs,
                    count: 1,
                    firstId: item.id,
                    lastId: item.id,
                };
                overview.buckets.push(bucket);
                overview.buckets.sort((a, b) => a.startMs - b.startMs);
            }
            overview.maxBucketCount = Math.max(overview.maxBucketCount || 1, bucket.count);
            overview.total += 1;
            if (item.tsMs > overview.endMs) {
                overview.endMs = Math.ceil((item.tsMs + 1) / bucketMs) * bucketMs;
            }
            if (item.tsMs < overview.startMs) {
                overview.startMs = Math.floor(item.tsMs / bucketMs) * bucketMs;
            }
            if (overview.minMs === null || item.tsMs < overview.minMs) overview.minMs = item.tsMs;
            if (overview.maxMs === null || item.tsMs > overview.maxMs) overview.maxMs = item.tsMs;
            if (overview.endMs <= overview.startMs) overview.endMs = overview.startMs + bucketMs;

            this.setEmptyState(false);
            this.updateTimeLabels();
            if (this.followLive) {
                const span = this.viewport
                    ? this.viewport.endMs - this.viewport.startMs
                    : overview.endMs - overview.startMs;
                this.setViewport(overview.endMs - span, overview.endMs, { scheduleDetail: false });
                this.selectItem(item, { fromUser: false });
                this.scheduleDetailLoad();
            } else {
                this.requestRender();
            }
            this.updateNote();
            this.updateLiveButton();
            this.scheduleOverviewRefresh();
        }

        async refreshOverview() {
            if (this.destroyed || this.overviewRefreshing) return;
            this.overviewRefreshing = true;
            try {
                const data = await this.fetchJSON(this.timelineUrl());
                if (this.destroyed) return;
                const previousViewport = this.viewport ? { ...this.viewport } : null;
                this.applyOverviewData(data);
                if (!this.overview.total) {
                    this.stopAutoplay();
                    this.clearLoadedItems();
                    this.selectedId = null;
                    this.viewport = null;
                    this.detailRange = null;
                    this.detailRequestKey = null;
                    this.followLive = true;
                    this.cancelDetailRequest();
                    this.renderActiveFrame(null);
                    this.setEmptyState(true);
                    this.updateTimeLabels();
                    this.updateNote();
                    this.updateLiveButton();
                    this.renderAll();
                    return;
                }
                this.pruneLoadedItems();
                if (!this.viewport) this.viewport = this.computeDefaultViewport();
                else this.viewport = this.clampViewport(this.viewport);
                if (this.followLive) {
                    this.alignViewportToLiveEdge();
                    const newest = this.items[this.items.length - 1];
                    if (newest) this.selectItem(newest, { fromUser: false });
                } else if (this.selectedId === null || !this.itemMap.has(this.selectedId)) {
                    const fallback = this.nearestItem((this.viewport.startMs + this.viewport.endMs) / 2)
                        || this.items[this.items.length - 1];
                    if (fallback) this.selectItem(fallback, { fromUser: false });
                }
                this.setEmptyState(false);
                this.updateTimeLabels();
                this.updateNote();
                this.updateLiveButton();
                this.requestRender();
                if (this.followLive && previousViewport
                    && (Math.round(previousViewport.startMs) !== Math.round(this.viewport.startMs)
                        || Math.round(previousViewport.endMs) !== Math.round(this.viewport.endMs))) {
                    this.detailRequestKey = null;
                    this.scheduleDetailLoad();
                }
            } catch (error) {
                if (!isAbortError(error)) console.warn('Screenshot timeline overview refresh failed', error);
            } finally {
                this.overviewRefreshing = false;
            }
        }

        async refreshFromServerIfChanged() {
            if (this.destroyed || this.reloading || this.overviewRefreshing) return;
            try {
                const data = await this.fetchJSON(this.timelineUrl());
                if (this.destroyed) return;
                const newTotal = Number(data.total) || 0;
                const newMax = parseTime(data.max_captured_at);
                const newMin = parseTime(data.min_captured_at);
                if (newTotal !== this.overview.total || newMax !== this.overview.maxMs || newMin !== this.overview.minMs) {
                    await this.reload({ initial: false, silent: true });
                }
            } catch (error) {
                if (!isAbortError(error)) console.warn('Screenshot timeline poll failed', error);
            }
        }

        startPollingFallback() {
            if (this.pollTimer || this.destroyed) return;
            this.pollTimer = setInterval(() => {
                if (document.visibilityState === 'hidden') return;
                if (this.eventSource && this.eventSource.readyState === 1) return;
                this.refreshFromServerIfChanged();
            }, POLL_INTERVAL_MS);
        }

        stopPollingFallback() {
            if (this.pollTimer) {
                clearInterval(this.pollTimer);
                this.pollTimer = null;
            }
        }

        // ---- Rendering ----------------------------------------------------

        getColors() {
            const styles = getComputedStyle(document.documentElement);
            const read = (name, fallback) => (styles.getPropertyValue(name) || '').trim() || fallback;
            return {
                background: read('--bs-body-bg', '#ffffff'),
                elevated: read('--bs-secondary-bg', '#eef1f4'),
                text: read('--bs-body-color', '#1f2937'),
                muted: read('--bs-secondary-color', '#667085'),
                accent: read('--accent-cta', '#4A6B5D'),
                warning: read('--bs-warning', '#f59e0b'),
            };
        }

        requestRender() {
            if (this.renderQueued || this.destroyed) return;
            this.renderQueued = true;
            requestAnimationFrame(() => {
                this.renderQueued = false;
                if (!this.destroyed) this.render();
            });
        }

        renderAll() {
            this.requestRender();
        }

        render() {
            if (this.destroyed || !this.viewport || this.overview.startMs === null) return;
            const canvas = this.el.canvas;
            if (!canvas) return;
            const rect = canvas.getBoundingClientRect();
            if (rect.width > 0 && rect.height > 0 && canvas.offsetParent !== null) {
                const dpr = window.devicePixelRatio || 1;
                const pixelWidth = Math.max(1, Math.round(rect.width * dpr));
                const pixelHeight = Math.max(1, Math.round(rect.height * dpr));
                if (canvas.width !== pixelWidth || canvas.height !== pixelHeight) {
                    canvas.width = pixelWidth;
                    canvas.height = pixelHeight;
                }
                this.mainWidth = rect.width;
                this.mainHeight = rect.height;
                this.pixelRatio = dpr;
                this.drawMain();
            }
            this.drawMinimap();
        }

        drawMain() {
            const ctx = this.ctx;
            const viewport = this.viewport;
            const width = this.mainWidth;
            const height = this.mainHeight;
            if (!ctx || !viewport || width <= 0 || height <= 0) return;

            const colors = this.getColors();
            const dpr = this.pixelRatio || 1;
            ctx.setTransform(1, 0, 0, 1, 0, 0);
            ctx.clearRect(0, 0, this.el.canvas.width, this.el.canvas.height);
            ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
            ctx.fillStyle = colors.background;
            ctx.fillRect(0, 0, width, height);

            const axisHeight = 18;
            const topPadding = 8;
            const trackY = topPadding;
            const trackHeight = Math.max(8, height - topPadding - axisHeight - 2);
            const span = Math.max(1, viewport.endMs - viewport.startMs);
            const maxCount = Math.max(1, this.overview.maxBucketCount || 1);

            ctx.globalAlpha = 0.75;
            ctx.fillStyle = colors.elevated;
            fillRoundRect(ctx, 1, trackY, width - 2, trackHeight, 4);
            ctx.globalAlpha = 1;

            // Availability/density buckets.
            for (const bucket of this.overview.buckets) {
                const bucketStart = Math.max(bucket.startMs, viewport.startMs);
                const bucketEnd = Math.min(bucket.endMs, viewport.endMs);
                if (bucketEnd <= bucketStart) continue;
                const x1 = ((bucketStart - viewport.startMs) / span) * width;
                const x2 = ((bucketEnd - viewport.startMs) / span) * width;
                if (x2 <= 0 || x1 >= width) continue;
                const left = Math.max(0, x1);
                const right = Math.min(width, x2);
                const w = Math.max(1, right - left - (x2 - x1 > 3 ? 1 : 0));
                const density = Math.min(1, bucket.count / maxCount);
                ctx.globalAlpha = 0.22 + density * 0.55;
                ctx.fillStyle = colors.accent;
                ctx.fillRect(left, trackY + 2, w, trackHeight - 4);
            }
            ctx.globalAlpha = 1;

            // Window/user change markers.
            let previous = null;
            for (const item of this.items) {
                if (item.tsMs > viewport.endMs) break;
                if (item.tsMs < viewport.startMs) continue;
                if (previous && (
                    item.windowTitle !== previous.windowTitle
                    || item.linuxUsername !== previous.linuxUsername
                )) {
                    const x = ((item.tsMs - viewport.startMs) / span) * width;
                    drawDiamond(ctx, x, trackY + 10, 4, colors.warning);
                }
                previous = item;
            }

            // Individual frame ticks.
            for (const item of this.items) {
                if (item.tsMs > viewport.endMs) break;
                if (item.tsMs < viewport.startMs) continue;
                const x = ((item.tsMs - viewport.startMs) / span) * width;
                const tickHeight = Math.min(8, Math.max(3, trackHeight - 6));
                ctx.globalAlpha = 0.8;
                ctx.fillStyle = 'rgba(255, 255, 255, 0.9)';
                ctx.fillRect(Math.round(x), trackY + trackHeight - 2 - tickHeight, 1, tickHeight);
            }
            ctx.globalAlpha = 1;

            // Selected playhead.
            const selected = this.selectedItem();
            if (selected) {
                const x = ((selected.tsMs - viewport.startMs) / span) * width;
                if (x >= -1 && x <= width + 1) {
                    const clampedX = Math.min(Math.max(x, 1), width - 1);
                    ctx.globalAlpha = 1;
                    ctx.strokeStyle = colors.warning;
                    ctx.lineWidth = 2;
                    ctx.beginPath();
                    ctx.moveTo(clampedX, trackY - 2);
                    ctx.lineTo(clampedX, trackY + trackHeight + 2);
                    ctx.stroke();
                    ctx.fillStyle = colors.warning;
                    fillRoundRect(ctx, clampedX - 5, trackY - 4, 10, 8, 2);
                }
            }

            // Hover line.
            if (this.hover && !this.drag) {
                const x = ((this.hover.timeMs - viewport.startMs) / span) * width;
                if (x >= 0 && x <= width) {
                    ctx.globalAlpha = 0.65;
                    ctx.strokeStyle = colors.text;
                    ctx.lineWidth = 1;
                    ctx.setLineDash([3, 3]);
                    ctx.beginPath();
                    ctx.moveTo(x + 0.5, trackY);
                    ctx.lineTo(x + 0.5, trackY + trackHeight);
                    ctx.stroke();
                    ctx.setLineDash([]);
                    ctx.globalAlpha = 1;
                }
            }

            // Time axis.
            const maxTicks = Math.max(2, Math.floor(width / (span >= 24 * 3600 * 1000 ? 120 : 80)));
            const step = chooseTickStep(span, maxTicks);
            const firstTick = Math.ceil((viewport.startMs + 1) / step) * step;
            ctx.font = '10px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
            ctx.textBaseline = 'bottom';
            ctx.textAlign = 'left';
            ctx.lineWidth = 1;
            for (let tick = firstTick; tick <= viewport.endMs; tick += step) {
                const x = ((tick - viewport.startMs) / span) * width;
                ctx.globalAlpha = 0.55;
                ctx.strokeStyle = colors.muted;
                ctx.beginPath();
                ctx.moveTo(Math.round(x) + 0.5, trackY + trackHeight);
                ctx.lineTo(Math.round(x) + 0.5, trackY + trackHeight + 4);
                ctx.stroke();
                const label = formatAxisLabel(tick, step, span);
                const textWidth = ctx.measureText(label).width;
                let textX = x + 4;
                if (textX + textWidth > width - 3) textX = x - textWidth - 4;
                if (textX >= 2) {
                    ctx.globalAlpha = 0.85;
                    ctx.fillStyle = colors.muted;
                    ctx.fillText(label, textX, height - 2);
                }
            }
            ctx.globalAlpha = 1;
        }

        drawMinimap() {
            const canvas = this.el.minimap;
            if (!canvas || !this.minimapCtx || this.overview.startMs === null || this.overview.endMs === null) return;
            const rect = canvas.getBoundingClientRect();
            if (rect.width <= 0 || rect.height <= 0 || canvas.offsetParent === null) return;
            const dpr = window.devicePixelRatio || 1;
            const pixelWidth = Math.max(1, Math.round(rect.width * dpr));
            const pixelHeight = Math.max(1, Math.round(rect.height * dpr));
            if (canvas.width !== pixelWidth || canvas.height !== pixelHeight) {
                canvas.width = pixelWidth;
                canvas.height = pixelHeight;
            }
            const ctx = this.minimapCtx;
            ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
            const width = rect.width;
            const height = rect.height;
            const colors = this.getColors();
            ctx.fillStyle = colors.background;
            ctx.fillRect(0, 0, width, height);

            const fullSpan = Math.max(1, this.overview.endMs - this.overview.startMs);
            const maxCount = Math.max(1, this.overview.maxBucketCount || 1);
            for (const bucket of this.overview.buckets) {
                const x1 = ((bucket.startMs - this.overview.startMs) / fullSpan) * width;
                const x2 = ((bucket.endMs - this.overview.startMs) / fullSpan) * width;
                const barWidth = Math.max(1, x2 - x1 - (x2 - x1 > 2 ? 0.5 : 0));
                const ratio = Math.min(1, bucket.count / maxCount);
                const barHeight = Math.max(2, ratio * (height - 4));
                ctx.globalAlpha = 0.3 + ratio * 0.55;
                ctx.fillStyle = colors.accent;
                ctx.fillRect(x1, height - 2 - barHeight, barWidth, barHeight);
            }
            ctx.globalAlpha = 1;

            if (this.viewport) {
                const x1 = Math.max(0, Math.min(width, ((this.viewport.startMs - this.overview.startMs) / fullSpan) * width));
                const x2 = Math.max(0, Math.min(width, ((this.viewport.endMs - this.overview.startMs) / fullSpan) * width));
                const viewWidth = Math.max(2, x2 - x1);
                ctx.globalAlpha = 0.18;
                ctx.fillStyle = colors.accent;
                ctx.fillRect(x1, 0, viewWidth, height);
                ctx.globalAlpha = 0.9;
                ctx.strokeStyle = colors.accent;
                ctx.lineWidth = 1.5;
                ctx.strokeRect(x1 + 0.75, 0.75, Math.max(1, viewWidth - 1.5), height - 1.5);
                ctx.globalAlpha = 1;
            }

            const selected = this.selectedItem();
            if (selected) {
                const x = ((selected.tsMs - this.overview.startMs) / fullSpan) * width;
                if (x >= 0 && x <= width) {
                    ctx.globalAlpha = 1;
                    ctx.fillStyle = colors.warning;
                    ctx.fillRect(Math.max(0, x - 1), 0, 2, height);
                }
            }
            ctx.globalAlpha = 1;
        }

        destroy() {
            if (this.destroyed) return;
            this.destroyed = true;
            if (this.playTimer) {
                clearInterval(this.playTimer);
                this.playTimer = null;
            }
            for (const timerKey of ['detailTimer', 'overviewTimer', 'resetTimer', 'noteTimer']) {
                if (this[timerKey]) {
                    clearTimeout(this[timerKey]);
                    this[timerKey] = null;
                }
            }
            this.stopPollingFallback();
            this.cancelDetailRequest();
            try {
                this.requestAbort.abort();
            } catch (error) {
                // Ignore abort failures.
            }
            if (this.eventSource) {
                try {
                    this.eventSource.close();
                } catch (error) {
                    // Ignore close failures.
                }
                this.eventSource = null;
            }
            if (this.resizeObserver) {
                try {
                    this.resizeObserver.disconnect();
                } catch (error) {
                    // Ignore disconnect failures.
                }
                this.resizeObserver = null;
            }
            if (this.signal && this.onExternalAbort) {
                try {
                    this.signal.removeEventListener('abort', this.onExternalAbort);
                } catch (error) {
                    // Ignore listener removal failures.
                }
            }
            try {
                this.domAbort.abort();
            } catch (error) {
                // Ignore abort failures.
            }
            this.hideTooltip();
        }
    }

    function create(options) {
        const root = document.getElementById('screenshot-timeline-root');
        const canvas = document.getElementById('screenshot-timeline-canvas');
        const minimap = document.getElementById('screenshot-timeline-minimap');
        if (!root || !canvas || !minimap) return null;
        const timeline = new ScreenshotTimeline(options);
        if (timeline.destroyed) return null;
        if (!timeline.ctx || !timeline.minimapCtx) return null;
        return timeline;
    }

    window.GuardianScreenshotTimeline = {
        create,
    };
})();
