(function () {
    'use strict';

    const reviewsEl = document.getElementById('reviews');
    const activityEl = document.getElementById('activity');
    const noticeEl = document.getElementById('notice');
    const refreshEl = document.getElementById('refresh');
    const displayStartEl = document.getElementById('display-start');
    const displayConnectEl = document.getElementById('display-connect');
    const displayStopEl = document.getElementById('display-stop');
    const displayTokenInputEl = document.getElementById('display-token-input');
    const displayTokenUseEl = document.getElementById('display-token-use');
    const displayStatusEl = document.getElementById('display-status');
    const displayCanvasEl = document.getElementById('display-canvas');

    const statusLabels = {
        needs_parent_review: 'Waiting for a parent',
        held: 'Paused while checks finish',
        allowed: 'Allowed',
        blocked: 'Not allowed',
        kept_paused: 'Kept paused',
        learning_exercise: 'Try the Security Lab',
        redirected: 'Security Lab idea',
        not_allowed: 'Not allowed by policy',
    };

    function h(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function formatDate(value) {
        if (!value) return '—';
        const date = new Date(value);
        return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
    }

    function showNotice(message, kind) {
        noticeEl.textContent = message;
        noticeEl.className = 'notice ' + (kind || '');
        noticeEl.hidden = false;
    }

    function clearNotice() {
        noticeEl.textContent = '';
        noticeEl.hidden = true;
    }

    async function requestJson(url, options) {
        const response = await fetch(url, Object.assign({
            credentials: 'same-origin',
            headers: { Accept: 'application/json' },
        }, options || {}));
        let data = null;
        try {
            data = await response.json();
        } catch (_error) {
            data = null;
        }
        if (!response.ok || !data || data.success === false) {
            const error = new Error((data && data.message) || 'The viewer could not complete this request.');
            error.status = response.status;
            throw error;
        }
        return data;
    }

    function evidenceNode(evidence) {
        if (!evidence || typeof evidence !== 'object' || !evidence.path) return null;
        const wrap = h('div');
        const where = h('div', 'meta');
        where.append('Evidence: ');
        const location = h('code', '', String(evidence.path) + (evidence.line ? ':' + evidence.line : ''));
        where.append(location);
        wrap.append(where);
        if (evidence.snippet) wrap.append(h('pre', '', evidence.snippet));
        return wrap;
    }

    function renderFindings(findings) {
        const list = h('div', 'findings');
        (findings || []).forEach((finding) => {
            const box = h('div', 'finding');
            const title = h('div', 'finding-title', finding.title || finding.category || 'Finding');
            box.append(title);
            if (finding.explanation) box.append(h('p', '', finding.explanation));
            if (finding.source) box.append(h('div', 'meta', 'Checked by ' + finding.source));
            const evidence = evidenceNode(finding.evidence);
            if (evidence) box.append(evidence);
            list.append(box);
        });
        return list;
    }

    function renderAnnotations(card, review) {
        const annotations = Array.isArray(review.annotations) ? review.annotations : [];
        const box = h('div', 'annotations');
        if (!annotations.length) {
            box.append(h('p', 'muted', 'No notes yet. Add context if it helps — notes cannot change the decision.'));
        } else {
            annotations.forEach((note) => {
                const item = h('div', 'annotation');
                item.append(h('span', 'meta', (note.author || 'child') + ' · ' + formatDate(note.created_at)));
                item.append(h('span', '', note.body || ''));
                box.append(item);
            });
        }
        card.append(box);

        const form = h('form', 'note-form');
        const input = h('input');
        input.type = 'text';
        input.maxLength = 1000;
        input.placeholder = 'Add context for this review';
        input.setAttribute('aria-label', 'Add context for this review');
        const button = h('button', 'button', 'Add note');
        button.type = 'submit';
        form.append(input, button);
        form.addEventListener('submit', async (event) => {
            event.preventDefault();
            const body = input.value.trim();
            if (!body) {
                input.focus();
                return;
            }
            clearNotice();
            button.disabled = true;
            try {
                await requestJson('/api/reviews/' + encodeURIComponent(review.id) + '/annotations', {
                    method: 'POST',
                    headers: {
                        Accept: 'application/json',
                        'Content-Type': 'application/json',
                        'X-Guardian-Viewer': '1',
                    },
                    body: JSON.stringify({ body }),
                });
                showNotice('Note added. It is saved as context and does not change the decision.', 'ok');
                await loadAll();
            } catch (error) {
                showNotice(error.message || 'The note could not be saved.', 'error');
                button.disabled = false;
            }
        });
        card.append(form);
    }

    function renderReviews(reviews) {
        reviewsEl.replaceChildren();
        reviewsEl.setAttribute('aria-busy', 'false');
        if (!reviews.length) {
            reviewsEl.append(h('p', 'muted', 'Nothing has been sent out for review yet. Keep exploring inside the workspace.'));
            return;
        }
        const ordered = reviews.slice().sort((a, b) => {
            const aPending = a.status === 'needs_parent_review' ? 0 : 1;
            const bPending = b.status === 'needs_parent_review' ? 0 : 1;
            if (aPending !== bPending) return aPending - bPending;
            return String(b.created_at || '').localeCompare(String(a.created_at || ''));
        });
        ordered.forEach((review) => {
            const card = h('article', 'card' + (review.status === 'needs_parent_review' ? ' pending' : ''));
            const top = h('div', 'card-top');
            const heading = h('div');
            const title = h('h3', '', (review.action_label || review.action_type || 'Outward action') +
                (review.project_name ? ' · ' + review.project_name : ''));
            heading.append(title);
            const metaParts = [];
            if (review.target) metaParts.push('Target ' + review.target);
            metaParts.push('Requested ' + formatDate(review.created_at));
            heading.append(h('div', 'meta', metaParts.join(' · ')));
            top.append(heading);
            const badge = h('span', 'badge ' + (review.status === 'needs_parent_review' ? 'pending' : (review.status || '')),
                statusLabels[review.status] || review.status || 'Recorded');
            top.append(badge);
            card.append(top);

            if (review.description) card.append(h('p', 'note', review.description));
            if (review.summary) card.append(h('p', 'summary', review.summary));

            if (review.status === 'needs_parent_review') {
                card.append(h('p', 'note', 'This is paused outside the workspace and a parent has been asked to look. You can keep working in the workspace and add a note below.'));
            } else if (review.status === 'learning_exercise') {
                card.append(h('p', 'note', 'This looks like a good security learning exercise. Try it in the separate Security Lab profile.'));
            } else if (review.status === 'blocked' || review.status === 'not_allowed' || review.status === 'kept_paused') {
                card.append(h('p', 'note', 'This outward action is not going ahead. Nothing in your workspace was deleted.'));
            }

            if (Array.isArray(review.findings) && review.findings.length) {
                card.append(renderFindings(review.findings));
            }
            if (review.resolution_note) {
                card.append(h('p', 'note', 'Parent note: ' + review.resolution_note));
            }
            renderAnnotations(card, review);
            reviewsEl.append(card);
        });
    }

    function renderActivity(payload) {
        activityEl.replaceChildren();
        activityEl.setAttribute('aria-busy', 'false');
        const events = Array.isArray(payload.events) ? payload.events : [];
        if (!events.length) {
            activityEl.append(h('p', 'muted', 'No activity has been recorded yet.'));
            return;
        }
        const list = h('ol', 'activity-list');
        events.slice().reverse().forEach((event) => {
            const item = h('li', 'activity-item');
            const row = h('div', 'activity-row');
            row.append(h('strong', '', event.event_type || 'event'));
            row.append(h('span', '', (event.actor || '') + (event.action ? ' · ' + event.action : '')));
            row.append(h('span', 'badge', event.outcome || 'recorded'));
            row.append(h('span', 'meta', formatDate(event.occurred_at)));
            item.append(row);
            if (event.target) item.append(h('div', 'meta', 'Target: ' + event.target));
            const details = h('details');
            details.append(h('summary', '', 'Record details' + (event.event_id ? ' · ' + event.event_id : '')));
            const safe = {};
            ['event_id', 'sequence', 'origin', 'event_type', 'actor', 'action', 'target', 'outcome',
                'rule_id', 'policy_version', 'occurred_at', 'recorded_at', 'data'].forEach((key) => {
                if (event[key] !== undefined) safe[key] = event[key];
            });
            details.append(h('pre', '', JSON.stringify(safe, null, 2)));
            item.append(details);
            list.append(item);
        });
        activityEl.append(list);
    }

    const DISPLAY_MAX_EDGE = 4096;
    const DISPLAY_MAX_PIXEL_BYTES = 64 * 1024 * 1024;
    const DISPLAY_MAX_CLIPBOARD_BYTES = 1024 * 1024;

    function asciiBytes(text) {
        const bytes = new Uint8Array(text.length);
        for (let i = 0; i < text.length; i += 1) bytes[i] = text.charCodeAt(i) & 0xff;
        return bytes;
    }

    function asciiText(bytes) {
        let out = '';
        for (let i = 0; i < bytes.length; i += 1) out += String.fromCharCode(bytes[i]);
        return out;
    }

    function utf8Text(bytes) {
        try {
            return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
        } catch (_error) {
            return asciiText(bytes);
        }
    }

    function readU16(bytes, offset) {
        return (bytes[offset] << 8) | bytes[offset + 1];
    }

    function readU32(bytes, offset) {
        return (((bytes[offset] << 24) >>> 0) +
            (bytes[offset + 1] << 16) +
            (bytes[offset + 2] << 8) +
            bytes[offset + 3]) >>> 0;
    }

    function readI32(bytes, offset) {
        return (bytes[offset] << 24) |
            (bytes[offset + 1] << 16) |
            (bytes[offset + 2] << 8) |
            bytes[offset + 3];
    }

    function keysymForEvent(event) {
        const key = event.key;
        if (!key) return null;
        if (key.length === 1) {
            const code = key.codePointAt(0);
            if (code !== undefined && (code <= 0x7f || (code >= 0xa0 && code <= 0xff))) return code;
            return null;
        }
        const map = {
            Enter: 0xff0d,
            Backspace: 0xff08,
            Tab: 0xff09,
            Escape: 0xff1b,
            Delete: 0xffff,
            Insert: 0xff63,
            Home: 0xff50,
            End: 0xff57,
            PageUp: 0xff55,
            PageDown: 0xff56,
            ArrowLeft: 0xff51,
            ArrowUp: 0xff52,
            ArrowRight: 0xff53,
            ArrowDown: 0xff54,
            Shift: 0xffe1,
            Control: 0xffe3,
            Alt: 0xffe9,
            Meta: 0xffeb,
            CapsLock: 0xffe5,
        };
        return map[key] || null;
    }

    function pointerButtonBit(button) {
        if (button === 0) return 1;
        if (button === 1) return 2;
        if (button === 2) return 4;
        return 0;
    }

    class RfbClient {
        constructor(canvas, socket, onStatus) {
            this.canvas = canvas;
            this.ctx = canvas ? canvas.getContext('2d') : null;
            if (!this.ctx) throw new Error('This browser cannot show the workspace display.');
            this.socket = socket;
            this.onStatus = onStatus;
            this.buffer = new Uint8Array(0);
            this.state = 'version';
            this.closed = false;
            this.disposed = false;
            this.listeners = [];
            this.pf = null;
            this.fbWidth = 0;
            this.fbHeight = 0;
            this.buttons = 0;
            this.bindInput();
        }

        bindInput() {
            const canvas = this.canvas;
            const bind = (target, type, handler, options) => {
                target.addEventListener(type, handler, options);
                this.listeners.push(() => target.removeEventListener(type, handler, options));
            };
            const coords = (event) => {
                const rect = canvas.getBoundingClientRect();
                if (!rect.width || !rect.height || !this.fbWidth || !this.fbHeight) return { x: 0, y: 0 };
                const x = Math.max(0, Math.min(this.fbWidth - 1,
                    Math.floor((event.clientX - rect.left) * this.fbWidth / rect.width)));
                const y = Math.max(0, Math.min(this.fbHeight - 1,
                    Math.floor((event.clientY - rect.top) * this.fbHeight / rect.height)));
                return { x, y };
            };
            bind(canvas, 'pointerdown', (event) => {
                const bit = pointerButtonBit(event.button);
                if (!bit) return;
                event.preventDefault();
                if (canvas.setPointerCapture) {
                    try { canvas.setPointerCapture(event.pointerId); } catch (_error) { /* ignore */ }
                }
                if (canvas.focus) canvas.focus();
                this.buttons |= bit;
                const point = coords(event);
                this.sendPointer(this.buttons, point.x, point.y);
            });
            bind(window, 'pointerup', (event) => {
                const bit = pointerButtonBit(event.button);
                if (!bit) return;
                this.buttons &= ~bit;
                const point = coords(event);
                this.sendPointer(this.buttons, point.x, point.y);
            });
            bind(window, 'pointermove', (event) => {
                if (this.closed || this.socket.readyState !== 1 || !this.fbWidth) return;
                if (this.buttons === 0 && event.target !== canvas) return;
                const point = coords(event);
                this.sendPointer(this.buttons, point.x, point.y);
            });
            bind(canvas, 'contextmenu', (event) => event.preventDefault());
            bind(canvas, 'wheel', (event) => {
                if (this.closed || this.socket.readyState !== 1 || !this.fbWidth) return;
                event.preventDefault();
                const bit = event.deltaY < 0 ? 8 : 16;
                const point = coords(event);
                this.sendPointer((this.buttons | bit) & 0xff, point.x, point.y);
                this.sendPointer(this.buttons, point.x, point.y);
            }, { passive: false });
            bind(canvas, 'keydown', (event) => {
                const keysym = keysymForEvent(event);
                if (keysym === null) return;
                event.preventDefault();
                this.sendKey(keysym, true);
            });
            bind(canvas, 'keyup', (event) => {
                const keysym = keysymForEvent(event);
                if (keysym === null) return;
                event.preventDefault();
                this.sendKey(keysym, false);
            });
        }

        dispose() {
            if (this.disposed) return;
            this.disposed = true;
            this.listeners.forEach((remove) => {
                try { remove(); } catch (_error) { /* ignore */ }
            });
            this.listeners = [];
        }

        send(message) {
            if (this.closed) return;
            if (this.socket.readyState !== 1) throw new Error('The display connection is not open.');
            this.socket.send(message);
        }

        sendPointer(mask, x, y) {
            if (this.closed || this.socket.readyState !== 1 || !this.fbWidth || !this.fbHeight) return;
            const message = new Uint8Array(6);
            message[0] = 5;
            message[1] = mask & 0xff;
            message[2] = (x >> 8) & 0xff;
            message[3] = x & 0xff;
            message[4] = (y >> 8) & 0xff;
            message[5] = y & 0xff;
            this.send(message);
        }

        sendKey(keysym, down) {
            if (this.closed || this.socket.readyState !== 1) return;
            const message = new Uint8Array(8);
            message[0] = 4;
            message[1] = down ? 1 : 0;
            message[4] = (keysym >>> 24) & 0xff;
            message[5] = (keysym >>> 16) & 0xff;
            message[6] = (keysym >>> 8) & 0xff;
            message[7] = keysym & 0xff;
            this.send(message);
        }

        sendEncodings() {
            const message = new Uint8Array(12);
            message[0] = 2;
            message[2] = 0;
            message[3] = 2;
            message[8] = 0xff;
            message[9] = 0xff;
            message[10] = 0xff;
            message[11] = 0x21; // DesktopSize pseudo-encoding (-223)
            this.send(message);
        }

        requestUpdate(incremental) {
            if (!this.fbWidth || !this.fbHeight) return;
            const message = new Uint8Array(10);
            message[0] = 3;
            message[1] = incremental ? 1 : 0;
            message[6] = (this.fbWidth >> 8) & 0xff;
            message[7] = this.fbWidth & 0xff;
            message[8] = (this.fbHeight >> 8) & 0xff;
            message[9] = this.fbHeight & 0xff;
            this.send(message);
        }

        append(data) {
            if (!data || !data.length) return;
            const next = new Uint8Array(this.buffer.length + data.length);
            next.set(this.buffer, 0);
            next.set(data, this.buffer.length);
            this.buffer = next;
        }

        consume(count) {
            this.buffer = this.buffer.slice(count);
        }

        feed(data) {
            if (this.closed) return;
            this.append(data);
            try {
                while (!this.closed && this.process()) {
                    // Keep parsing complete protocol messages.
                }
            } catch (error) {
                this.fail(error);
            }
        }

        fail(error) {
            if (this.closed) return;
            this.closed = true;
            this.dispose();
            this.onStatus((error && error.message) || 'The display protocol stopped.', 'error');
            try { this.socket.close(); } catch (_error) { /* ignore */ }
        }

        process() {
            if (this.state === 'version') {
                if (this.buffer.length < 12) return false;
                const banner = asciiText(this.buffer.subarray(0, 12));
                this.consume(12);
                if (!/^RFB 003\.\d{3}\n$/.test(banner)) {
                    throw new Error('The display server sent an unexpected greeting.');
                }
                if (banner !== 'RFB 003.008\n') {
                    throw new Error('This viewer supports RFB 3.8 display servers only.');
                }
                this.send(asciiBytes('RFB 003.008\n'));
                this.state = 'security-types';
                return true;
            }
            if (this.state === 'security-types') {
                if (this.buffer.length < 1) return false;
                const count = this.buffer[0];
                if (count === 0) {
                    if (this.buffer.length < 5) return false;
                    const length = readU32(this.buffer, 1);
                    if (length > 4096) throw new Error('The display server closed the connection.');
                    if (this.buffer.length < 5 + length) return false;
                    const reason = utf8Text(this.buffer.subarray(5, 5 + length)).trim();
                    throw new Error('The display server closed the connection' + (reason ? ': ' + reason : '.'));
                }
                if (this.buffer.length < 1 + count) return false;
                const types = Array.from(this.buffer.subarray(1, 1 + count));
                this.consume(1 + count);
                if (!types.includes(1)) {
                    throw new Error('This display requires authentication that the simple viewer does not support.');
                }
                this.send(new Uint8Array([1])); // Security type None
                this.send(new Uint8Array([1])); // ClientInit: shared desktop
                this.state = 'server-init';
                return true;
            }
            if (this.state === 'server-init') {
                if (this.buffer.length < 24) return false;
                const width = readU16(this.buffer, 0);
                const height = readU16(this.buffer, 2);
                const pf = {
                    bpp: this.buffer[4],
                    depth: this.buffer[5],
                    bigEndian: this.buffer[6] !== 0,
                    trueColor: this.buffer[7] !== 0,
                    redMax: readU16(this.buffer, 8),
                    greenMax: readU16(this.buffer, 10),
                    blueMax: readU16(this.buffer, 12),
                    redShift: this.buffer[14],
                    greenShift: this.buffer[15],
                    blueShift: this.buffer[16],
                };
                const nameLength = readU32(this.buffer, 20);
                if (nameLength > 4096) throw new Error('The display server sent an invalid desktop name.');
                if (this.buffer.length < 24 + nameLength) return false;
                this.consume(24 + nameLength);
                this.applyServerInit(width, height, pf);
                this.state = 'normal';
                return true;
            }
            return this.parseServerMessage();
        }

        applyServerInit(width, height, pf) {
            if (!pf.trueColor) {
                throw new Error('This display uses a colour map that the simple viewer does not support.');
            }
            if (![8, 16, 32].includes(pf.bpp)) {
                throw new Error('This display uses an unsupported pixel size.');
            }
            if (!pf.redMax || !pf.greenMax || !pf.blueMax) {
                throw new Error('The display server sent an invalid colour format.');
            }
            if (pf.redShift >= pf.bpp || pf.greenShift >= pf.bpp || pf.blueShift >= pf.bpp) {
                throw new Error('The display server sent an invalid colour format.');
            }
            this.resizeFramebuffer(width, height);
            this.pf = pf;
            this.sendEncodings();
            this.requestUpdate(false);
            this.onStatus('Display connected (' + width + '×' + height + ').', '');
        }

        resizeFramebuffer(width, height) {
            if (!Number.isInteger(width) || !Number.isInteger(height) ||
                width < 1 || height < 1 || width > DISPLAY_MAX_EDGE || height > DISPLAY_MAX_EDGE) {
                throw new Error('The display size is not supported by this viewer.');
            }
            this.fbWidth = width;
            this.fbHeight = height;
            this.canvas.width = width;
            this.canvas.height = height;
            this.canvas.hidden = false;
            this.ctx = this.canvas.getContext('2d');
            if (!this.ctx) throw new Error('This browser cannot show the workspace display.');
        }

        parseServerMessage() {
            const buffer = this.buffer;
            if (!buffer.length) return false;
            const type = buffer[0];
            if (type === 0) return this.tryFramebufferUpdate();
            if (type === 1) {
                if (buffer.length < 6) return false;
                const count = readU16(buffer, 4);
                const total = 6 + count * 6;
                if (buffer.length < total) return false;
                this.consume(total);
                return true;
            }
            if (type === 2) {
                this.consume(1);
                return true;
            }
            if (type === 3) {
                if (buffer.length < 8) return false;
                const length = readU32(buffer, 4);
                if (length > DISPLAY_MAX_CLIPBOARD_BYTES) {
                    throw new Error('The display server sent clipboard data that is too large.');
                }
                if (buffer.length < 8 + length) return false;
                this.consume(8 + length);
                return true;
            }
            throw new Error('The display server sent an unsupported message.');
        }

        tryFramebufferUpdate() {
            const buffer = this.buffer;
            if (buffer.length < 4) return false;
            const count = readU16(buffer, 2);
            if (count > 4096) throw new Error('The display server sent too many rectangles.');
            const bytesPerPixel = this.pf ? Math.floor(this.pf.bpp / 8) : 0;
            let offset = 4;
            const rects = [];
            for (let i = 0; i < count; i += 1) {
                if (buffer.length < offset + 12) return false;
                const x = readU16(buffer, offset);
                const y = readU16(buffer, offset + 2);
                const w = readU16(buffer, offset + 4);
                const h = readU16(buffer, offset + 6);
                const encoding = readI32(buffer, offset + 8);
                offset += 12;
                if (encoding === 0) {
                    if (!this.pf || !bytesPerPixel) {
                        throw new Error('The display server sent pixels before its format was known.');
                    }
                    const pixelBytes = w * h * bytesPerPixel;
                    if (!Number.isSafeInteger(pixelBytes) || pixelBytes > DISPLAY_MAX_PIXEL_BYTES) {
                        throw new Error('The display update is too large for this viewer.');
                    }
                    if (buffer.length < offset + pixelBytes) return false;
                    rects.push({ kind: 'raw', x, y, w, h, dataStart: offset });
                    offset += pixelBytes;
                } else if (encoding === -223) {
                    rects.push({ kind: 'size', w, h });
                } else {
                    throw new Error('The display uses an image encoding that the simple viewer does not support.');
                }
            }
            this.consume(offset);
            for (let i = 0; i < rects.length; i += 1) {
                const rect = rects[i];
                if (rect.kind === 'size') this.resizeFramebuffer(rect.w, rect.h);
                else this.drawRawRectangle(buffer, rect);
            }
            this.requestUpdate(true);
            return true;
        }

        drawRawRectangle(buffer, rect) {
            if (rect.w < 1 || rect.h < 1) throw new Error('The display server sent an empty rectangle.');
            if (rect.x + rect.w > this.fbWidth || rect.y + rect.h > this.fbHeight) {
                throw new Error('The display server sent a rectangle outside its screen.');
            }
            const pf = this.pf;
            const bytesPerPixel = Math.floor(pf.bpp / 8);
            const image = this.ctx.createImageData(rect.w, rect.h);
            const out = image.data;
            let src = rect.dataStart;
            let dst = 0;
            for (let y = 0; y < rect.h; y += 1) {
                for (let x = 0; x < rect.w; x += 1) {
                    let value;
                    if (pf.bpp === 8) {
                        value = buffer[src];
                    } else if (pf.bpp === 16) {
                        const a = buffer[src];
                        const b = buffer[src + 1];
                        value = pf.bigEndian ? (a * 256 + b) : (a + b * 256);
                    } else {
                        const a = buffer[src];
                        const b = buffer[src + 1];
                        const c = buffer[src + 2];
                        const d = buffer[src + 3];
                        value = pf.bigEndian
                            ? (a * 0x1000000 + b * 0x10000 + c * 0x100 + d)
                            : (d * 0x1000000 + c * 0x10000 + b * 0x100 + a);
                    }
                    value = value >>> 0;
                    out[dst] = Math.round((((value >>> pf.redShift) & pf.redMax) * 255) / pf.redMax);
                    out[dst + 1] = Math.round((((value >>> pf.greenShift) & pf.greenMax) * 255) / pf.greenMax);
                    out[dst + 2] = Math.round((((value >>> pf.blueShift) & pf.blueMax) * 255) / pf.blueMax);
                    out[dst + 3] = 255;
                    src += bytesPerPixel;
                    dst += 4;
                }
            }
            this.ctx.putImageData(image, rect.x, rect.y);
        }
    }

    const displayState = {
        socket: null,
        websocketPath: null,
        sessionActive: false,
        rfb: null,
        busy: false,
    };

    function setDisplayStatus(message, kind) {
        displayStatusEl.textContent = message;
        displayStatusEl.className = 'display-status note' + (kind === 'error' ? ' error' : '');
    }

    function updateDisplayButtons() {
        const socket = displayState.socket;
        const connecting = Boolean(socket && socket.readyState === 0);
        const open = Boolean(socket && socket.readyState === 1);
        displayStartEl.disabled = displayState.busy || open;
        displayConnectEl.hidden = !(displayState.sessionActive && displayState.websocketPath);
        displayConnectEl.disabled = displayState.busy || connecting || open;
        displayStopEl.hidden = !(displayState.sessionActive || socket || displayState.rfb);
    }

    function closeDisplayConnection(showMessage) {
        const rfb = displayState.rfb;
        displayState.rfb = null;
        if (rfb) {
            rfb.closed = true;
            rfb.dispose();
        }
        const socket = displayState.socket;
        displayState.socket = null;
        if (socket) {
            socket.onopen = null;
            socket.onmessage = null;
            socket.onerror = null;
            socket.onclose = null;
            try { socket.close(); } catch (_error) { /* ignore */ }
        }
        if (showMessage) setDisplayStatus('Display stopped.', '');
    }

    function connectDisplay() {
        if (displayState.busy) return;
        if (!displayState.websocketPath) {
            setDisplayStatus('Start a display session first.', '');
            return;
        }
        closeDisplayConnection(false);
        setDisplayStatus('Connecting to the workspace display…', '');
        let socket;
        try {
            socket = new WebSocket(displayState.websocketPath);
        } catch (_error) {
            setDisplayStatus('The display connection could not be opened.', 'error');
            return;
        }
        socket.binaryType = 'arraybuffer';
        socket._guardianError = '';
        displayState.socket = socket;
        let rfb = null;
        const status = (message, kind) => {
            if (kind === 'error') socket._guardianError = message;
            if (displayState.socket === socket) setDisplayStatus(message, kind);
        };
        socket.onopen = () => {
            if (displayState.socket !== socket) return;
            try {
                rfb = new RfbClient(displayCanvasEl, socket, status);
                displayState.rfb = rfb;
                setDisplayStatus('Connected. Waiting for the workspace display…', '');
                updateDisplayButtons();
            } catch (error) {
                socket._guardianError = (error && error.message) || 'The display could not start in this browser.';
                setDisplayStatus(socket._guardianError, 'error');
                try { socket.close(); } catch (_closeError) { /* ignore */ }
            }
        };
        socket.onmessage = (event) => {
            if (displayState.socket !== socket || !rfb) return;
            if (event.data instanceof ArrayBuffer) {
                rfb.feed(new Uint8Array(event.data));
            } else if (typeof event.data === 'string') {
                status('The display connection sent unexpected text data.', 'error');
            }
        };
        socket.onerror = () => {
            if (displayState.socket !== socket) return;
            socket._guardianError = 'The display connection could not be opened. Check that the workspace display is running, then try Connect display again.';
            setDisplayStatus(socket._guardianError, 'error');
        };
        socket.onclose = () => {
            if (displayState.socket !== socket) return;
            displayState.socket = null;
            if (displayState.rfb === rfb) displayState.rfb = null;
            if (rfb) rfb.dispose();
            if (!socket._guardianError) {
                setDisplayStatus('The display connection closed. Use Connect display to reconnect.', '');
            }
            updateDisplayButtons();
        };
        updateDisplayButtons();
    }

    async function activateDisplay(bodyToken) {
        if (displayState.busy) return;
        displayState.busy = true;
        closeDisplayConnection(false);
        displayState.sessionActive = false;
        displayState.websocketPath = null;
        displayCanvasEl.hidden = true;
        updateDisplayButtons();
        setDisplayStatus('Starting the workspace display…', '');
        let shouldConnect = false;
        try {
            const payload = {};
            if (bodyToken) payload.display_token = bodyToken;
            const data = await requestJson('/api/display/session', {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    Accept: 'application/json',
                    'Content-Type': 'application/json',
                    'X-Guardian-Viewer': '1',
                },
                body: JSON.stringify(payload),
            });
            if (!data.display_available) {
                setDisplayStatus('This workspace does not have a local display endpoint configured. Ask a parent or workspace helper to set one up; the rest of the viewer still works normally.', '');
                return;
            }
            if (typeof data.websocket_path !== 'string' || !data.websocket_path) {
                setDisplayStatus('The display session did not include a connection path.', 'error');
                return;
            }
            displayState.sessionActive = true;
            displayState.websocketPath = data.websocket_path;
            shouldConnect = true;
            setDisplayStatus('Display session ready. Connecting…', '');
        } catch (error) {
            if (error.status === 401) {
                setDisplayStatus('Your viewer session ended. Open the viewer launch link again.', 'error');
            } else {
                setDisplayStatus(error.message || 'The display could not be started.', 'error');
            }
        } finally {
            displayState.busy = false;
            updateDisplayButtons();
        }
        if (shouldConnect) connectDisplay();
    }

    function stopDisplay() {
        closeDisplayConnection(false);
        displayState.sessionActive = false;
        displayState.websocketPath = null;
        displayCanvasEl.hidden = true;
        setDisplayStatus('Display stopped.', '');
        updateDisplayButtons();
    }

    displayStartEl.addEventListener('click', () => {
        clearNotice();
        activateDisplay(null);
    });
    displayConnectEl.addEventListener('click', () => {
        clearNotice();
        connectDisplay();
    });
    displayStopEl.addEventListener('click', stopDisplay);
    displayTokenUseEl.addEventListener('click', () => {
        const token = displayTokenInputEl.value.trim();
        if (!token) {
            setDisplayStatus('Paste a display token first.', 'error');
            displayTokenInputEl.focus();
            return;
        }
        if (!/^gws_dsp_[A-Za-z0-9_-]{1,504}$/.test(token)) {
            setDisplayStatus('That does not look like a display token. It should start with gws_dsp_.', 'error');
            displayTokenInputEl.focus();
            return;
        }
        displayTokenInputEl.value = '';
        clearNotice();
        activateDisplay(token);
    });
    displayTokenInputEl.addEventListener('keydown', (event) => {
        if (event.key === 'Enter') {
            event.preventDefault();
            displayTokenUseEl.click();
        }
    });
    updateDisplayButtons();

    async function loadAll() {
        refreshEl.disabled = true;
        reviewsEl.setAttribute('aria-busy', 'true');
        activityEl.setAttribute('aria-busy', 'true');
        try {
            const [reviews, activity] = await Promise.all([
                requestJson('/api/reviews'),
                requestJson('/api/audit?limit=30'),
            ]);
            renderReviews(reviews.reviews || []);
            renderActivity(activity);
        } catch (error) {
            if (error.status === 401) {
                showNotice('Your viewer session ended. Open the viewer launch link again.', 'error');
            } else {
                showNotice(error.message || 'Could not load the workspace viewer.', 'error');
            }
        } finally {
            refreshEl.disabled = false;
        }
    }

    refreshEl.addEventListener('click', async () => {
        clearNotice();
        await loadAll();
    });

    loadAll();
})();
