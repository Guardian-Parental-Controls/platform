(function () {
    'use strict';

    const reviewsEl = document.getElementById('reviews');
    const activityEl = document.getElementById('activity');
    const noticeEl = document.getElementById('notice');
    const refreshEl = document.getElementById('refresh');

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
