#!/usr/bin/env node
// Dependency-free lifecycle checks: node scripts/test-service-worker.js
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const origin = 'https://guardian.test';
const workerSource = fs.readFileSync(
    path.join(__dirname, '../server/static/sw.js'), 'utf8',
);
const registrationSource = fs.readFileSync(
    path.join(__dirname, '../server/static/js/pwa-install.js'), 'utf8',
);

class WorkerRequest extends Request {
    constructor(input, options) {
        super(typeof input === 'string' ? new URL(input, origin) : input, options);
    }
}

function harness(version, storage = new Map()) {
    const handlers = {};
    const requests = [];
    let offline = false;
    let claimed = false;
    let skippedWaiting = false;
    const keyOf = (request) => new URL(
        typeof request === 'string' ? request : request.url, origin,
    ).href;
    const network = async (request, options) => {
        requests.push({ request, options });
        if (offline) throw new Error('offline');
        return new Response(`network ${version}: ${keyOf(request)}`);
    };
    const openCache = async (name) => {
        if (!storage.has(name)) storage.set(name, new Map());
        const entries = storage.get(name);
        return {
            async match(request) {
                return entries.get(keyOf(request))?.clone();
            },
            async put(request, response) {
                entries.set(keyOf(request), response.clone());
            },
            async addAll(assets) {
                for (const request of assets) {
                    entries.set(keyOf(request), await network(request));
                }
            },
        };
    };
    vm.runInNewContext(
        `const GUARDIAN_VERSION = ${JSON.stringify(version)};\n${workerSource}`,
        {
            URL, Request: WorkerRequest, fetch: network,
            caches: {
                open: openCache,
                keys: async () => [...storage.keys()],
                delete: async (name) => storage.delete(name),
            },
            self: {
                location: { origin },
                addEventListener: (type, handler) => { handlers[type] = handler; },
                skipWaiting: async () => { skippedWaiting = true; },
                clients: { claim: async () => { claimed = true; } },
            },
        },
    );
    async function dispatch(type, extra = {}) {
        const pending = [];
        let response;
        handlers[type]({
            ...extra,
            waitUntil: (promise) => pending.push(promise),
            respondWith: (promise) => { response = promise; },
        });
        const result = await response;
        await Promise.all(pending);
        return result;
    }
    return {
        storage, requests, openCache,
        install: () => dispatch('install'),
        activate: () => dispatch('activate'),
        fetch: (url, options) => dispatch('fetch', {
            request: new WorkerRequest(url, options),
        }),
        setOffline: (value) => { offline = value; },
        claimed: () => claimed,
        skippedWaiting: () => skippedWaiting,
    };
}

async function testUpgrade() {
    const previous = harness('v1.0.2');
    await previous.install();
    await previous.activate();
    const oldCache = await previous.openCache('guardian-shell-v1.0.2');
    await oldCache.put('/static/css/style.css', new Response('stale CSS'));
    previous.storage.set('guardian-shell-v2', new Map()); // Legacy release.
    previous.storage.set('another-app-cache', new Map());

    const upgraded = harness('v1.0.3', previous.storage);
    await upgraded.install();
    assert(upgraded.skippedWaiting());
    assert.equal(upgraded.requests.length, 11);
    for (const { request } of upgraded.requests) {
        assert.equal(request.cache, 'reload', 'precache bypasses the HTTP cache');
        assert.equal(new URL(request.url).searchParams.get('v'), 'v1.0.3');
    }
    await upgraded.activate();
    assert(upgraded.claimed());
    assert.deepEqual([...upgraded.storage.keys()].sort(), [
        'another-app-cache', 'guardian-shell-v1.0.3',
    ]);
    const currentCss = '/static/css/style.css?v=v1.0.3';
    const count = upgraded.requests.length;
    assert.match(await (await upgraded.fetch(currentCss)).text(), /network v1.0.3/);
    assert.equal(upgraded.requests.length, count, 'current-version CSS is cached');
    assert.match(
        await (await upgraded.fetch('/static/css/style.css')).text(), /network v1.0.3/,
    );
    assert.equal(upgraded.requests.at(-1).options.cache, 'no-cache');
}

async function testFetchIsolation() {
    const worker = harness('v1.0.3');
    const stale = await worker.openCache('guardian-shell-v1.0.2');
    await stale.put('/static/css/style.css', new Response('stale CSS'));
    const current = await worker.openCache('guardian-shell-v1.0.3');
    await current.put('/static/js/device-detail.js', new Response('cached JS'));
    assert.match(
        await (await worker.fetch('/static/js/device-detail.js')).text(),
        /network v1.0.3/,
        'JavaScript is network-first even with a cache hit',
    );
    worker.setOffline(true);
    assert.match(
        await (await worker.fetch('/static/js/device-detail.js')).text(),
        /network v1.0.3/,
        'a successful JavaScript response is saved for offline use',
    );
    await assert.rejects(
        worker.fetch('/static/css/style.css'), /offline/,
        'an older version must never satisfy a current-cache miss',
    );
    for (const url of [
        '/api/devices', '/ui/fragment/devices/example', '/dashboard', '/ws',
        'https://other.test/static/js/example.js',
    ]) {
        assert.equal(await worker.fetch(url), undefined, `${url} bypasses the cache`);
    }
    assert.equal(await worker.fetch('/static/example', { method: 'POST' }), undefined);
}

async function testFailedInstallKeepsPreviousCache() {
    const worker = harness('v1.0.3');
    const previous = await worker.openCache('guardian-shell-v1.0.2');
    await previous.put('/static/css/style.css', new Response('offline fallback'));
    worker.setOffline(true);
    await assert.rejects(worker.install(), /offline/);
    assert.equal(worker.skippedWaiting(), false);
    assert.equal(worker.claimed(), false);
    assert(worker.storage.has('guardian-shell-v1.0.2'));
}

async function testRegistration() {
    const handlers = {};
    const calls = [];
    let updates = 0;
    const navigator = {
        platform: 'Linux', userAgent: 'test', maxTouchPoints: 0,
        serviceWorker: {
            async register(url, options) {
                calls.push({ url, options: { ...options } });
                return { update: async () => { updates += 1; } };
            },
        },
    };
    const document = {
        visibilityState: 'visible',
        addEventListener: (name, handler) => { handlers[name] = handler; },
        getElementById: () => null,
    };
    vm.runInNewContext(registrationSource, {
        navigator, document, console,
        window: { navigator, matchMedia: () => ({ matches: false }), addEventListener() {} },
        // Registration must not erase or alter saved preferences.
        localStorage: { clear() { throw new Error('must not clear preferences'); } },
    });
    handlers.DOMContentLoaded();
    await Promise.resolve();
    assert.deepEqual(calls, [{
        url: '/sw.js', options: { scope: '/', updateViaCache: 'none' },
    }]);
    handlers.visibilitychange();
    assert.equal(updates, 1);
    document.visibilityState = 'hidden';
    handlers.visibilitychange();
    assert.equal(updates, 1);
}

(async () => {
    await testUpgrade();
    await testFetchIsolation();
    await testFailedInstallKeepsPreviousCache();
    await testRegistration();
    console.log('Service worker upgrade, cache isolation, and registration checks passed.');
})().catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
