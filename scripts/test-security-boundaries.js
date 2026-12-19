#!/usr/bin/env node
/** Security regressions for the extension and dashboard's browser code. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const read = (file) => fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
function section(source, start, end) {
    const from = source.indexOf(start);
    const to = source.indexOf(end, from + start.length);
    assert.ok(from >= 0 && to > from, `Missing test boundary: ${start}`);
    return source.slice(from, to);
}

function testApprovedNavigation() {
    for (const [url, expected] of [
        ['https://example.com/path', 'https://example.com/path'],
        ['https://child.example.com/path', 'https://child.example.com/path'],
        ['https://example.com./path', 'https://example.com./path'],
        ['javascript:alert(1)', undefined],
        ['data:text/html,unsafe', undefined],
        ['http://example.com/', undefined],
        ['https://example.com.evil.invalid/', undefined],
        ['https://notexample.com/', undefined],
        ['https://example.com@evil.invalid/', undefined],
        ['https://user:password@example.com/', undefined],
        ['//example.com/', undefined],
        ['', undefined],
    ]) {
        const location = {
            search: new URLSearchParams({ url, domain: 'example.com' }).toString(),
            hostname: 'extension.invalid',
        };
        const context = {
            URL, URLSearchParams, window: { location },
            document: { addEventListener() {}, getElementById: () => ({}) },
            guardianExtI18n: (key) => key,
            setTimeout: (callback) => callback(),
            clearInterval() {},
        };
        vm.runInNewContext(read('extension/blocked.js') + '\nhandleApproved();', context);
        assert.equal(location.href, expected, `Approval navigation: ${url}`);
    }
}

function testDomainBoundaries() {
    const logs = [];
    let onUpdated;
    const context = {
        URL, console,
        chrome: {
            tabs: { onUpdated: { addListener: (callback) => { onUpdated = callback; } } },
            runtime: { getURL: () => 'chrome-extension://guardian/' },
        },
        queueWebLog: (entry) => logs.push(entry),
    };
    const background = section(
        read('extension/background.js'), 'const lastLoggedUrls = {};', 'chrome.tabs.onRemoved'
    );
    vm.runInNewContext(
        read('extension/youtube_utils.js') + '\n' +
        read('extension/tiktok_utils.js') + '\n' + background, context
    );
    for (const [index, url] of [
        'https://youtube.com.evil.invalid/shorts/video',
        'https://notyoutube.com/shorts/video',
        'https://tiktok.com.evil.invalid/@user/video/1234567890123456789',
        'https://www.youtube.com/shorts/dQw4w9WgXcQ',
        'https://www.tiktok.com/@user/video/1234567890123456789',
    ].entries()) {
        onUpdated(index, { status: 'complete' }, { url });
    }
    assert.equal(logs.length, 3, 'Lookalikes must not bypass ordinary history logging');
    assert.ok(logs.every((entry) => !['www.youtube.com', 'www.tiktok.com'].includes(entry.domain)));

    for (const [platform, utility, gate] of [
        ['youtube', 'extension/youtube_utils.js', section(
            read('extension/content.js'),
            'if (isYoutubeHostname(window.location.hostname))', '// Registration detection'
        )],
        ['tiktok', 'extension/tiktok_utils.js', read('extension/tiktok_monitor.js').slice(
            read('extension/tiktok_monitor.js').lastIndexOf('if (isTiktokHostname(')
        )],
    ]) {
        for (const [hostname, allowed] of [
            [`www.${platform}.com`, true], [`${platform}.com.evil.invalid`, false],
            [`not${platform}.com`, false],
        ]) {
            let started = false;
            vm.runInNewContext(read(utility) + '\n' + gate, {
                window: { location: { hostname } },
                startMonitoring: () => { started = true; },
            });
            assert.equal(started, allowed, `Video monitoring boundary: ${hostname}`);
        }
    }

    const inputHandler = section(
        read('extension/content.js'), 'let dialogueDebounceTimer = null;', '// AI Policy Enforcement'
    );
    for (const platform of ['discord', 'reddit', 'instagram']) {
        for (const [hostname, allowed] of [
            [`${platform}.com`, true], [`www.${platform}.com`, true],
            [`not${platform}.com`, false], [`${platform}.com.evil.invalid`, false],
        ]) {
            let handler;
            const evaluated = [];
            vm.runInNewContext(inputHandler, {
                window: { location: { hostname } },
                document: { addEventListener: (_, callback) => { handler = callback; } },
                setTimeout: (callback) => callback(), clearTimeout() {},
                evaluateTextContent: (text, site) => evaluated.push({ text, site }),
            });
            handler({ target: { tagName: 'INPUT', value: 'private input', getAttribute: () => null } });
            assert.equal(evaluated.length, allowed ? 1 : 0, `Input privacy boundary: ${hostname}`);
            if (allowed) assert.equal(evaluated[0].site, platform);
        }
    }
}

async function testLocalePaths() {
    const loader = section(
        read('extension/blockedv2.html'), 'function loadOverlayI18n(locale)', 'function applyStaticUi()'
    );
    for (const [locale, expected] of [
        ['en', 'en'], ['en-GB', 'en-GB'], ['zh-Hant', 'zh-Hant'],
        ['../../other', 'en'], ['en/../../../other', 'en'],
        ['https://evil.invalid/code', 'en'], ['en%2f..%2fother', 'en'],
        ['', 'en'], [null, 'en'],
    ]) {
        let src;
        const context = {
            window: {},
            document: {
                createElement: () => ({}),
                head: { appendChild: (script) => { src = script.src; script.onload(); } },
            },
        };
        vm.runInNewContext(loader, context);
        await context.loadOverlayI18n(locale);
        assert.equal(src, `overlay-i18n.${expected}.js`);
    }
}

function testDashboardTextBoundaries() {
    const malicious = '"><img src=x onerror=alert(1)>';
    const fields = {};
    const row = {
        querySelector: (selector) => fields[selector] ||= { addEventListener() {} },
    };
    let confirm;
    let appended;
    const confirmation = section(
        read('server/static/js/device-detail.js'),
        "confirmBtn.addEventListener('click', () => {",
        "forceAppsList.querySelectorAll('.remove-app-btn')"
    );
    vm.runInNewContext(confirmation, {
        confirmBtn: { addEventListener: (_, callback) => { confirm = callback; } },
        document: {
            getElementById: () => ({ textContent: malicious }),
            createElement: () => row,
        },
        forceAppsList: { appendChild: (child) => { appended = child; } },
        wizardModal: { hide() {} },
    });
    confirm();
    assert.equal(appended, row);
    assert.ok(!row.innerHTML.includes(malicious), 'APK metadata must never become markup');
    for (const selector of ['.app-package-name', '.app-apk-url', '.app-checksum']) {
        assert.equal(fields[selector].value, malicious);
    }

    const placeholder = section(
        read('server/templates/spa_shell.html'),
        'function setSelectPlaceholder(select, text)', 'function selectPlatform('
    );
    const option = {};
    const context = { document: { createElement: () => option } };
    vm.runInNewContext(placeholder, context);
    const select = { appendChild: (child) => assert.equal(child, option) };
    context.setSelectPlaceholder(select, malicious);
    assert.equal(select.innerHTML, '');
    assert.equal(option.textContent, malicious);
}

async function main() {
    testApprovedNavigation();
    testDomainBoundaries();
    await testLocalePaths();
    testDashboardTextBoundaries();
    console.log('Browser security boundary regressions passed');
}

main().catch((error) => { console.error(error); process.exitCode = 1; });
