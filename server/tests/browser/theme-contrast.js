/**
 * Run in the browser on an authenticated dashboard with at least one child.
 * Check light/dark, direct load/SPA return, and desktop/375px separately.
 * Throws on unreadable dashboard text or horizontal page overflow.
 * This deliberately measures rendered colors, not stylesheet source strings.
 */
(() => {
    const parse = (color) => {
        const values = color.match(/[\d.]+/g).map(Number);
        return [...values.slice(0, 3), values[3] ?? 1];
    };
    const blend = (foreground, background) => foreground.slice(0, 3).map(
        (value, index) => value * foreground[3] + background[index] * (1 - foreground[3])
    );
    const luminance = (color) => color.slice(0, 3).map((value) => {
        const channel = value / 255;
        return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
    }).reduce((total, value, index) => total + value * [0.2126, 0.7152, 0.0722][index], 0);
    const contrast = (foreground, background) => {
        const values = [luminance(foreground), luminance(background)].sort((a, b) => b - a);
        return (values[0] + 0.05) / (values[1] + 0.05);
    };
    const backgroundFor = (element) => {
        const ancestors = [];
        for (let node = element; node; node = node.parentElement) ancestors.unshift(node);
        return ancestors.reduce((background, node) => {
            // Use the lighter end of the fixed sage sidebar gradient (worst contrast).
            if (node.classList.contains('app-sidebar')) return [61, 87, 76];
            return blend(parse(getComputedStyle(node).backgroundColor), background);
        }, [255, 255, 255]);
    };
    const selectors = [
        '.guardian-nav-workspace-label',
        '.guardian-brand-subtitle',
        '.guardian-page-title',
        '.guardian-page-lead',
        '.card-header h5',
        '.card-body .text-secondary',
        '.card-body .text-muted',
        '.card-body .badge.text-body',
        '[id^="time-left-"]',
        '[id^="last-updated-"]',
        '.card-body .btn',
        '.alert-warning h6',
        '.alert-warning p',
        '.alert-warning > span',
        '.alert-warning .btn',
    ];
    const results = [];
    const failures = [];
    if (!document.querySelector('[id^="user-card-"]')) {
        throw new Error('Seed a dashboard child before running the theme contrast check.');
    }
    for (const selector of selectors) {
        for (const element of document.querySelectorAll(selector)) {
            if (!element.getClientRects().length) continue;
            const style = getComputedStyle(element);
            const background = backgroundFor(element);
            const foreground = blend(parse(style.color), background);
            const ratio = contrast(foreground, background);
            const large = parseFloat(style.fontSize) >= 24 ||
                (parseFloat(style.fontSize) >= 18.66 && parseInt(style.fontWeight, 10) >= 700);
            const result = { selector, text: element.textContent.trim().slice(0, 50), ratio };
            results.push(result);
            if (ratio < (large ? 3 : 4.5)) failures.push(result);
        }
    }
    if (document.documentElement.scrollWidth > innerWidth) {
        failures.push({ error: 'Horizontal page overflow', width: innerWidth });
    }
    if (failures.length) throw new Error(JSON.stringify(failures, null, 2));
    return {
        theme: document.documentElement.dataset.bsTheme,
        width: innerWidth,
        checks: results.length,
        minimumContrast: Math.min(...results.map((result) => result.ratio)),
    };
})()
