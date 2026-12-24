/**
 * PWA service worker registration and add-to-homescreen prompts.
 */
(function () {
    'use strict';

    const DISMISS_KEY = 'guardian-a2hs-dismissed';
    const DISMISS_DAYS = 7;

    let deferredPrompt = null;
    let bannerResizeObserver = null;

    function updateBannerOffset(banner) {
        const root = document.documentElement;
        const body = document.body;
        if (!banner || banner.hidden) {
            root.style.removeProperty('--guardian-a2hs-height');
            if (body) {
                body.classList.remove('guardian-a2hs-visible');
            }
            return;
        }
        const height = Math.ceil(banner.getBoundingClientRect().height);
        root.style.setProperty('--guardian-a2hs-height', `${height}px`);
        if (body) {
            body.classList.add('guardian-a2hs-visible');
        }
    }

    function observeBannerSize(banner) {
        if (typeof ResizeObserver !== 'function' || !banner) {
            return;
        }
        if (!bannerResizeObserver) {
            bannerResizeObserver = new ResizeObserver(() => {
                const current = document.getElementById('guardian-a2hs-banner');
                if (current && !current.hidden) {
                    updateBannerOffset(current);
                }
            });
        }
        bannerResizeObserver.observe(banner);
    }

    function isStandalone() {
        return window.matchMedia('(display-mode: standalone)').matches
            || window.navigator.standalone === true;
    }

    function isIOS() {
        return /iPad|iPhone|iPod/.test(navigator.userAgent)
            || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
    }

    function isMobileViewport() {
        return window.matchMedia('(max-width: 768px)').matches;
    }

    function wasDismissedRecently() {
        const raw = localStorage.getItem(DISMISS_KEY);
        if (!raw) {
            return false;
        }
        const dismissedAt = parseInt(raw, 10);
        if (Number.isNaN(dismissedAt)) {
            return false;
        }
        const cooldownMs = DISMISS_DAYS * 24 * 60 * 60 * 1000;
        return Date.now() - dismissedAt < cooldownMs;
    }

    function dismissBanner() {
        localStorage.setItem(DISMISS_KEY, String(Date.now()));
        hideBanner();
    }

    function hideBanner() {
        const banner = document.getElementById('guardian-a2hs-banner');
        if (banner) {
            banner.hidden = true;
            updateBannerOffset(banner);
        }
    }

    function showBanner(mode) {
        if (isStandalone() || wasDismissedRecently()) {
            return;
        }

        const banner = document.getElementById('guardian-a2hs-banner');
        const message = document.getElementById('guardian-a2hs-message');
        const installBtn = document.getElementById('guardian-a2hs-install');
        if (!banner) {
            return;
        }

        if (mode === 'ios') {
            const banner = document.getElementById('guardian-a2hs-banner');
            if (message) {
                message.textContent = (banner && banner.dataset.messageIos)
                    || message.textContent;
            }
            if (installBtn) {
                installBtn.hidden = true;
            }
        } else if (mode === 'android') {
            const banner = document.getElementById('guardian-a2hs-banner');
            if (message) {
                message.textContent = (banner && banner.dataset.messageAndroid)
                    || message.textContent;
            }
            if (installBtn) {
                installBtn.hidden = false;
            }
        }

        banner.hidden = false;
        updateBannerOffset(banner);
        observeBannerSize(banner);
    }

    function registerServiceWorker() {
        if (!('serviceWorker' in navigator)) {
            return;
        }
        navigator.serviceWorker.register('/sw.js', {
            scope: '/',
            updateViaCache: 'none',
        }).then((registration) => {
            // Long-lived tabs should discover a deployment when revisited, too.
            document.addEventListener('visibilitychange', () => {
                if (document.visibilityState === 'visible') {
                    registration.update().catch((err) => {
                        console.warn('Service worker update failed', err);
                    });
                }
            });
        }).catch((err) => {
            console.warn('Service worker registration failed', err);
        });
    }

    window.addEventListener('beforeinstallprompt', (event) => {
        event.preventDefault();
        deferredPrompt = event;
        showBanner('android');
    });

    document.addEventListener('DOMContentLoaded', () => {
        registerServiceWorker();

        const dismissBtn = document.getElementById('guardian-a2hs-dismiss');
        const installBtn = document.getElementById('guardian-a2hs-install');

        if (dismissBtn) {
            dismissBtn.addEventListener('click', dismissBanner);
        }

        if (installBtn) {
            installBtn.addEventListener('click', async () => {
                if (!deferredPrompt) {
                    return;
                }
                deferredPrompt.prompt();
                await deferredPrompt.userChoice;
                deferredPrompt = null;
                hideBanner();
            });
        }

        if (isStandalone()) {
            hideBanner();
            return;
        }

        if (isIOS() && isMobileViewport()) {
            showBanner('ios');
        }
    });

    window.addEventListener('appinstalled', () => {
        deferredPrompt = null;
        hideBanner();
    });

    window.addEventListener('resize', () => {
        const banner = document.getElementById('guardian-a2hs-banner');
        if (banner && !banner.hidden) {
            updateBannerOffset(banner);
        }
    });
})();
