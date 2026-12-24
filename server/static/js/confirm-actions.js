(function () {
    'use strict';

    // Delegated confirmation for forms using data-confirm. This avoids
    // embedding translated messages inside inline onsubmit attributes, where
    // names containing double quotes break the HTML attribute and bypass the
    // confirmation entirely.
    document.addEventListener('submit', function (event) {
        const form = event.target;
        if (!(form instanceof HTMLFormElement)) {
            return;
        }
        const message = form.getAttribute('data-confirm');
        if (!message) {
            return;
        }
        if (!window.confirm(message)) {
            event.preventDefault();
            event.stopImmediatePropagation();
        }
    }, true);
})();
