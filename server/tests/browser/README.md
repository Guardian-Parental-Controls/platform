# Dashboard theme regression check

Use a local test instance with a child that has a safety preset and another
without one. Open `/dashboard` after signing in, then run `theme-contrast.js`
in the browser's developer console (or as a browser automation evaluation).
It throws if the sampled text has insufficient contrast or the page overflows.

Run with:

- Light and dark system color preferences, including switching without reloading.
- A direct dashboard load and an SPA navigation away and back.
- A desktop viewport and a 375px-wide viewport.

Also visually inspect the header, sidebar, cards, stats, warnings and chart
labels. The script samples text against solid backgrounds; it is not a full
accessibility audit. Clear the local test site's service-worker cache when
editing assets without changing the server version.
