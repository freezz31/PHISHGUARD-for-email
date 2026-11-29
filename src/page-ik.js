// Runs in Gmail's own page context (world: MAIN) to expose the account key ("ik") that
// Gmail's "Show original" URL needs. The isolated content script can't read window.GLOBALS.
(() => {
  let tries = 0;
  const publish = () => {
    try {
      const ik = Array.isArray(window.GLOBALS) ? window.GLOBALS[9] : "";
      if (ik && typeof ik === "string") { document.documentElement.dataset.pgIk = ik; return; }
    } catch (e) { /* ignore */ }
    if (++tries < 60) setTimeout(publish, 1000);
  };
  publish();
})();
