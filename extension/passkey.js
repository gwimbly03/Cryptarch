// Carries passkey requests between the page and the rest of the extension. The
// page is not trusted: only the fields below are passed on, and choosing a
// passkey under a login box happens in content.js, out of the page's reach.
(() => {
  "use strict";
  if (window.__cryptarchKeys) return;
  const keys = (window.__cryptarchKeys = { waiting: null, answer });
  const short = (v, n = 300) => String(v ?? "").slice(0, n);

  function answer(ask, r) {
    const { passkey, error, other, on } = r ?? {};
    dispatchEvent(new CustomEvent("cryptarch-passkey-answer", { detail: JSON.stringify({ ask, passkey, error, on, other: other || (!passkey && !error) }) }));
  }
  const send = async (m) => {
    try {
      return await chrome.runtime.sendMessage(m);
    } catch {
      return null;
    }
  };

  addEventListener("cryptarch-passkey", async (e) => {
    let m;
    try { m = JSON.parse(e.detail); } catch { return; }
    const ask = short(m.ask, 60);
    if (!ask) return;
    if (m.kind === "on") return answer(ask, await send({ type: "passkeys_on" }));
    if (m.kind === "cancel") {
      if (keys.waiting?.ask === ask) keys.waiting = null;
      send({ type: "passkey_cancel", ask });
      return;
    }
    const wish = {
      ask, create: m.kind === "create", rp: short(m.rp), challenge: short(m.challenge, 4000), verify: short(m.verify, 20),
      ids: (Array.isArray(m.ids) ? m.ids : []).slice(0, 200).map((i) => short(i, 1400)),
      rp_name: short(m.rp_name), user: short(m.user), user_name: short(m.user_name), user_display: short(m.user_display),
    };
    if (m.kind === "wait") {
      keys.waiting = wish; // offered by content.js under the login box
    } else if (m.kind === "get" || m.kind === "create") {
      // Pages can't open the app's window before the user has touched them.
      answer(ask, navigator.userActivation?.hasBeenActive ? await send({ type: "passkey", wish }) : null);
    }
  });
})();
