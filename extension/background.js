// Talks to the desktop app. Logins pass through here on their way to a page
// and are never stored.
const HOST = "com.cryptarch.bridge";
// Keeps what is stored away from the scripts that run in pages. Firefox can't do
// that, so there the token goes where only this script can read it.
const walled = !!chrome.storage.local.setAccessLevel;
if (walled) chrome.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
const vault = walled
  ? { get: async () => (await chrome.storage.local.get("token")).token, set: (token) => chrome.storage.local.set({ token }) }
  : { get: async () => localStorage.getItem("token"), set: async (token) => localStorage.setItem("token", token) };

let port = null;
let next = 1;
const waiting = new Map();

function connect() {
  if (port) return port;
  port = chrome.runtime.connectNative(HOST);
  port.onMessage.addListener((m) => {
    waiting.get(m.id)?.(m);
    waiting.delete(m.id);
  });
  port.onDisconnect.addListener(() => {
    void chrome.runtime.lastError;
    port = null;
    for (const done of waiting.values()) done({ state: "missing" });
    waiting.clear();
  });
  return port;
}

let tokenPromise = null;
function token() {
  tokenPromise ??= (async () => {
    const old = await vault.get();
    if (old) return old;
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    const fresh = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    await vault.set(fresh);
    return fresh;
  })();
  return tokenPromise;
}

async function ask(msg) {
  const t = await token();
  return new Promise((resolve) => {
    const id = next++;
    const timer = setTimeout(() => {
      waiting.delete(id);
      resolve({ state: "closed" });
    }, 15000);
    waiting.set(id, (m) => {
      clearTimeout(timer);
      resolve(m);
    });
    try {
      connect().postMessage({ ...msg, id, token: t });
    } catch {
      waiting.delete(id);
      clearTimeout(timer);
      resolve({ state: "missing" });
    }
  });
}

const settings = async () => ({ auto: true, picks: {}, never: [], ...(await chrome.storage.local.get(["auto", "picks", "never"])) });
const remember = async (host, item) => {
  const { picks } = await settings();
  await chrome.storage.local.set({ picks: { ...picks, [host]: item } });
};

const parse = (u) => {
  try {
    return new URL(u);
  } catch {
    return null;
  }
};
const origin = (u) => parse(u)?.origin ?? null;
const values = (f) => ({ username: f.username, password: f.password, code: f.code, extra: f.extra });

// The app's theme, for what is drawn on pages.
const theme = async () => (await chrome.storage.local.get("theme")).theme ?? "dark";

// ---- pages ----

// Pages that are open during an update keep the old script, which is cut off
// from then on, so give them the new one. Firefox does this by itself.
chrome.runtime.onInstalled.addListener(async () => {
  for (const tab of await chrome.tabs.query({ url: ["https://*/*", "http://*/*"] })) {
    if (tab.discarded) continue;
    const target = { tabId: tab.id, allFrames: true };
    chrome.scripting.executeScript({ target, func: () => { window.__cryptarchLate = true; } })
      .then(() => chrome.scripting.executeScript({ target, files: ["content.js"] })).catch(() => {});
  }
});

// Logins typed into a tab, waiting for the user to say whether to save them.
// Kept in memory only, and dropped after a few minutes.
const typed = new Map();
const offers = new Map();
const KEEP = 3 * 60 * 1000;
chrome.tabs.onRemoved.addListener((id) => {
  typed.delete(id);
  offers.delete(id);
});

async function onPage(m, sender) {
  const url = sender.url;
  const tab = sender.tab;
  // Frames from another site (ads, embeds) get nothing.
  if (!tab?.url || origin(url) !== origin(tab.url)) return null;
  const host = parse(url).host;

  if (m.type === "page") {
    // Which login boxes does the page have? Answer with values to fill, or null.
    const { auto, picks } = await settings();
    const { logins = [], theme: shade } = await ask({ cmd: "logins", url });
    if (shade) chrome.storage.local.set({ theme: shade });
    chrome.action.setBadgeBackgroundColor({ color: "#1B1E25" });
    chrome.action.setBadgeTextColor({ color: "#FFFFFF" });
    chrome.action.setBadgeText({ tabId: tab.id, text: logins.length ? String(logins.length) : "" }).catch(() => {});
    if (!auto || !logins.length) return null;
    // With several, go by the name just typed in this tab, such as on the page
    // before the one asking for a code, and else by the last one picked.
    const last = typed.get(tab.id);
    const name = last?.host === host && Date.now() - last.at < KEEP ? last.username.toLowerCase() : "";
    const pick = logins.length === 1 ? logins[0] : (name && logins.find((l) => l.username.toLowerCase() === name)) || logins.find((l) => l.id === picks[host]);
    if (!pick || pick.protected) return null;
    const f = await ask({ cmd: "fill", url, item: pick.id, fields: m.kinds, boxes: m.boxes });
    return f.error || f.state !== "ready" ? null : values(f);
  }
  if (m.type === "passkeys_on") {
    const r = await ask({ cmd: "passkeys_on", url, passkey: {} });
    return { on: !!r.on };
  }
  if (m.type === "passkeys") {
    const r = await ask({ cmd: "passkeys_here", url, passkey: m.wish });
    return r.passkeys ?? [];
  }
  if (m.type === "passkey_cancel") {
    await ask({ cmd: "passkey_cancel", url, passkey: { ask: String(m.ask) } });
    return null;
  }
  if (m.type === "passkey") {
    // The app asks the user, which can take a while, so look for the answer
    // every moment instead of holding up everything else.
    let r = await ask({ cmd: "passkey", url, passkey: m.wish });
    while (r.wait) {
      await new Promise((done) => setTimeout(done, 150));
      r = await ask({ cmd: "passkey_result", url, passkey: { ask: m.wish.ask } });
    }
    return r.state === "ready" ? { passkey: r.passkey, error: r.error, other: r.other } : { other: true };
  }
  if (m.type === "menu") {
    // Only logins saved for this site, narrowed by what the user has typed.
    const r = await ask({ cmd: "search", shelf: "site", query: String(m.query ?? "").slice(0, 200), url });
    const logins = (r.rows ?? []).map((x) => ({
      id: x.id, name: x.name, name_at: x.name_at, protected: x.protected, line_at: x.label ? [] : x.line_at,
      line: x.label ? `${x.label}: ${x.line}` : x.line,
    }));
    return { state: r.state, logins, theme: r.theme };
  }
  if (m.type === "pick") {
    const f = await ask({ cmd: "fill", url, item: String(m.item), fields: m.kinds, boxes: m.boxes, by_hand: true });
    if (f.error || f.state !== "ready") return { error: f.error ?? "Cryptarch is locked." };
    await remember(host, m.item);
    return values(f);
  }
  if (m.type === "theme") return theme();
  if (m.type === "generate") {
    const r = await ask({ cmd: "generate_here", url });
    return r.password ? { password: r.password } : null;
  }
  if (m.type === "unlock") {
    // Unlock in the extension's window, or in the app where the browser is too
    // old to open it for us.
    try {
      await chrome.action.openPopup({ windowId: tab.windowId });
    } catch {
      await ask({ cmd: "show" });
    }
    return null;
  }

  // The user submitted a login.
  if (m.type === "typed") {
    if (tab.incognito || (await settings()).never.includes(host)) return null;
    const now = Date.now();
    const last = typed.get(tab.id);
    const earlier = last && last.host === host && now - last.at < KEEP ? last.username : "";
    const username = String(m.username || earlier || "");
    typed.set(tab.id, { host, username, at: now });
    if (!m.password) return null;
    const password = String(m.password);
    const r = await ask({ cmd: "check", url, username, password, extras: m.extras });
    if (r.found !== "new" && r.found !== "changed") {
      offers.delete(tab.id);
      return null;
    }
    offers.set(tab.id, { url, host, username: r.username ?? username, password, item: r.item ?? "", name: r.name ?? "", extras: m.extras, extra: (r.extra ?? []).join(", "), at: now });
    // The next page may have loaded and asked before this was ready.
    setTimeout(() => chrome.tabs.sendMessage(tab.id, { type: "offer" }, { frameId: 0 }).catch(() => {}), 1200);
    return offerFor(tab.id);
  }
  if (m.type === "offer") {
    const o = sender.frameId === 0 ? offerFor(tab.id) : null;
    return o && { ...o, theme: await theme() };
  }
  if (m.type === "answer") {
    const o = offers.get(tab.id);
    offers.delete(tab.id);
    if (!o) return { error: "That took too long. Sign in again to save it." };
    if (m.answer === "never") {
      const { never } = await settings();
      await chrome.storage.local.set({ never: [...new Set([...never, o.host])] });
    }
    if (m.answer !== "save") return { ok: true };
    const r = await ask({ cmd: "save", url: o.url, username: o.username, password: o.password, item: o.item, extras: o.extras, by_hand: true });
    if (r.saved) return { ok: true };
    // Keep it, so the user can unlock the app and try again.
    offers.set(tab.id, o);
    return { error: r.error ?? "Unlock Cryptarch, then try again." };
  }
  return null;
}

// What the page's prompt may show: never the password.
function offerFor(tabId) {
  const o = offers.get(tabId);
  if (!o || Date.now() - o.at > KEEP) {
    offers.delete(tabId);
    return null;
  }
  return { host: o.host, username: o.username, name: o.name, update: !!o.item, extra: o.extra };
}

// ---- the extension's own window ----

async function toTab(tabId, msg) {
  try {
    return await chrome.tabs.sendMessage(tabId, msg, { frameId: 0 });
  } catch {
    // The tab was open before the extension was added.
    await chrome.scripting.executeScript({ target: { tabId }, files: ["content.js"] });
    return chrome.tabs.sendMessage(tabId, msg, { frameId: 0 });
  }
}

const PASS = new Set(["start", "unlock", "switch", "search", "icons", "shelves", "item", "copy", "edit", "add_folder", "trash", "restore", "generate", "copy_generated", "made", "copy_made", "clear_made", "shares", "share", "unshare", "share_file", "leaks", "sync", "lock", "show", "show_item", "pair"]);

// Raise this, here and in popup.js, whenever the two have to match.
const BUILD = 4;

async function onPopup(m) {
  if (m.cmd === "build") return BUILD;
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const url = tab?.url ?? "";
  if (PASS.has(m.cmd)) return ask({ ...m, url, by_hand: true });
  if (m.cmd === "status") {
    const { auto, never } = await settings();
    const host = /^https?:/.test(url) ? parse(url).host : "";
    const s = await ask({ cmd: "status", url });
    if (s.theme) await chrome.storage.local.set({ theme: s.theme });
    return { ...s, auto, host, never: never.includes(host) };
  }
  if (m.cmd === "auto") return chrome.storage.local.set({ auto: !!m.on });
  if (m.cmd === "allow_saving") {
    const { never } = await settings();
    return chrome.storage.local.set({ never: never.filter((h) => h !== parse(url)?.host) });
  }
  if (m.cmd === "fill") {
    let want;
    try {
      want = await toTab(tab.id, { type: "scan" });
    } catch {
      return { error: "The browser doesn't allow filling on this page." };
    }
    if (!want?.kinds?.length) return { error: "There's no login form on this page." };
    const f = await ask({ cmd: "fill", url, item: m.item, fields: want.kinds, boxes: want.boxes, by_hand: true, anyway: !!m.anyway });
    if (f.error || f.state !== "ready") return { error: f.error ?? "Cryptarch is locked.", elsewhere: f.elsewhere };
    if (!m.anyway) await remember(parse(url).host, m.item);
    // The page may have moved on; the content script checks the origin again.
    const filled = await toTab(tab.id, { type: "fill", values: values(f), origin: origin(url) });
    return filled ? { ok: true } : { error: "The page changed. Try again." };
  }
}

chrome.runtime.onMessage.addListener((m, sender, reply) => {
  if (sender.id !== chrome.runtime.id || !m) return;
  const popup = sender.url === chrome.runtime.getURL("popup.html");
  const work = popup ? onPopup(m) : sender.tab ? onPage(m, sender) : null;
  if (!work) return;
  work.then((r) => reply(r ?? null), () => reply(null));
  return true;
});
