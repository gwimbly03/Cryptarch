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
const siteKey = (host) => "fill:" + host;
async function preference(host) {
  const key = siteKey(host);
  return (await chrome.storage.local.get(key))[key] ?? "default";
}
const automatic = (mode, global) => mode === "always" || (mode === "default" && global);
const blocked = { error: "Autofill is disabled for this site. Change it under More." };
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

// Only a short-lived handle is dragged. Resolve it after a trusted drop
// into the original tab, with the normal site and vault checks.
const drags = new Map();
const mapKey = (url) => "mapping:" + origin(url);
const recipeKey = (url) => "recipe:" + origin(url);
const localValue = async (key) => (await chrome.storage.local.get(key))[key];

function installFieldMenus() {
  const editable = { contexts: ["editable"], documentUrlPatterns: ["https://*/*", "http://*/*"] };
  chrome.contextMenus.removeAll(() => {
    for (const [id, title] of [["username", "Fill username"], ["password", "Fill password"], ["code", "Fill one-time code"],
      ["alias", "Create email alias"], ["toggle", "Show or hide password"], ["map", "Remember this field as…"]]) {
      chrome.contextMenus.create({ ...editable, id, title });
    }
    for (const [key, title] of Object.entries({ username: "Username", password: "Password", code: "One-time code",
      email: "Email", firstName: "First name", lastName: "Last name", fullName: "Full name", address1: "Address", phone: "Phone",
      number: "Card number", expiry: "Card expiry", clear: "Forget this field" })) {
      chrome.contextMenus.create({ ...editable, parentId: "map", id: "map:" + key, title });
    }
  });
}
chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (!tab?.url || origin(info.frameUrl || tab.url) !== origin(tab.url)) return;
  try {
    const disabled = await preference(parse(tab.url).host) === "never";
    await chrome.tabs.sendMessage(tab.id, { type: "fieldAction", action: info.menuItemId, disabled, origin: origin(tab.url) }, { frameId: info.frameId ?? 0 });
  } catch { /* The document was replaced or does not allow extensions. */ }
});

// Keep only opaque undo handles in browser session storage. Earlier versions
// live in the unlocked desktop session and are checked against server revisions.
async function changeItems(m, url) {
  const state = await ask({ cmd: "status", url });
  if (state.state !== "ready" || state.account !== m.account) return { error: "Reopen the current account." };
  const key = "undo:" + state.account;
  const undo = m.cmd === "undo_changes";
  const handles = undo ? (await chrome.storage.session.get(key))[key] ?? [] : [];
  if (undo && !handles.length) return { error: "Nothing to undo." };
  if (m.cmd === "batch" && m.items.length > 100) return { error: "Select up to 100 items per batch." };
  const operations = undo ? handles.map((h) => ({ cmd: "undo", ...h })) :
    m.cmd === "batch" ? m.items.map((item) => ({ cmd: m.field === "trash" ? "trash" : "organize", item, field: m.field, name: m.name })) :
    m.cmd === "combine" ? [{ cmd: "merge", item: m.item, name: m.other, items: m.revisions }, { cmd: "trash", item: m.other, field: "merged", query: m.revisions[1] }] : [m];
  let done = 0, last;
  for (const op of operations) {
    last = await ask({ ...op, url, account: m.account, by_hand: true });
    if (last.state !== "ready" || last.error || !last.saved) {
      const reason = last.error || "Unlock or update the desktop app.";
      return { error: done ? `${done} changes saved. ${reason}` : reason };
    }
    done++;
    if (undo) handles.shift();
    else if (last.undo) handles.unshift({ item: op.item, name: last.undo });
    await chrome.storage.session.set({ [key]: handles });
  }
  return { ...last, done };
}

// ---- pages ----

// Pages that are open during an update keep the old script, which is cut off
// from then on, so give them the new one. Firefox does this by itself.
chrome.runtime.onInstalled.addListener(async () => {
  installFieldMenus();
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

  if (m.type === "field_settings") {
    const disabled = await preference(host) === "never";
    return { disabled, aliases: !!await localValue("aliasConfig"), mappings: await localValue(mapKey(url)) || {}, inline: await localValue("inline") !== false };
  }
  if (m.type === "map_field") {
    const key = mapKey(url);
    const mapping = await localValue(key) || {};
    if (m.role === "clear") delete mapping[m.key];
    else mapping[m.key] = m.role;
    await chrome.storage.local.set({ [key]: mapping });
    return mapping;
  }
  const controlled = ["drop", "alias", "page", "menu", "pick", "cards", "pick_card", "identities", "pick_identity", "recent", "recover", "generate"];
  const mode = controlled.includes(m.type) ? await preference(host) : "default";
  if (mode === "never" && m.type !== "page") return { ...blocked, disabled: true };

  if (m.type === "drop") {
    const drag = drags.get(m.token);
    drags.delete(m.token);
    if (!drag || drag.tab !== tab.id || drag.origin !== origin(url) || Date.now() > drag.until || drag.field !== m.field) return null;
    return onPage({ type: "pick", item: drag.item, kinds: [drag.field], boxes: [] }, sender);
  }
  if (m.type === "alias") {
    if (parse(url).protocol !== "https:") return null;
    const cfg = await localValue("aliasConfig");
    if (!cfg) return { error: "Configure email aliases in Cryptarch settings." };
    if ((await ask({ cmd: "status", url })).state !== "ready") return { error: "Unlock Cryptarch first." };
    const tag = crypto.randomUUID().replaceAll("-", "").slice(0, 12);
    const [local, domain] = cfg.address.split("@");
    return { address: cfg.kind === "catch" ? tag + "@" + local : local + "+" + tag + "@" + domain };
  }
  if (m.type === "page") {
    // Which login boxes does the page have? Answer with values to fill, or null.
    const { auto, picks } = await settings();
    const { logins = [], theme: shade } = await ask({ cmd: "logins", url });
    if (shade) chrome.storage.local.set({ theme: shade });
    chrome.action.setBadgeBackgroundColor({ color: "#1B1E25" });
    chrome.action.setBadgeTextColor({ color: "#FFFFFF" });
    chrome.action.setBadgeText({ tabId: tab.id, text: logins.length ? String(logins.length) : "" }).catch(() => {});
    if (!automatic(mode, auto) || !logins.length) return null;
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
  if (m.type === "recent" || m.type === "recover") {
    if (parse(url).protocol !== "https:") return null;
    const recover = m.type === "recover";
    const r = await ask({ cmd: recover ? "recover_here" : "recent_here", url, item: String(m.item ?? ""), by_hand: recover });
    return recover ? { password: r.password, error: r.error } : { recent: r.recent, when: r.when };
  }
  if (["cards", "pick_card", "identities", "pick_identity"].includes(m.type)) {
    const kind = m.type === "cards" || m.type === "pick_card" ? "card" : "identity";
    if (parse(url).protocol !== "https:") return null;
    if (!m.type.startsWith("pick_")) {
      const r = await ask({ cmd: "search", shelf: kind, url });
      return { state: r.state, theme: r.theme, rows: (r.rows ?? []).map(({ id, name, line }) => ({ id, name, line })) };
    }
    const r = await ask({ cmd: "fill_" + kind, item: String(m.item), url, by_hand: true });
    if (r.state !== "ready" || !r[kind]) return { error: r.error };
    return { [kind]: Object.fromEntries(r[kind]) };
  }
  if (m.type === "menu") {
    // Only logins saved for this site, narrowed by what the user has typed.
    const r = await ask({ cmd: "search", shelf: "site", query: String(m.query ?? "").slice(0, 200), url });
    const logins = (r.rows ?? []).map((x) => ({
      id: x.id, name: x.name, name_at: x.name_at, protected: x.protected, line_at: x.label ? [] : x.line_at,
      line: x.label ? `${x.label}: ${x.line}` : x.line,
    }));
    const last = (await settings()).picks[host];
    logins.sort((a, b) => Number(b.id === last) - Number(a.id === last));
    return { state: r.state, logins, similar: r.similar, theme: r.theme };
  }
  if (m.type === "pick") {
    const f = await ask({ cmd: "fill", url, item: String(m.item), fields: m.kinds, boxes: m.boxes, by_hand: true });
    if (f.error || f.state !== "ready") return { error: f.error ?? "Cryptarch is locked." };
    await remember(host, m.item);
    return values(f);
  }
  if (m.type === "theme") return theme();
  if (m.type === "generate") {
    const r = await ask({ cmd: "generate_here", url, recipe: await localValue(recipeKey(url)), by_hand: true });
    if (r.password) return { password: r.password };
    if (r.state === "locked") return { error: "Unlock Cryptarch, then try again." };
    if (r.state === "unpaired") return { error: "Pair the extension with Cryptarch first." };
    return { error: "Open the Cryptarch app and try again." };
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
    if (r.found === "known" && r.item) await remember(host, r.item);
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
    if (r.saved) { await remember(host, r.saved); return { ok: true }; }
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

const PASS = new Set(["start", "unlock", "switch", "search", "icons", "shelves", "item", "copy", "edit", "add_folder", "trash", "restore", "generate", "copy_generated", "made", "copy_made", "clear_made", "shares", "share", "share_now", "change_share", "unshare", "share_file", "leaks", "sync", "lock", "show", "show_item", "pair"]);

// Raise this, here and in popup.js, whenever the two have to match.
const BUILD = 8;

// Only the extension popup can request a review or approve a payment provider.
// Inline menus retain the same-origin rule, including for logins and identities.
async function reviewForms(tab) {
  try {
    const scans = await chrome.scripting.executeScript({
      target: { tabId: tab.id, allFrames: true },
      func: () => globalThis.__cryptarchInspect?.() ?? null,
    });
    const frames = scans.filter((s) => s.result).map(({ frameId, result }) => ({ frameId, ...result }));
    const top = frames.find((f) => f.frameId === 0);
    if (!top || top.origin !== origin(tab.url)) return { error: "Refresh the page to enable field detection." };
    const disabled = await preference(parse(tab.url).host) === "never";
    for (const frame of frames) {
      if (disabled || (frame.keys.length && await preference(parse(frame.origin)?.host) === "never")) {
        frame.keys = [];
        frame.disabled = true;
      }
    }
    const secure = top.origin.startsWith("https://");
    const cards = secure && frames.some((f) => f.keys.length) ? await ask({ cmd: "search", shelf: "card", url: tab.url }) : null;
    return { tabId: tab.id, site: top.origin, frames, secure, cards: (cards?.rows ?? []).map(({ id, name, line }) => ({ id, name, line })) };
  } catch {
    return { error: "The browser blocked access to this page. Try a regular web page or check extension permissions." };
  }
}

async function approvePayment(tab, m) {
  if (tab.id !== m.tabId || origin(tab.url) !== m.site || !m.site.startsWith("https://") || !m.provider.startsWith("https://")) {
    return { error: "The page changed or isn't secure. Scan again." };
  }
  if (await preference(parse(tab.url).host) === "never" || await preference(parse(m.provider).host) === "never") return blocked;
  const r = await ask({ cmd: "fill_card", item: m.item, url: m.provider, by_hand: true });
  if (!r.card) return { error: r.error || "Unlock or update Cryptarch and scan again." };
  const card = Object.fromEntries(r.card);
  let filled = 0, total = 0;
  for (const { frameId, token, keys } of m.frames) {
    const requested = new Set(keys);
    if (requested.has("expiry")) {
      requested.add("expMonth");
      requested.add("expYear");
    }
    const subset = Object.fromEntries(Object.entries(card).filter(([key]) => requested.has(key)));
    total += keys.length;
    try {
      filled += Number(await chrome.tabs.sendMessage(tab.id, {
        type: "reviewedCard", token, origin: m.provider, card: subset,
      }, { frameId })) || 0;
    } catch {
      // A hosted field can be replaced while its siblings are being filled.
    }
  }
  return { filled, total };
}

async function onPopup(m) {
  if (m.cmd === "build") return BUILD;
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const url = tab?.url ?? "";
  if (m.cmd === "drag") {
    if (!["username", "password"].includes(m.field) || !url.startsWith("https://")) return null;
    drags.clear();
    drags.set(m.token, { tab: tab.id, origin: origin(url), item: m.item, field: m.field, until: Date.now() + 15000 });
    return { ok: true };
  }
  if (["batch", "combine", "edit", "trash", "undo_changes"].includes(m.cmd)) return changeItems(m, url);
  if (m.cmd === "inspect") return reviewForms(tab);
  if (m.cmd === "approve_payment") return approvePayment(tab, m);
  if (PASS.has(m.cmd)) return ask({ ...m, url, by_hand: true });
  if (m.cmd === "status") {
    const { auto, never } = await settings();
    const host = /^https?:/.test(url) ? parse(url).host : "";
    const s = await ask({ cmd: "status", url });
    if (s.theme) await chrome.storage.local.set({ theme: s.theme });
    const mode = await preference(host);
    return { ...s, origin: origin(url), auto, mode, automatic: automatic(mode, auto), host, never: never.includes(host) };
  }
  if (m.cmd === "site_mode") {
    if (!m.host || m.host !== parse(url)?.host || !["always", "ask", "never", "default"].includes(m.mode)) return { error: "The site changed." };
    const key = siteKey(m.host);
    if (m.mode === "default") await chrome.storage.local.remove(key);
    else await chrome.storage.local.set({ [key]: m.mode });
    return { ok: true };
  }
  if (m.cmd === "auto") return chrome.storage.local.set({ auto: !!m.on });
  if (m.cmd === "exclude_site") {
    const host = parse(url)?.host;
    if (!host || m.host !== host) return { error: "The page changed." };
    const { never } = await settings();
    await chrome.storage.local.set({ never: [...new Set([...never, host])] });
    return { ok: true };
  }
  if (m.cmd === "allow_saving") {
    const { never } = await settings();
    return chrome.storage.local.set({ never: never.filter((h) => h !== (m.host ?? parse(url)?.host)) });
  }
  if (m.cmd === "fill") {
    if (await preference(parse(url)?.host) === "never") return blocked;
    if (m.anyway && (m.anyway.url !== url || m.anyway.tab !== tab.id || m.anyway.item !== m.item)) return { error: "The page changed. Try again." };
    let want;
    try {
      want = await toTab(tab.id, { type: "scan" });
    } catch {
      return { error: "The browser doesn't allow filling on this page." };
    }
    if (!want?.kinds?.length) return { error: "There's no login form on this page." };
    const f = await ask({ cmd: "fill", url, item: m.item, fields: want.kinds, boxes: want.boxes, by_hand: true, anyway: !!m.anyway });
    if (f.error || f.state !== "ready") return { error: f.error ?? "Cryptarch is locked.", elsewhere: f.elsewhere, similar: f.similar, confirm: { tab: tab.id, url, item: m.item } };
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
