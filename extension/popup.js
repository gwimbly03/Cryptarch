const $ = (id) => document.getElementById(id);
const send = (cmd, more) => chrome.runtime.sendMessage({ cmd, ...more });
const main = $("main");

// Everything from the vault goes in as text, never as HTML.
function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "on") for (const [n, f] of Object.entries(v)) e.addEventListener(n, f);
    else if (k.startsWith("aria-") || k === "for") e.setAttribute(k, v);
    else e[k] = v;
  }
  e.append(...kids.filter((k) => k !== null && k !== undefined && k !== false));
  return e;
}
const button = (text, click, className = "") => el("button", { type: "button", className, on: { click } }, text);

// Line icons on a 24 by 24 grid, in the style of the app's own.
const ICONS = {
  search: "M10.5 4a6.5 6.5 0 1 0 0 13a6.5 6.5 0 1 0 0-13M15.3 15.3L20 20",
  plus: "M12 5v14M5 12h14",
  back: "M14.5 5.5L8 12l6.5 6.5",
  chevron: "M9 5l7 7l-7 7",
  copy: "M10.5 9h8A1.5 1.5 0 0 1 20 10.5v8a1.5 1.5 0 0 1-1.5 1.5h-8A1.5 1.5 0 0 1 9 18.500v-8A1.5 1.5 0 0 1 10.5 9M15 9V5.500A1.5 1.5 0 0 0 13.5 4h-8A1.5 1.5 0 0 0 4 5.500v8A1.5 1.5 0 0 0 5.5 15H9",
  check: "M5 12.500l4.5 4.500L19 7.5",
  eye: "M2.5 12C5 7.5 8.3 5.5 12 5.500s7 2 9.5 6.500c-2.5 4.5-5.8 6.5-9.5 6.500S5 16.5 2.5 12M12 9.200a2.8 2.8 0 1 0 0 5.600a2.8 2.8 0 1 0 0-5.6",
  hide: "M2.5 12C5 7.5 8.3 5.5 12 5.500s7 2 9.5 6.500c-2.5 4.5-5.8 6.5-9.5 6.500S5 16.5 2.5 12M12 9.200a2.8 2.8 0 1 0 0 5.600a2.8 2.8 0 1 0 0-5.600M5 19.500L19 4.5",
  open: "M13.5 4.500h6v6M19.5 4.500L11 13M18 14v4a1.5 1.5 0 0 1-1.5 1.500H6A1.5 1.5 0 0 1 4.5 18V7.500A1.5 1.5 0 0 1 6 6h4",
  star: "M12 4l2.450 5.100l5.550.7l-4.1 3.850l1.050 5.500L12 16.450L7.050 19.150l1.050-5.500L4 9.800l5.550-.7z",
  pencil: "M4.5 19.500l1-4L16 5a1.8 1.8 0 0 1 2.6 0l.4.4a1.8 1.8 0 0 1 0 2.600L8.5 18.500zM14 7l3 3",
  link: "M10 14a4 4 0 0 0 5.7 0l3-3A4 4 0 0 0 13 5.300l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.700l1-1",
  trash: "M4.5 7h15M9.5 7V4.500h5V7M6.5 7l.8 12.500h9.400L17.5 7M10.3 10.500v5.500M13.7 10.500v5.5",
  key: "M8 11.500a4 4 0 1 0 0 8a4 4 0 1 0 0-8M11 12.700L19.5 4.200M15.5 8.200l3 3M18 5.700l2 2",
  dice: "M6.5 4h11A2.5 2.5 0 0 1 20 6.500v11a2.5 2.5 0 0 1-2.5 2.500h-11A2.5 2.5 0 0 1 4 17.500v-11A2.5 2.5 0 0 1 6.5 4M8.7 8.700v.01M15.3 8.700v.01M12 12v.01M8.7 15.300v.01M15.3 15.300v.01",
  sync: "M19.5 11A7.7 7.7 0 0 0 5.8 7.500L4.5 9M4.5 4.500V9H9M4.5 13a7.7 7.7 0 0 0 13.7 3.500l1.3-1.500M19.5 19.500V15H15",
  more: "M5.5 12v.01M12 12v.01M18.5 12v.01",
  lock: "M6.5 11h11A1.5 1.5 0 0 1 19 12.500v6a1.5 1.5 0 0 1-1.5 1.500h-11A1.5 1.5 0 0 1 5 18.500v-6A1.5 1.5 0 0 1 6.5 11M8 11V8a4 4 0 0 1 8 0v3",
  folder: "M4 17.500v-11A1.5 1.5 0 0 1 5.5 5H9l2 2.500h7.500A1.5 1.5 0 0 1 20 9v8.500a1.5 1.5 0 0 1-1.5 1.500h-13A1.5 1.5 0 0 1 4 17.5",
  person: "M12 4.500a3.7 3.7 0 1 0 0 7.400a3.7 3.7 0 1 0 0-7.400M5 19.500c.5-3.5 3.3-5 7-5s6.5 1.5 7 5",
  org: "M5 19.500v-14h8v14M13 10h6v9.500M3.5 19.500h17M8 9h2M8 12.500h2M8 16h2M16 13.500v.01M16 16.500v.01",
  card: "M4.5 5.5h15A1.5 1.5 0 0 1 21 7v10a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17V7a1.5 1.5 0 0 1 1.5-1.5M3 10h18M6.500 14.5h3",
  note: "M6.5 3.5h11A1.5 1.5 0 0 1 19 5v14a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 5 19V5a1.5 1.5 0 0 1 1.5-1.5M8.500 8.500h7M8.500 12h7M8.500 15.500h4",
  terminal: "M4.5 4.5h15A1.5 1.5 0 0 1 21 6v12a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 18V6a1.5 1.5 0 0 1 1.5-1.5M7 9l3 3l-3 3M12.500 15H17",
  save: "M12 4v10M7.5 10L12 14.500l4.5-4.500M5 19h14",
};
const NS = "http://www.w3.org/2000/svg";
function svg(tag, props, ...kids) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(props)) e.setAttribute(k, v);
  e.append(...kids);
  return e;
}
const icon = (name, cls) => svg("svg", { viewBox: "0 0 24 24", "aria-hidden": "true", ...(cls && { class: cls }) }, svg("path", { d: ICONS[name] }));
const tool = (name, label, click, className = "") => el("button", { type: "button", className: `icon ${className}`, title: label, "aria-label": label, on: { click } }, icon(name));
// Shows on the button itself that the copy worked.
function copied(b) {
  b.replaceChildren(icon("check"));
  b.classList.add("done");
  toast("Copied");
  setTimeout(() => { b.replaceChildren(icon("copy")); b.classList.remove("done"); }, 1400);
}
const copier = (work, label = "Copy") => tool("copy", label, async (e) => {
  const b = e.currentTarget;
  if (await work()) copied(b);
});
// The app's mark: two broken rings around a keyhole.
const emblem = () => svg("svg", { viewBox: "0 0 64 64", class: "mark", "aria-hidden": "true" },
  svg("g", { class: "outer" }, svg("circle", { cx: 32, cy: 32, r: 28, pathLength: 360, "stroke-dasharray": "96 24", transform: "rotate(-78 32 32)", stroke: "var(--text)", "stroke-width": 6.4 })),
  svg("g", { class: "inner" }, svg("circle", { cx: 32, cy: 32, r: 19, pathLength: 360, "stroke-dasharray": "140 40", transform: "rotate(-20 32 32)", stroke: "var(--bar)", "stroke-width": 4.2 })),
  svg("path", { d: "M32 23a5.8 5.8 0 0 1 2.4 11L36.8 42.200h-9.600L29.6 34A5.8 5.8 0 0 1 32 23", fill: "var(--spark)", stroke: "none" }));

let toastTimer;
function toast(text) {
  $("toast").textContent = text;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($("toast").textContent = ""), 2200 + text.length * 45);
}
// Run a command and report problems. Returns null if it failed.
async function run(cmd, more) {
  const r = await send(cmd, { account: status.account, ...more });
  if (!r || r.error) {
    toast(r?.error ?? "That didn't work. Try again.");
    return null;
  }
  return r;
}

// ---- shared pieces ----

const TILES = [["#4a3416", "#ffc578"], ["#1c4034", "#8fe3bc"], ["#1d3a5c", "#9ccbff"], ["#522a31", "#ffb0b4"], ["#3a3160", "#cdbdff"], ["#3f401b", "#e3e08a"], ["#17434c", "#8fe2ee"]];
// Website icons by site; false when a site has none. The app fetches them, so
// ones it is still looking up are asked for again a moment later.
const icons = new Map(), wanted = new Map();
let gathering;
async function gather() {
  for (let n = 0; n < 12 && wanted.size; n++) {
    const r = await send("icons", { items: [...wanted.values()].slice(0, 100) });
    if (!r?.icons) break;
    for (const [site, data] of Object.entries(r.icons)) {
      icons.set(site, data);
      wanted.delete(site);
      if (data) for (const t of document.querySelectorAll(".tile")) if (t.dataset.site === site) picture(t, data);
    }
    if (wanted.size && !Object.keys(r.icons).length) await new Promise((r) => setTimeout(r, 400 + n * 200));
  }
  wanted.clear();
  gathering = null;
}
function picture(t, data) {
  t.replaceChildren(el("img", { src: data, alt: "" }));
  t.classList.add("pic");
}
function tile(name, site, id) {
  let h = 5381;
  for (const b of new TextEncoder().encode(name)) h = (Math.imul(h, 33) ^ b) >>> 0;
  const t = el("span", { className: "tile" }, (name.match(/[\p{L}\p{N}]/u)?.[0] ?? "?").toUpperCase());
  const all = tiles ?? TILES;
  const [bg, fg] = all[(h >>> 3) % all.length];
  t.style.setProperty("--bg", bg);
  t.style.setProperty("--fg", fg);
  if (site) {
    t.dataset.site = site;
    if (icons.get(site)) picture(t, icons.get(site));
    else if (!icons.has(site)) {
      wanted.set(site, id);
      gathering ??= Promise.resolve().then(gather);
    }
  }
  return t;
}
function marked(text, at) {
  if (!at?.length) return [text];
  const hit = new Set(at);
  return [...text].map((c, n) => (hit.has(n) ? el("mark", {}, c) : c));
}
const colored = (text) => [...text].map((c) => (/\d/.test(c) ? el("span", { className: "d" }, c) : /[\p{L}\s]/u.test(c) ? c : el("span", { className: "s" }, c)));

// The app decides the theme. It is remembered here so the window opens in the
// right one straight away.
// It is a name, or a set of colors when the app follows the desktop's.
let tiles;
function theme(t) {
  if (t) localStorage.theme = JSON.stringify(t);
  try { t = JSON.parse(localStorage.theme); } catch { t = "dark"; }
  const own = typeof t === "object" && t ? t : {};
  const root = document.documentElement;
  root.classList.toggle("light", own.light ?? (t === "light" || (t === "system" && matchMedia("(prefers-color-scheme: light)").matches)));
  for (const k of ["base", "panel", "raised", "edge", "text", "muted", "spark", "lift", "alert", "good", "well", "symbol", "bar"]) {
    if (own[k]) root.style.setProperty(`--${k}`, own[k]); else root.style.removeProperty(`--${k}`);
  }
  root.classList.toggle("own", !!own.tiles);
  tiles = own.tiles;
}
theme();

// ---- state ----

let status = {};
let view = "start"; // list, item, edit, generator, or a message
let shelf = "";
let rows = [];
let on = 0;
let current = null;
let folders = [];
let forms = {};
// The folder opened last in the tree, where new items go.
let chosen = null;
let pairing = false;
let clock = 0;
let started = 0;
let drawn = "";

// The dock button that each view belongs to.
const HOME = { inspect: "inspectForms", generator: "gen", history: "gen", shares: "links", share: "links", shared: "links" };
function show(name, ...kids) {
  if (view === "list" && name !== "list") place = main.scrollTop;
  view = name;
  clearInterval(clock);
  document.body.dataset.view = name;
  delete document.body.dataset.form;
  $("bar").replaceChildren();
  $("foot").replaceChildren();
  for (const b of $("dock").children) {
    if (b.id === (HOME[name] ?? "vault")) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  }
  main.replaceChildren(...kids.filter(Boolean));
  main.scrollTop = 0;
}
// The bar above everything but the list: a way back, a title and actions.
function bar(back, title, ...acts) {
  $("bar").replaceChildren(tool("back", "Back", back), el("strong", {}, title), ...acts.filter(Boolean));
}
// Buttons that stay put below the page.
const foot = (...kids) => $("foot").replaceChildren(...kids.filter(Boolean));
// A form takes the whole window, so nothing half typed is left by accident.
function form(submit, ...kids) {
  return el("form", { id: "form", on: { submit: (e) => { e.preventDefault(); submit(); } } }, ...kids);
}
function submitter(text) {
  const b = el("button", { className: "go wide" }, text);
  b.setAttribute("form", "form");
  document.body.dataset.form = "";
  return b;
}
const group = (...kids) => el("div", { className: "group" }, ...kids);

async function refresh() {
  const s = await send("status");
  if (!s) return;
  const before = status;
  status = s;
  document.body.dataset.state = s.state;
  theme(s.theme);
  if (s.state === "ready") {
    // Another account in the app means another vault: start over, forms included.
    if (before.state !== "ready" || before.account !== s.account) return start();
    // Changes from other devices show up here too, but never under an open form.
    if (before.version !== s.version) {
      if (shelf === "tree") await shelves();
      if (view === "list") await list(true);
      if (view === "item") await item(current, true);
    }
    return;
  }
  $("menu").hidden = true;
  // The app is started when this window opens and needs it, and only once.
  if (s.state === "closed" && !started) {
    started = Date.now();
    send("start");
  }
  const waiting = s.state === "closed" && Date.now() - started < 8000;
  const same = JSON.stringify([s.state, s.unlock, s.account, s.accounts?.length, waiting]);
  if (same === drawn && view === "message") return;
  drawn = same;
  if (waiting) return say("Starting Cryptarch…", "It runs in the background; no window opens.");
  message();
}

const say = (lead, text, ...rest) => show("message", el("div", { className: "hello" }, emblem(), el("p", { className: "lead" }, lead), el("p", {}, text), ...rest));
function message() {
  const open = () => send("show");
  switch (status.state) {
    case "locked":
      if (status.unlock) return unlocker();
      return say("Cryptarch is locked", "Unlock the app to use your vault here. Your master password is only ever typed there.", button("Unlock in the app", open, "go wide"));
    case "closed":
      return say("Cryptarch isn't running", "The app has to be running to use your vault here.", button("Start Cryptarch", open, "go wide"));
    case "unpaired":
      if (pairing) return say("Check the Cryptarch window", "Choose Allow there if it shows this code.", el("div", { className: "pin" }, status.code));
      return say("Connect to Cryptarch", "Approve this browser once in the app. It can then search, fill in and edit your vault while the app is unlocked.", button("Connect", async () => {
        pairing = true;
        await send("pair");
        message();
      }, "go wide"));
    default:
      return say("Not set up yet", "In Cryptarch, open Settings and choose Set up under Browser extension. Then restart your browser.");
  }
}

// Which account an address belongs to matters only when two share one.
const accountName = (a) => (status.accounts.filter((x) => x.email === a.email).length > 1 ? `${a.email}, ${a.server}` : a.email);

function unlocker() {
  const all = status.accounts ?? [];
  const at = all.find((a) => a.id === status.account);
  const pass = el("input", { type: "password", autocomplete: "off", "aria-label": "Master password", placeholder: "Master password" });
  const problem = el("p", { className: "bad small" });
  problem.setAttribute("role", "alert");
  const go = el("button", { className: "go wide" }, "Unlock");
  const which = all.length > 1
    ? el("select", { "aria-label": "Account", on: { change: async (e) => { await send("switch", { item: e.target.value }); refresh(); } } },
      ...all.map((a) => el("option", { value: a.id, selected: a.id === status.account }, accountName(a) + (a.unlocked ? " (unlocked)" : ""))))
    : el("p", {}, at?.email ?? "");
  show("message", el("form", { className: "hello", on: { submit: async (e) => {
    e.preventDefault();
    if (!pass.value) return pass.focus();
    go.disabled = true;
    go.textContent = "Unlocking…";
    problem.textContent = "";
    const r = await send("unlock", { password: pass.value });
    pass.value = "";
    if (r?.state === "ready") return refresh();
    go.disabled = false;
    go.textContent = "Unlock";
    problem.textContent = r?.error ?? "That didn't work. Try again.";
    pass.focus();
  } } }, emblem(), el("p", { className: "lead" }, "Unlock Cryptarch"), which,
  el("div", { className: "with" }, pass, el("div", { className: "acts" }, peek((open) => (pass.type = open ? "text" : "password")))), problem, go,
  button("Open the app instead", () => send("show"), "plain")));
  pass.focus();
}

async function start() {
  selecting = false;
  selected.clear();
  smart = JSON.parse(localStorage[smartKey()] || "[]");
  const key = listKey();
  const saved = rememberList && (await chrome.storage.session.get(key))[key];
  $("query").value = saved?.query ?? "";
  shelf = saved?.shelf || (status.here ? "site" : "all");
  await shelves();
  if (!$("shelf").value) $("shelf").value = shelf = "all";
  place = saved?.top || 0;
  await list(!!saved);
}

async function shelves() {
  const r = await send("shelves");
  folders = r?.folders ?? [];
  forms = r?.forms ?? {};
  const options = [el("option", { value: "all" }, "All items")];
  options.push(el("option", { value: "tree" }, "Folders"));
  if (status.host) options.unshift(el("option", { value: "site" }, `This site (${status.here ?? 0})`));
  for (const s of r?.shelves ?? []) options.push(el("option", { value: s.id }, s.count ? `${s.name} (${s.count})` : s.name));
  // My folders first, then each organization with its shared ones.
  for (const org of new Set(folders.map((f) => f.org))) {
    const group = folders.filter((f) => f.org === org);
    options.push(el("optgroup", { label: org ? group[0].org_name : "My folders" },
      org && el("option", { value: `org:${org}` }, `All of ${group[0].org_name}`),
      ...group.map((f) => el("option", { value: `${org ? "shared" : "folder"}:${f.id}` }, "\u00a0\u00a0\u00a0".repeat(f.depth) + f.label))));
  }
  options.push(el("option", { value: "duplicates" }, "Duplicate logins"));
  if (smart.length) options.push(el("optgroup", { label: "Smart folders" },
    ...smart.map((x) => el("option", { value: x.id }, x.label))));
  $("shelf").replaceChildren(...options);
  $("shelf").value = shelf;
}

// ---- the list ----

let asked = 0;
async function list(keep) {
  const filter = smart.find((f) => f.id === shelf);
  const query = [filter?.query, $("query").value].filter(Boolean).join(" ");
  const mine = ++asked;
  if (shelf === "tree" && !query.trim()) return tree(keep, mine);
  // Typing searches the whole vault, not only this site.
  const r = await send("search", { query, shelf: query.trim() && (shelf === "site" || shelf === "tree") ? "all" : filter?.base ?? shelf });
  if (r?.state !== "ready") return;
  // Below this site's logins comes everything else, so there is no dead end.
  const here = shelf === "site" && !query.trim();
  const rest = here ? await send("search", { query: "", shelf: "all" }) : null;
  if (here) {
    const preferred = (await chrome.storage.local.get("picks")).picks?.[status.host];
    if (preferred) r.rows.sort((a, b) => Number(b.id === preferred) - Number(a.id === preferred));
  }
  const count = r.rows.length;
  if (rest?.rows) {
    const seen = new Set(r.rows.map((x) => x.id));
    r.rows = [...r.rows, ...rest.rows.filter((x) => !seen.has(x.id))];
    r.total = rest.total;
  }
  if (mine !== asked) return;
  const was = keep ? rows[on]?.id : null;
  rows = r.rows;
  on = Math.max(0, rows.findIndex((x) => x.id === was));
  const kids = rows.map(row);
  if (here) {
    if (kids.length > count) kids.splice(count, 0, el("h2", {}, count ? "Everything else" : "All items"));
    kids.unshift(count
      ? el("h2", { className: "site", title: status.host }, status.host)
      : el("p", { className: "no-site" }, `No logins saved for ${status.host} yet.`));
  }
  if (shelf === "duplicates") {
    for (let n = rows.length - 1; n >= 0; n--) {
      const x = rows[n];
      if (x.duplicate === rows[n - 1]?.duplicate) continue;
      const pair = rows[n + 1];
      kids.splice(n, 0, el("div", { className: "checkline" }, el("strong", {}, x.duplicate),
        !selecting && pair?.duplicate === x.duplicate && button("Compare", () => comparePair(x, pair))));
    }
  }
  if (shelf === "health") kids.unshift(health(r.summary));
  if (!rows.length) kids.push(el("p", { className: "empty" }, query ? "Nothing matches, even allowing for typos." : shelf === "health" ? "No problems found." : "Nothing here yet."));
  if (r.total > rows.length) kids.push(el("p", { className: "small", style: "margin:12px 8px 0" }, `Showing ${rows.length} of ${r.total}. Type to narrow it down.`));
  land(kids, keep);
}
// Put the list on screen; coming back from an item returns to the same place.
let place = 0;
function land(kids, keep) {
  const top = view === "list" ? main.scrollTop : place;
  const back = view !== "list";
  show("list", ...kids);
  if (selecting) selectionBar();
  if (keep) main.scrollTop = top;
  keepList();
  mark();
  if (back) $("query").focus();
}
function row(x) {
  if (selecting) return el("label", { className: "row" },
    el("input", { type: "checkbox", checked: selected.has(x.id), disabled: !x.editable, on: { change: (e) => {
      if (e.target.checked && selected.size >= 100) {
        e.target.checked = false;
        return toast("Select up to 100 items per batch.");
      }
      if (e.target.checked) selected.add(x.id); else selected.delete(x.id);
      selectionBar();
    } } }), el("span", {}, el("b", {}, x.name), el("small", {}, x.editable ? x.line : "Unavailable for bulk edits")));
  return el("div", { className: "row", role: "option", on: { click: () => item(x.id) } },
    tile(x.name, x.site, x.id),
    el("span", {}, el("b", {}, ...marked(x.name, x.name_at)), el("small", {}, x.label ? `${x.label}: ` : "", ...marked(x.line, x.line_at))),
    x.login && !x.protected && copyLoginField(x, "username", "person"),
    x.login && !x.protected && copyLoginField(x, "password", "key"),
    x.here && !x.protected ? button("Fill", (e) => { e.stopPropagation(); fill(x); }, "fill") : null);
}

// Seen on the row under the pointer, for the thing people come here for most.
function copyLoginField(x, field, symbol) {
  const b = tool(symbol, `Copy ${field}`, async (e) => {
    e.stopPropagation();
    if (!(await run("copy", { item: x.id, field }))) return;
    b.replaceChildren(icon("check"));
    b.classList.add("done");
    toast(field === "username" ? "Username copied" : "Password copied");
    setTimeout(() => { b.replaceChildren(icon(symbol)); b.classList.remove("done"); }, 1400);
  });
  if (x.here) draggableField(b, x.id, field);
  return b;
}

// Folders with their items inside. Vaults start open, folders start closed,
// and a folder's items are fetched when it is opened.
const opened = new Set(JSON.parse(sessionStorage.opened ?? "[]"));
async function tree(keep, mine) {
  const inside = async (name) => (await send("search", { shelf: name }))?.rows ?? [];
  const found = [];
  const out = [];
  const branch = (key, label, depth, open, count, kind = "folder") => el("button", { className: kind === "folder" && key === chosen ? "twig chosen" : "twig", type: "button", "aria-expanded": open, style: `padding-left:${8 + depth * 16}px`, on: { click: () => {
    if (!opened.delete(key)) opened.add(key);
    chosen = kind === "folder" ? key : null;
    sessionStorage.opened = JSON.stringify([...opened]);
    list(true);
  } } }, icon("chevron", "arrow"), icon(kind), el("span", { className: "name" }, label), el("small", {}, count || ""));
  const leaves = (all, depth) => all.forEach((x) => {
    found.push(x);
    const e = row(x);
    e.style.paddingLeft = `${10 + depth * 16}px`;
    out.push(e);
  });
  for (const org of new Set([null, ...folders.map((f) => f.org)])) {
    const group = folders.filter((f) => f.org === org);
    const key = `closed:${org ?? ""}`;
    const open = !opened.has(key);
    out.push(branch(key, org ? group[0].org_name : "My vault", 0, open, 0, org ? "org" : "person"));
    out.at(-1).classList.add("root");
    if (!open) continue;
    const walk = async (n) => {
      const f = group[n];
      const isOpen = opened.has(f.id);
      out.push(branch(f.id, f.label, f.depth + 1, isOpen, f.count));
      let next = n + 1;
      while (next < group.length && group[next].depth > f.depth) {
        if (isOpen) next = await walk(next);
        else next++;
      }
      if (isOpen) leaves(await inside(`${org ? "shared" : "folder"}:${f.id}`), f.depth + 2);
      return next;
    };
    for (let n = 0; n < group.length; ) n = await walk(n);
    leaves(await inside(`loose:${org ?? ""}`), 1);
  }
  if (mine !== asked) return;
  const was = keep ? rows[on]?.id : null;
  rows = found;
  on = Math.max(0, rows.findIndex((x) => x.id === was));
  land(out, keep);
}

function mark() {
  main.querySelectorAll(".row").forEach((e, n) => e.classList.toggle("on", n === on));
}
function health(summary = {}) {
  const counts = el("div", { className: "health-counts" });
  for (const [key, title] of [["weak", "Weak"], ["reused", "Reused"], ["leaked", "Leaked"], ["expiring", "Expiring"], ["expired", "Expired"]]) {
    const n = summary?.[key];
    counts.append(el("div", {}, el("strong", { className: n ? "attention" : "" }, n ?? "–"), el("small", {}, title)));
  }
  return el("section", { className: "inspection" }, counts,
    el("p", { className: "small" }, "Expiring within 30 days. Cards use their expiry month. Other items use an Expires field in YYYY-MM-DD format."),
    el("p", { className: "small" }, (summary?.unchecked ? `${summary.unchecked} logins still need a leak check. ` : "") +
      "A leak check sends only the first five characters of each password hash to Have I Been Pwned."),
    button("Check for leaks", async (e) => {
      const b = e.currentTarget;
      b.textContent = "Checking…";
      b.disabled = true;
      await run("leaks");
      setTimeout(() => { b.disabled = false; b.textContent = "Check again"; }, 4000);
    }, "wide"));
}

async function fill(x, anyway) {
  const r = await send("fill", { item: x.id, anyway });
  if (r?.ok) return window.close();
  if (r?.elsewhere) {
    show("confirm", el("p", { className: "lead", style: "font-size:16px" }, `${x.name} isn't saved for ${status.host}`),
      el("p", {}, "Fake sites often look like the real one. Check the address before you go on."));
    if (r.similar) {
      main.prepend(el("div", { className: "lookalike", role: "alert" },
        el("strong", {}, "Possible lookalike domain"),
        el("p", {}, `Saved domain: ${r.similar}`),
        el("p", {}, `Current host: ${new URL(r.confirm.url).host}`)));
    }
    bar(() => item(x.id), "Different site");
    return foot(button("Fill in anyway", () => fill(x, r.confirm), "bad wide"), button("Go back", () => item(x.id), "go wide"));
  }
  toast(r?.error ?? "That didn't work. Try again.");
}

// ---- one item ----

// An eye that calls back with whether to show the secret.
function peek(change) {
  let open = false;
  const b = tool("eye", "Show", () => {
    open = !open;
    b.replaceChildren(icon(open ? "hide" : "eye"));
    b.title = open ? "Hide" : "Show";
    b.setAttribute("aria-label", b.title);
    change(open);
  });
  return b;
}

// Links made while this window is open, by item.
const links = new Map();
async function item(id, quiet) {
  if (view === "list") place = main.scrollTop;
  const r = await send("item", { item: id });
  if (!r || r.state !== "ready") return;
  if (r.error && !r.protected) {
    if (!quiet) toast(r.error);
    return list();
  }
  current = r.id = id;
  const back = () => list(true);
  const head = el("div", { className: "head" }, tile(r.name, r.site, id), el("div", {}, el("h1", {}, r.name),
    el("small", {}, [r.kind, folders.filter((f) => f.id === r.folder || r.collections?.includes(f.id)).map((f) => (f.org ? `${f.org_name}: ${f.name}` : f.name)).join(", ")].filter(Boolean).join(" in "))));
  if (r.protected) {
    show("item", head, el("p", {}, "This item asks for your master password, so it only opens in the app."), button("Open in Cryptarch", () => send("show_item", { item: id }), "go wide"));
    return bar(back, "");
  }
  const copy = (field, label) => copier(() => run("copy", { item: id, field }), `Copy ${label.toLowerCase()}`);
  const line = (label, value, field, hidden, problem, ...extra) => {
    if (!value) return null;
    const out = el("output", { className: hidden ? "mono" : "" }, hidden ? "••••••••••••" : value);
    if (r.login && r.here && ["username", "password"].includes(field)) draggableField(out, id, field);
    const eye = hidden && peek((now) => out.replaceChildren(...(now ? colored(value) : ["••••••••••••"])));
    return el("div", { className: "field" }, el("div", {}, el("small", {}, label), out, problem && el("small", { className: "bad" }, problem)), ...extra, eye, field !== null && copy(field, label));
  };
  let code = null;
  if (r.code) {
    const out = el("output", { className: "otp mono" });
    const left = el("span", { className: "left" });
    const bar = el("i");
    const ms = r.code.period * 1000;
    // Counted from the clock, so it never drifts, and the next code is already
    // here, so the change is instant.
    let { code: now, next } = r.code;
    let ends = (Math.floor(Date.now() / ms) + 1) * ms;
    const draw = () => {
      const half = Math.floor(now.length / 2);
      out.textContent = `${now.slice(0, half)} ${now.slice(half)}`;
      const age = ms - (ends - Date.now());
      bar.style.animation = "none";
      void bar.offsetWidth;
      bar.style.animation = `run ${ms}ms linear ${-age}ms forwards, heat ${ms}ms linear ${-age}ms forwards`;
    };
    code = el("div", { className: "field code" }, el("div", {}, el("small", {}, "One-time code"), out), left, copy("code", "code"), el("div", { className: "track" }, bar));
    code.tick = () => {
      if (Date.now() >= ends) {
        now = next;
        ends += ms;
        draw();
        send("item", { item: id }).then((n) => {
          if (n?.code) ({ code: now, next } = n.code);
        });
      }
      const s = Math.ceil((ends - Date.now()) / 1000);
      left.textContent = `${s}s`;
      left.classList.toggle("soon", s <= 5);
    };
    draw();
    code.tick();
  }
  const acts = r.trashed ? [] : [
    r.can_edit && tool("star", r.favorite ? "Remove from favorites" : "Add to favorites", async () => {
      if (await run("edit", { item: id, draft: draftOf({ ...r, favorite: !r.favorite }) })) item(id, true);
    }, r.favorite ? "lit" : ""),
    r.login && r.password && tool("link", "Share with options", () => share({ id, name: r.name })),
    r.can_edit && tool("pencil", "Edit", () => edit(r)),
    r.can_edit && tool("trash", "Delete", () => foot(el("p", {}, "Move this to the trash?"), button("Keep", () => foot()), button("Delete", async () => {
      if (await run("trash", { item: id })) {
        toast("Moved to trash");
        list(true);
      }
    }, "bad"))),
  ];
  // One click: a link to this login that works for a day, already copied. The
  // icon at the top is for choosing how long and who.
  const linked = el("div");
  const drawLink = () => {
    const link = links.get(id);
    if (!link) return;
    linked.replaceChildren(group(el("div", { className: "field" }, el("div", {}, el("small", {}, "Share link, works for 1 day"), el("output", {}, link)),
      copier(async () => { await navigator.clipboard.writeText(link); return true; }, "Copy link"))),
      el("p", { className: "small", style: "margin:0 2px 12px" }, "Anyone with this link sees the username, password and website. Stop it any time under Links."));
  };
  drawLink();
  const quick = button("Share link", async () => {
    quick.disabled = true;
    quick.textContent = "Making link…";
    const r = await run("share", { item: id, share: { password_only: false, name: "", hours: 24, opens: 0, access: "anyone" } });
    quick.disabled = false;
    quick.textContent = "Share link";
    if (!r?.link) return;
    links.set(id, r.link);
    drawLink();
    linked.scrollIntoView({ block: "nearest" });
    // The browser may refuse when making the link took long; the button is there then.
    await navigator.clipboard.writeText(r.link).then(() => toast("Link copied"), () => toast("Link ready to copy"));
  });
  const web = (u) => (/^https?:\/\//.test(u) ? u : u.includes("://") ? null : `https://${u}`);
  const top = main.scrollTop;
  const site = !r.trashed && r.login && status.host;
  show("item", head,
    r.trashed && button("Restore", async () => (await run("restore", { item: id })) && list(true), "go wide"),
    site && button(r.here ? "Fill in on this page" : `Fill in on ${status.host}`, () => fill({ id, name: r.name }), r.here ? "go wide" : "wide"),
    (site || r.trashed) && el("div", { style: "height:12px" }),
    r.problem && el("p", { className: "bad" }, r.problem),
    group(line("Username", r.username, "username"), line("Password", r.password, "password", true, r.health), code),
    group(...r.uris.map((u) => line("Website", u, null, false, null, web(u) && tool("open", "Open website", () => chrome.tabs.create({ url: web(u) }))))),
    group(...(r.passkeys ?? []).map((k) => line("Passkey", `${k.user || "Account"} on ${k.site}${k.created ? `, saved ${when(k.created)}` : ""}`, null, false)),
      ...r.fields.map((f, n) => line(f.label, f.value, String(n), f.hidden))),
    group(...(r.files ?? []).map((f) => line(`File, ${f.size}`, f.name || "Name can't be read", null, false, null, tool("open", "Open the app to save this file", () => send("show_item", { item: id }))))),
    group(line("Notes", r.notes, "notes")),
    linked,
    r.login && r.password && el("div", { className: "after" },
      !r.trashed && quick,
      button(r.history.length ? `Revisions (${r.history.length})` : "Revisions", () => revisions(r)),
      el("small", {}, r.password_changed ? `Password changed ${when(r.password_changed)}` : r.changed ? `Last changed ${when(r.changed)}` : "")));
  bar(back, "", ...acts);
  if (quiet) main.scrollTop = top;
  if (code) clock = setInterval(code.tick, 100);
}

// ---- earlier passwords ----

const when = (d) => (d ? new Date(d).toLocaleDateString(undefined, { dateStyle: "medium" }) : "unknown date");

function revisions(r) {
  const one = (label, password, field, extra) => {
    const out = el("output", { className: "mono" }, "••••••••••••");
    return el("div", { className: "field" }, el("div", {}, el("small", {}, label), out), extra,
      peek((open) => out.replaceChildren(...(open ? colored(password) : ["••••••••••••"]))),
      copier(() => run("copy", { item: r.id, field })));
  };
  const restore = (h) => {
    let sure = false;
    return button("Restore", async (e) => {
      if (!sure) {
        sure = true;
        e.target.textContent = "Use this one?";
        return;
      }
      e.target.disabled = true;
      if (await run("edit", { item: r.id, draft: draftOf({ ...r, password: h.password }) })) {
        toast("Restored");
        item(r.id);
      }
    });
  };
  const since = r.history[0]?.date ?? r.password_changed ?? r.created;
  show("revisions", el("p", { style: "margin-left:2px" }, r.name),
    group(one(`Current, since ${when(since)}`, r.password, "password")),
    group(...r.history.map((h, n) => one(`Replaced ${when(h.date)}`, h.password, `old:${n}`, r.can_edit && !r.trashed && restore(h)))),
    el("p", { className: "small", style: "margin-left:2px" }, r.history.length
      ? "Bitwarden keeps the last 5 passwords. Restoring one only changes it here, not on the website."
      : "No earlier passwords yet. They appear here once the password is changed."));
  bar(() => item(r.id), "Password revisions");
}

// ---- adding and editing ----

const draftOf = (r) => ({ name: r.name, username: r.username, password: r.password, totp: r.totp, uris: r.uris, notes: r.notes, folder: r.folder, favorite: r.favorite });

// Custom fields, such as an account ID.
function customEditor(start, login) {
  const rows = [];
  const wrap = el("div");
  const holder = el("div");
  const add = (c) => {
    const name = el("input", { value: c.name, placeholder: "Name", "aria-label": "Field name", autocomplete: "off", style: "width:38%" });
    const value = el("input", { value: c.value, placeholder: "Value", "aria-label": "Field value", autocomplete: "off", type: c.hidden ? "password" : "text", style: "flex:1;min-width:0;width:0" });
    const row = { get: () => ({ name: name.value, value: value.value, hidden: c.hidden, index: c.index ?? null }) };
    const line = el("div", { className: "acts", style: "flex-wrap:nowrap;margin:0 0 6px" }, name, value, tool("trash", "Remove this field", () => {
      rows.splice(rows.indexOf(row), 1);
      line.remove();
    }));
    rows.push(row);
    holder.append(line);
    return name.value ? value : name;
  };
  start.forEach(add);
  wrap.append(el("label", {}, "More fields"), holder, el("div", { className: "acts", style: "margin:0" }, ...[
    login && button("Add account ID", () => add({ name: "Account ID", value: "" }).focus()), button("Add field", () => add({ name: "", value: "" }).focus())].filter(Boolean)));
  return [wrap, () => rows.map((x) => x.get())];
}

const TYPES = [["login", "key", "Login"], ["card", "card", "Card"], ["identity", "person", "Identity"], ["note", "note", "Secure note"], ["ssh", "terminal", "SSH key"]];
const typeOf = (r) => TYPES.find((t) => t[2] === r.kind)?.[0] ?? "other";

// The folder on screen, if one is.
function here() {
  const id = shelf === "tree" ? chosen : /^(folder|shared):/.test(shelf) ? shelf.slice(7) : null;
  return folders.find((f) => f.id === id);
}

function addMenu() {
  const at = here();
  const entry = (name, text, act) => el("button", { type: "button", on: { click: () => { toMenu(null); act(); } } }, icon(name), text);
  toMenu($("new"),
    at && el("p", { className: "small" }, `Add to ${at.label}`),
    ...TYPES.map(([type, name, text]) => entry(name, text, () => edit(null, type))),
    el("hr"), entry("folder", "Folder", addFolder));
}

function addFolder() {
  const mine = folders.filter((f) => !f.org);
  const name = el("input", { id: "n-name", autocomplete: "off" });
  const parent = el("select", { id: "n-in" }, el("option", { value: "" }, "My vault"), ...mine.map((f) => el("option", { value: f.name }, f.name)));
  const at = here();
  parent.value = at && !at.org ? at.name : "";
  const back = () => list(true);
  show("edit", form(async () => {
    add.disabled = true;
    const r = await run("add_folder", { name: `${parent.value ? `${parent.value}/` : ""}${name.value}` });
    add.disabled = false;
    if (!r) return;
    toast("Folder added");
    await shelves();
    // Show it in the tree, with the folders around it open.
    const made = folders.find((f) => f.id === r.saved);
    for (const f of folders) if (!f.org && made?.name.startsWith(`${f.name}/`)) opened.add(f.id);
    opened.delete("closed:");
    chosen = r.saved;
    $("shelf").value = shelf = "tree";
    $("query").value = "";
    list();
  }, el("div", {}, el("label", { for: "n-name" }, "Name"), name), el("div", {}, el("label", { for: "n-in" }, "Inside"), parent)));
  bar(back, "New folder");
  const add = submitter("Add folder");
  foot(button("Cancel", back, "wide"), add);
  name.focus();
}

async function edit(r, type) {
  const fresh = !r;
  type ??= typeOf(r);
  const at = fresh && here();
  if (at && !at.writable) toast(`You can't add to ${at.label}, so this goes in your own vault.`);
  if (fresh) {
    const g = type === "login" && await run("generate");
    r = { login: type === "login", name: "", username: "", password: g?.password ?? "", totp: "", uris: status.host && g ? [`https://${status.host}`] : [], notes: "", folder: null, favorite: false };
  }
  const box = (label, tag, props) => {
    const id = `f-${label.replace(/\W/g, "")}`;
    const e = el(tag, { id, autocomplete: "off", spellcheck: false, ...props });
    return [e, el("div", {}, el("label", { for: id }, label), e)];
  };
  const [name, nameBox] = box("Name", "input", { value: r.name });
  const [user, userBox] = box("Username", "input", { value: r.username });
  const [pass, passBox] = box("Password", "input", { value: r.password, type: "password", className: "mono" });
  const uris = el("div");
  const addWebsite = (value = "") => {
    const field = el("input", { value, placeholder: "https://example.com", inputMode: "url", autocomplete: "off", spellcheck: false, ariaLabel: "Website", style: "min-width:0;flex:1" });
    const row = el("div", { className: "acts", style: "flex-wrap:nowrap;margin-bottom:6px" }, field, tool("trash", "Remove website", () => {
      const next = row.nextElementSibling ?? row.previousElementSibling;
      row.remove();
      (next?.querySelector("input") ?? addWebsite()).focus();
    }));
    uris.append(row);
    return field;
  };
  (r.uris.length ? r.uris : [""]).forEach(addWebsite);
  const urisBox = el("div", {}, el("label", {}, "Websites"), uris, button("Add website", () => addWebsite().focus()));
  const [totp, totpBox] = box("One-time code secret", "input", { value: r.totp, type: "password" });
  const [notes, notesBox] = box("Notes", "textarea", { value: r.notes, rows: 3 });
  // Where it goes. An item can go into an organization, always in one of its
  // folders, but not out of one again. One in several folders is changed in the app.
  const home = fresh ? null : folders.find((f) => f.org && r.collections?.includes(f.id));
  const own_org = !fresh && r.collections?.length > 0;
  const fixed = own_org && !(home?.writable && r.collections.length === 1);
  const orgs = new Map(folders.filter((f) => f.org && (own_org ? f.org === home?.org : f.writable)).map((f) => [f.org, f.org_name]));
  const owner = el("select", { id: "f-owner" }, el("option", { value: "" }, "My vault"), ...[...orgs].map(([id, n]) => el("option", { value: id }, n)));
  const folder = el("select", { id: "f-folder" });
  const seen = el("p", { className: "small", style: "margin:6px 1px 0" });
  const fill = (id) => {
    const org = owner.value;
    folder.replaceChildren(...(!org ? [el("option", { value: "" }, "No folder")] : fixed ? [el("option", { value: "" }, r.collections.length > 1 ? `In ${r.collections.length} folders` : home?.name ?? "")]
        // Others will see it, so where an existing item goes is for the user to say.
        : !fresh && !home ? [el("option", { value: "" }, "Choose a folder")] : []),
      ...folders.filter((f) => (f.org ?? "") === org && (!org || f.writable)).map((f) => el("option", { value: f.id }, f.name)));
    folder.value = id ?? folder.options[0].value;
    seen.textContent = org ? `Everyone in ${orgs.get(org)} who can use this folder will see it.${!fresh && !home ? " Once saved, it can't be moved back to My vault." : ""}` : "";
    seen.hidden = !org;
  };
  owner.addEventListener("change", () => fill());
  owner.value = home ? home.org : at?.writable && at.org ? at.org : "";
  fill(home ? (fixed ? "" : home.id) : at?.writable ? at.id : r.folder);
  owner.disabled = own_org;
  folder.disabled = fixed;
  if (own_org) owner.title = "Bitwarden can't move an item out of an organization. Make a new one in My vault instead.";
  if (fixed) folder.title = "Change its shared folders in the Cryptarch app.";
  const place = el("div", {}, el("div", { className: "pairs" },
    orgs.size > 0 && el("div", {}, el("label", { for: "f-owner" }, "Vault"), owner),
    el("div", { className: orgs.size ? "" : "full" }, el("label", { for: "f-folder" }, "Folder"), folder)), seen);
  const star = el("input", { type: "checkbox", checked: r.favorite });
  const eye = (e) => peek((open) => (e.type = open ? "text" : "password"));
  const options = el("div", { hidden: true });
  const inside = (box, e, ...tools) => box.append(el("div", { className: "with" }, e, el("div", { className: "acts" }, ...tools)));
  inside(totpBox, totp, eye(totp));
  inside(passBox, pass, eye(pass), tool("dice", "Generate a password", async () => {
    options.hidden = false;
    if (!options.firstChild) options.append(await recipe((p) => (pass.value = p)));
    else pass.value = (await run("generate"))?.password ?? pass.value;
  }));
  passBox.append(options);
  const [customBox, custom] = customEditor(r.custom ?? [], type === "login");
  const login = [userBox, passBox, urisBox, totpBox];
  // A card's or identity's own fields; short ones share a line.
  const own = new Map();
  const ownBox = el("div", { className: "pairs" }, ...(forms[type] ?? []).map((f) => {
    const [e, b] = box(f.label, "input", { value: r.special?.find((x) => x[0] === f.key)?.[1] ?? "", type: f.hidden ? "password" : "text", placeholder: { expMonth: "MM", expYear: "YYYY" }[f.key] ?? "" });
    if (f.hidden) inside(b, e, eye(e));
    if (!f.half) b.className = "full";
    own.set(f.key, e);
    return b;
  }));
  const [pem, pemBox] = box("Private key", "textarea", { rows: 5, className: "mono", placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----", style: "font-size:12px" });
  pemBox.append(el("p", { className: "small", style: "margin:6px 1px 0" }, "Leave this empty and a new Ed25519 key is made when you save."));
  if (fresh && type === "ssh") own.set("privateKey", pem);
  const parts = type === "login" ? login : type === "ssh" && fresh ? [pemBox] : [ownBox];
  const cancel = () => (fresh ? list(true) : item(r.id));
  const body = form(async () => {
    if (owner.value && !folder.value && !fixed) return toast("Choose a folder first.");
    save.disabled = true;
    const draft = { kind: type, special: [...own].map(([k, e]) => [k, e.value]), shared: owner.value ? folder.value : null, name: name.value, username: user.value, password: r.login ? pass.value : "", totp: totp.value, uris: [...uris.querySelectorAll("input")].map(e => e.value.trim()).filter(Boolean), notes: notes.value, folder: own_org ? r.folder : owner.value ? null : folder.value || null, favorite: star.checked, custom: custom() };
    const done = await run("edit", { item: r.id ?? "", draft });
    save.disabled = false;
    if (done) {
      toast("Saved");
      item(done.saved);
    }
  }, nameBox, place, ...parts, customBox, notesBox,
  el("label", { className: "check", style: "margin:14px 2px 4px" }, "Favorite", star));
  show("edit", body);
  const title = TYPES.find((t) => t[0] === type)?.[2] ?? "Item";
  bar(cancel, fresh ? `New ${title === "SSH key" ? title : title.toLowerCase()}` : `Edit ${r.name}`);
  const save = submitter("Save");
  foot(button("Cancel", cancel, "wide"), save);
  name.focus();
}

// ---- sharing ----

async function shares() {
  const r = await run("shares");
  if (!r) return;
  show("shares", el("p", { style: "margin-left:2px" }, "Send text or a file to anyone. They only need the link, not an account."),
    !r.shares.length && el("p", { className: "empty", style: "padding-top:90px" }, "No links yet. To share a login, open it and choose the link icon."),
    group(...r.shares.map((x) => el("div", { className: "field" }, el("div", {}, el("small", {}, `${x.file ? "File. " : ""}${x.about}`), el("output", {}, x.name)),
      copier(async () => { await navigator.clipboard.writeText(x.link); return true; }, "Copy link"),
      tool("pencil", "Edit", async () => {
        const now = await run("share_now", { item: x.id });
        if (now?.share) share(null, now.share);
        else if (now) toast("Update the Cryptarch app to edit links.");
      }),
      button("Stop", async (e) => {
        e.target.disabled = true;
        if (await run("unshare", { item: x.id })) setTimeout(shares, 700);
      })))));
  bar(() => list(true), "Shared links");
  foot(button("Share text", () => share(null), "wide"), button("Share a file", () => send("share_file"), "go wide"));
}

// A new link for an item or for typed text, or changes to the link `old`.
function share(item, old) {
  const back = () => (item ? list(true).then(() => show_item(item.id)) : shares());
  const field = (label, e) => el("div", {}, el("label", { for: (e.id = `s-${label.replace(/\W/g, "")}`) }, label), e);
  const pick = (options) => el("select", {}, ...options.map(([v, t]) => el("option", { value: v }, t)));
  const what = pick([["all", "Username, password and website"], ["password", "Password only"]]);
  const text = el("textarea", { rows: 4, value: old?.text ?? "" });
  const name = el("input", { value: old?.name ?? item?.name ?? "", autocomplete: "off" });
  const times = [[1, "1 hour"], [24, "1 day"], [48, "2 days"], [72, "3 days"], [168, "7 days"], [336, "14 days"], [720, "30 days"]];
  const hours = pick(old ? [[0, "When it did before"], ...times.map(([h, t]) => [h, `${t} from now`])] : times);
  hours.value = old ? 0 : 24;
  const limits = [[0, "Any number of times"], [1, "Once"], [3, "3 times"], [10, "10 times"]];
  // One made elsewhere can have any limit.
  if (old && !limits.some(([n]) => n === old.opens)) limits.push([old.opens, `${old.opens} times`]);
  const opens = pick(limits);
  opens.value = old?.opens ?? 0;
  const access = pick([["anyone", "Anyone with the link"], ["password", "Anyone with the link and a password"], ["emails", "Only these email addresses"]]);
  access.value = old?.access ?? "anyone";
  const password = el("input", { type: "text", autocomplete: "off", className: "mono", placeholder: old?.access === "password" ? "Leave empty to keep the one it has" : "" });
  const emails = el("input", { placeholder: "pat@example.com, lee@example.com", autocomplete: "off", value: old?.emails ?? "" });
  const hide = el("input", { type: "checkbox", checked: old?.hide_email ?? false });
  const paused = el("input", { type: "checkbox", checked: old?.paused ?? false });
  const passwordBox = field("Password for the link", password);
  const emailBox = field("Email addresses", emails);
  const sync = () => {
    passwordBox.hidden = access.value !== "password";
    emailBox.hidden = access.value !== "emails";
  };
  access.addEventListener("change", sync);
  sync();
  const body = form(async () => {
    make.disabled = true;
    make.textContent = old ? "Saving…" : "Creating…";
    const r = await run(old ? "change_share" : "share", { item: old?.id ?? item?.id ?? "", share: {
      password_only: what.value === "password", name: name.value, text: item ? "" : text.value, hours: Number(hours.value), opens: Number(opens.value),
      access: access.value, password: password.value, emails: emails.value, hide_email: hide.checked, paused: paused.checked } });
    make.disabled = false;
    make.textContent = old ? "Save" : "Create link";
    if (old) return r?.changed && shares().then(() => toast("Link changed"));
    if (!r?.link) return;
    show("shared", el("div", { className: "big mono", style: "font-size:13px;margin:4px 0 12px" }, r.link),
      el("p", {}, access.value === "password" ? "Send the password another way, such as by phone, not in the same message."
        : access.value === "emails" ? "They'll get a code by email to confirm it's them." : "Anyone you give it to can open it in a browser."));
    bar(shares, "Your link is ready");
    foot(button("Done", shares, "wide"), button("Copy link", async () => { await navigator.clipboard.writeText(r.link); toast("Link copied"); }, "go wide"));
  }, el("p", { className: "small", style: "margin:0 0 4px 1px" }, old ? "The link stays the same, so you don't have to send it again." : "Encrypted on this computer. Only someone with the link can read it."),
  old?.file ? el("p", { style: "margin:8px 1px 0", title: "To send another file, make a new link." }, old.file) : item ? field("What to share", what) : field("Text", text), field("Name, shown to the person you send it to", name),
  field(old ? "Stops working" : "Stops working after", hours), field("Can be opened", opens), field("Who can open it", access), passwordBox, emailBox,
  el("label", { className: "check", style: "margin:16px 2px 4px", title: "Bitwarden then shows them a warning that the sender is hidden." }, "Hide my email address from them", hide),
  old && el("label", { className: "check", style: "margin:12px 2px 4px", title: "Nobody can open it until you turn this off again." }, "Pause this link", paused));
  show("share", body);
  bar(back, old ? "Edit link" : item ? `Share ${item.name}` : "Share text");
  const make = submitter(old ? "Save" : "Create link");
  foot(button("Cancel", back, "wide"), make);
}
const show_item = (id) => item(id);

// ---- generator ----

const STYLES = [["Random", "Random"], ["Words", "Words"], ["Memorable", "Memorable"]];
async function recipe(use) {
  const wrap = el("div", { className: "opts" });
  const site = status.origin && "recipe:" + status.origin;
  let r = null;
  const saved = site && (await chrome.storage.local.get(site))[site];
  let personal = !!saved;
  const make = async (change) => {
    const options = change ? { ...r, ...change } : (personal ? r || saved : null);
    const g = await run("generate", options ? { recipe: options, field: personal ? "site" : "" } : {});
    if (!g) return;
    const redraw = !r || r.style !== g.recipe.style;
    r = g.recipe;
    if (personal && change) await chrome.storage.local.set({ [site]: r });
    use(g.password, g.bits);
    if (redraw) draw();
  };
  const range = (label, key, min, max) => {
    const n = el("span", {}, String(r[key]));
    return el("label", { className: "slide" }, label, n, el("input", { type: "range", min, max, value: r[key], on: { input: (e) => { n.textContent = e.target.value; make({ [key]: Number(e.target.value) }); } } }));
  };
  const check = (label, key) => el("label", { className: "check" }, label, el("input", { type: "checkbox", checked: r[key], on: { change: (e) => make({ [key]: e.target.checked }) } }));
  const draw = () => {
    const random = r.style === "Random";
    const between = el("select", { "aria-label": "Between words", on: { change: (e) => make({ separator: e.target.value }) } },
      ...[["-", "Hyphens"], [" ", "Spaces"], [".", "Dots"], ["_", "Underscores"], ["", "Nothing"]].map(([v, t]) => el("option", { value: v }, t)));
    between.value = r.separator;
    wrap.replaceChildren(
      el("div", { className: "seg" }, ...STYLES.map(([id, t]) => { const b = button(t, () => make({ style: id })); b.setAttribute("aria-pressed", r.style === id); return b; })),
      group(random ? range("Characters", "length", 8, 64) : r.style === "Words" ? range("Words", "words", 3, 10) : range("Words", "parts", 2, 6),
        ...(random ? [check("Symbols", "symbols")] : [check("Capitals", "capitals"), check("Number", "number"), el("label", { className: "check" }, "Between words", between)])));
  };
  wrap.again = () => make();
  wrap.preference = site && el("label", { className: "check site-recipe" }, "Remember settings for " + status.host,
    el("input", { type: "checkbox", checked: personal, on: { change: async (e) => {
      personal = e.target.checked;
      if (personal) await chrome.storage.local.set({ [site]: r });
      else { await chrome.storage.local.remove(site); r = null; await make(); }
    } } }));
  await make();
  return wrap;
}
async function generator() {
  const out = el("div", { className: "big mono" });
  const note = el("p", { className: "small", style: "margin:0 2px" });
  const meter = el("div", { className: "meter", "aria-hidden": "true" }, ...[1, 2, 3, 4].map(() => el("i")));
  const opts = await recipe((p, bits) => {
    out.replaceChildren(...colored(p));
    const level = bits >= 75 ? 4 : bits >= 55 ? 3 : bits >= 40 ? 2 : 1;
    note.textContent = `${["Weak", "Fair", "Strong", "Very strong"][level - 1]}, about ${bits} bits`;
    meter.style.setProperty("--tone", `var(--${["alert", "spark", "good", "good"][level - 1]})`);
    [...meter.children].forEach((x, n) => x.classList.toggle("on", n < level));
  });
  show("generator", out, meter, note, opts.preference, opts);
  bar(() => list(true), "Password generator", button("History", history));
  foot(button("Another", () => opts.again(), "wide"), button("Copy", async () => {
    if (await run("copy_generated")) toast("Copied");
  }, "go wide"));
}

// Generated passwords used lately, in case one was never saved.
async function history() {
  const r = await run("made");
  if (!r) return;
  const here = (m) => !!status.host && m.site === status.host;
  r.made.sort((a, b) => Number(here(b)) - Number(here(a)));
  show("history", el("p", { style: "margin-left:2px" }, r.made.some(here) ?
    `Passwords for ${status.host} appear first. Copy one to retry registration.` : "Passwords you copied or used on a site."),
    !r.made.length && el("p", { className: "empty", style: "padding-top:90px" }, "Nothing yet."),
    r.made.length > 0 && group(...r.made.map((m) => {
      const out = el("output", { className: "mono" }, "••••••••••••");
      return el("div", { className: "field" }, el("div", {}, el("small", {}, m.site ? `${m.site}, ${m.when}` : `Copied ${m.when}`), out),
        peek((open) => out.replaceChildren(...(open ? colored(m.password) : ["••••••••••••"]))),
        copier(() => run("copy_made", { item: m.id })));
    })),
    el("p", { className: "small", style: "margin-left:2px" }, "The last 50 are kept, encrypted, on this computer only. Signing out removes them."));
  bar(generator, "Generator history");
  let sure = false;
  foot(r.made.length > 0 && button("Clear history", async (e) => {
    if (!sure) {
      sure = true;
      e.target.textContent = "Clear all of it?";
    } else if (await run("clear_made")) history();
  }, "wide"));
}

// Searches only survive a popup close when explicitly enabled. Keep them
// out of persistent extension storage, and separate accounts and hosts.
const listKey = () => "position:" + JSON.stringify([status.account, status.host]);
let rememberList = localStorage.rememberList === "yes";
function keepList() {
  if (!rememberList || view !== "list" || status.state !== "ready") return;
  chrome.storage.session.set({ [listKey()]: { query: $("query").value, shelf, top: main.scrollTop } });
}
main.addEventListener("scroll", keepList);
addEventListener("pagehide", keepList);
async function setRemember(enabled) {
  rememberList = enabled;
  localStorage.rememberList = enabled ? "yes" : "no";
  if (enabled) {
    await chrome.storage.session.set({ [listKey()]: { query: $("query").value, shelf, top: place } });
  } else {
    const entries = await chrome.storage.session.get(null);
    await chrome.storage.session.remove(Object.keys(entries).filter((k) => k.startsWith("position:")));
  }
  toast(enabled ? "Search and scroll will be remembered" : "Saved positions cleared");
}

let smart = [];
const smartKey = () => "smart:" + status.account;
function smartEditor() {
  const name = el("input", { placeholder: "Folder name", maxLength: 60, "aria-label": "Folder name" });
  const query = el("input", { placeholder: "Search terms", value: $("query").value, maxLength: 200, "aria-label": "Search terms" });
  const base = $("shelf").cloneNode(true);
  base.removeAttribute("id");
  base.setAttribute("aria-label", "Look in");
  for (const o of [...base.options]) if (o.value.startsWith("smart:") || ["tree", "site", "duplicates"].includes(o.value)) o.remove();
  base.value = [...base.options].some((o) => o.value === shelf) ? shelf : "all";
  const save = () => { localStorage[smartKey()] = JSON.stringify(smart); };
  show("smart", el("p", {}, "Save a search for this vault. Its results update as items change."),
    el("section", { className: "inspection stack" }, name, base, query, button("Save smart folder", async () => {
      if (!name.value.trim() || !query.value.trim()) return toast("Enter a folder name and search terms.");
      shelf = "smart:" + crypto.randomUUID();
      smart.push({ id: shelf, label: name.value.trim(), query: query.value.trim(), base: base.value });
      save();
      $("query").value = "";
      await shelves();
      list();
    }, "go wide")),
    ...smart.map((f) => group(el("div", { className: "field" }, el("div", {}, el("b", {}, f.label), el("small", {}, f.query)),
      tool("trash", "Remove saved search", async () => {
        smart = smart.filter((x) => x.id !== f.id);
        if (shelf === f.id) shelf = "all";
        save();
        await shelves();
        smartEditor();
      })))));
  bar(() => list(true), "Smart folders");
}

let selecting = false;
const selected = new Set();
async function selectItems(on) {
  selecting = on;
  selected.clear();
  await list(true);
}
function selectionBar() {
  foot(button("Cancel", () => selectItems(false)), button("Select all", () => {
    for (const x of rows) if (x.editable && selected.size < 100) selected.add(x.id);
    list(true);
  }), button(`Edit (${selected.size})`, () => {
    if (!selected.size) return toast("Select an item first.");
    const move = el("select", { "aria-label": "Destination" }, el("option", { value: "" }, "No folder"),
      ...folders.filter((f) => !f.org).map((f) => el("option", { value: f.id }, f.name)));
    const items = [...selected];
    const apply = async (field) => {
      show("working", el("p", {}, "Saving changes…"));
      const result = await run("batch", { items, field, name: move.value });
      if (result) toast(`${result.done} updated. Undo is under More.`);
      await selectItems(false);
    };
    show("bulk", el("section", { className: "inspection stack" }, move,
      button("Move to folder", () => apply("move"), "go wide"), button("Add to favorites", () => apply("favorite")),
      button("Remove from favorites", () => apply("unfavorite")), button("Move to trash", () => {
        foot(button("Cancel", () => foot()), button(`Trash ${items.length} items?`, () => apply("trash"), "bad"));
      }, "bad")));
    bar(() => list(true), `${items.length} selected`);
  }, "go"));
}
function comparePair(keep, other) {
  show("compare", el("p", {}, "The first login keeps its name and folder. Notes and favorites are combined. The second login moves to Trash only after the first saves."),
    ...[keep, other].map((x, n) => el("section", { className: "inspection" }, el("small", {}, n ? "Move to trash" : "Keep"),
      el("strong", {}, x.name), el("p", {}, x.duplicate), button("Review login", () => item(x.id)))),
    el("p", { className: "small" }, "Merging stops if passwords, website rules or codes differ, or if the second login has fields, files, history or passkeys."));
  bar(() => list(true), "Review duplicates");
  foot(button("Swap", () => comparePair(other, keep)), button("Merge and trash", async (e) => {
    e.currentTarget.disabled = true;
    const result = await run("combine", { item: keep.id, other: other.id, revisions: [keep.revision, other.revision] });
    if (result) toast("Merged. Undo is under More.");
    list(true);
  }, "go"));
}
function draggableField(node, item, field) {
  node.draggable = true;
  node.title ||= `Drag ${field} to a matching HTTPS site`;
  node.addEventListener("dragstart", (e) => {
    if (!e.isTrusted) return;
    const token = crypto.randomUUID();
    e.dataTransfer.clearData();
    e.dataTransfer.setData("application/x-cryptarch", field + ":" + token);
    e.dataTransfer.effectAllowed = "copy";
    send("drag", { token, item, field });
  });
}

async function preferences() {
  const prefs = await chrome.storage.local.get(["never", "inline", "aliasConfig", "picks"]);
  const check = (text, checked, action) => el("label", { className: "check" }, text,
    el("input", { type: "checkbox", checked, on: { change: (e) => action(e.target.checked) } }));
  const type = el("select", { "aria-label": "Alias type" }, el("option", { value: "plus" }, "Plus addressing"), el("option", { value: "catch" }, "Catch-all domain"));
  type.value = prefs.aliasConfig?.kind ?? "plus";
  const address = el("input", { "aria-label": "Alias address or domain", value: prefs.aliasConfig?.address || "", placeholder: "you@example.com or example.com" });
  const save = async () => {
    const value = address.value.trim();
    const ok = type.value === "plus" ? /^[^@+\s]+@[^@\s]+\.[^@\s]+$/.test(value) : /^(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(value);
    if (!ok) return toast("Check the address or domain.");
    await chrome.storage.local.set({ aliasConfig: { kind: type.value, address: value } });
    toast("Alias settings saved");
  };
  const never = prefs.never || [];
  show("settings",
    el("section", { className: "inspection stack" }, el("strong", {}, "Browser preferences"),
      check("Remember search and scroll", rememberList, setRemember),
      el("small", {}, "For this browser session, separately for each vault and site. Turning this off clears recent searches and positions. Smart folders are kept."),
      check("Inline field buttons", prefs.inline !== false, (inline) => chrome.storage.local.set({ inline })),
      el("small", {}, "Reload open pages after changing inline buttons."),
      status.host && prefs.picks?.[status.host] && button("Forget last login for this site", async () => {
        delete prefs.picks[status.host];
        await chrome.storage.local.set({ picks: prefs.picks });
        preferences();
      })),
    el("section", { className: "inspection stack" }, el("strong", {}, "Email aliases"), type, address,
      el("small", {}, "Use a mailbox that accepts plus tags or a domain you already forward. Plus tags expose your base address. Settings are stored locally in this browser."),
      button("Save alias settings", save, "go"), prefs.aliasConfig && button("Remove alias settings", async () => { await chrome.storage.local.remove("aliasConfig"); preferences(); }),
      el("small", {}, "Right-click an email field and choose Create email alias.")),
    el("section", { className: "inspection stack" }, el("strong", {}, "Never save"),
      status.host && !never.includes(status.host) && button("Exclude " + status.host, async () => {
        if (await run("exclude_site", { host: status.host })) { await refresh(); preferences(); }
      }),
      !never.length && el("small", {}, "No sites excluded."),
      ...never.map((host) => el("div", { className: "checkline" }, el("span", {}, host), button("Allow", async () => {
        await send("allow_saving", { host });
        await refresh();
        preferences();
      })))));
  bar(() => list(true), "Extension settings");
}

// ---- controls ----

$("query").addEventListener("input", () => { keepList(); list(); });
$("shelf").addEventListener("change", (e) => {
  shelf = e.target.value;
  $("query").value = "";
  list();
});
$("brand").prepend(emblem());
$("new").append(icon("plus"));
$("new").addEventListener("click", () => ($("menu").hidden ? addMenu() : toMenu(null)));
document.querySelector(".find").prepend(icon("search"));

// One menu at a time, next to the button it belongs to; null closes it.
function toMenu(owner, ...kids) {
  for (const id of ["new", "more"]) $(id).setAttribute("aria-expanded", $(id) === owner);
  $("menu").hidden = !owner;
  $("menu").classList.toggle("top", owner === $("new"));
  $("menu").replaceChildren(...kids.filter(Boolean));
}
const dock = (id, name, text, click) => {
  const b = el("button", { type: "button", id, on: { click } }, icon(name), text);
  $("dock").append(b);
};
const fieldTitle = (key) => ({
  number: "Card number", code: "Security code", expYear: "Expiry year", expMonth: "Expiry month",
  expiry: "Expiry", cardholderName: "Cardholder", address1: "Address", address2: "Address line 2", address3: "Address line 3",
}[key] ?? key.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/^./, (c) => c.toUpperCase()));

async function inspectForms() {
  show("inspect", el("p", {}, "Checking form fields…"));
  bar(() => list(true), "Autofill", button("Rescan", inspectForms));
  const scan = await send("inspect");
  if (view !== "inspect") return;
  if (!scan || scan.error) return main.replaceChildren(el("p", {}, scan?.error || "Refresh this tab and try again."));
  const out = [];
  const providers = new Map();
  for (const frame of scan.frames) {
    if (!frame.fields.length) continue;
    if (!providers.has(frame.origin)) providers.set(frame.origin, []);
    providers.get(frame.origin).push(frame);
  }
  if (!providers.size) out.push(el("p", {}, "No supported fields found. Open the form and rescan. Some embedded pages block extension access."));
  for (const [provider, frames] of providers) {
    const embedded = provider !== scan.site;
    const targets = frames.filter((f) => f.keys.length);
    const section = el("section", { className: "inspection" },
      el("small", {}, embedded ? "Embedded on " + scan.site : "Current site"),
      el("strong", {}, provider));
    if (embedded) section.append(el("p", {}, "Login and identity filling are blocked here because this frame belongs to another site."));
    if (targets.length && scan.secure) {
      const keys = [...new Set(targets.flatMap((f) => f.keys))];
      section.append(el("p", {}, "Only choose a card if you trust this site to receive " + keys.map(fieldTitle).join(", ").toLowerCase() + "."));
      if (!scan.cards.length) section.append(el("p", {}, "No saved cards available."));
      const actions = el("div");
      for (const card of scan.cards) {
        actions.append(button([card.name, card.line].filter(Boolean).join(" · "), async () => {
          actions.replaceChildren(el("p", {}, "Filling…"));
          const result = await send("approve_payment", {
            site: scan.site, tabId: scan.tabId, item: card.id, provider,
            frames: targets.map(({ frameId, token, keys }) => ({ frameId, token, keys })),
          });
          const text = result?.error || (!result ? "Page unavailable. Rescan to retry." :
            `Filled ${result.filled} of ${result.total} fields.` + (result.filled < result.total ? " Check for missing card details or changed fields, then rescan." : ""));
          actions.replaceChildren(el("p", { role: "status" }, text));
        }, "wide"));
      }
      section.append(actions);
    }
    for (const frame of frames) {
      if (frames.length > 1) section.append(el("small", {}, frame.frameId ? "Embedded frame " + frame.frameId : "Main page"));
      frame.fields.forEach(({ kind, reason }, index) => {
        const why = !scan.secure && reason === "Choose a card below" ? "Checkout requires HTTPS" :
          embedded && /identity|login|generate/.test(reason) ? "Different site from the main page" : reason;
        const explanation = frame.disabled ? "Never fill is set for this site" : why !== "Recognized login field" ? why :
          !status.here ? "No matching login on this site" : !status.automatic ? "Manual selection required" :
          status.here > 1 ? "Choose a matching login" : why;
        section.append(el("div", { className: "diagnosis" }, el("span", {}, `${index + 1}. ${fieldTitle(kind)}`), el("small", {}, explanation)));
      });
    }
    out.push(section);
  }
  main.replaceChildren(...out);
  foot(button("Recover a generated password", history, "wide"));
}

dock("vault", "key", "Vault", () => list(true));
dock("inspectForms", "search", "Autofill", inspectForms);
dock("gen", "dice", "Generator", generator);
dock("links", "link", "Links", shares);
// Release control on disable so the browser restores its previous preference.
function defaultManagerSetting() {
  const api = globalThis.browser ?? chrome;
  const permission = { permissions: ["privacy"] };
  const toggle = el("input", { type: "checkbox", disabled: true });
  const label = el("label", { className: "check" }, toggle, "Make Cryptarch the default password manager");
  label.title = "Turn off this browser’s built-in password save prompts. Existing passwords stay in the browser.";
  async function refreshSetting() {
    toggle.checked = false;
    toggle.disabled = false;
    if (!await api.permissions.contains(permission)) return;
    const setting = api.privacy?.services?.passwordSavingEnabled;
    const state = await setting?.get({});
    toggle.checked = state?.levelOfControl === "controlled_by_this_extension" && !state.value;
    toggle.disabled = !toggle.checked && state?.levelOfControl !== "controllable_by_this_extension";
    if (toggle.disabled) label.title = "The browser or another extension controls password saving.";
  }
  toggle.addEventListener("change", async () => {
    toggle.disabled = true;
    try {
      if (toggle.checked && !await api.permissions.request(permission)) return;
      const setting = api.privacy?.services?.passwordSavingEnabled;
      const state = await setting?.get({});
      if (toggle.checked && state?.levelOfControl === "controllable_by_this_extension") {
        await setting.set({ value: false });
        toast("Browser password save prompts turned off");
      } else if (!toggle.checked && state?.levelOfControl === "controlled_by_this_extension") {
        await setting.clear({});
        toast("Browser password preference restored");
      } else {
        toast("This browser controls password saving");
      }
    } catch {
      toast("Couldn't change browser password saving");
    } finally {
      await refreshSetting().catch(() => { toggle.disabled = true; });
    }
  });
  refreshSetting().catch(() => { toggle.disabled = true; });
  return label;
}

dock("more", "more", "More", () => {
  if (!$("menu").hidden) return toMenu(null);
  const entry = (name, text, act) => el("button", { type: "button", on: { click: async () => { toMenu(null); await act(); } } }, icon(name), el("span", {}, text));
  const auto = el("input", { type: "checkbox", checked: status.auto, on: { change: (e) => send("auto", { on: e.target.checked }) } });
  const host = status.host;
  const mode = el("select", { "aria-label": "Autofill on this site", on: { change: async (e) => {
    const value = e.target.value;
    if (!await run("site_mode", { host, mode: value })) return;
    await refresh();
    toMenu(null);
    if (view === "inspect") await inspectForms();
    toast("Autofill preference saved");
  } } }, ...[["default", "Use global setting"], ["always", "Always fill"], ["ask", "Ask first"], ["never", "Never fill"]]
    .map(([value, text]) => el("option", { value, selected: status.mode === value }, text)));
  toMenu($("more"),
    host && el("label", { className: "site-mode" }, el("strong", {}, host), mode),
    entry("pencil", "Extension settings", preferences),
    entry("folder", "Smart folders", smartEditor),
    entry("check", "Select items", () => selectItems(true)),
    entry("back", "Undo last change", async () => {
      const result = await run("undo_changes");
      if (result) { toast("Undone"); await selectItems(false); }
    }),
    defaultManagerSetting(),
    el("label", { className: "check" }, auto, "Fill in logins automatically"),
    ...(status.never ? [entry("save", "Offer to save logins here again", async () => { await send("allow_saving"); toast("Turned back on for this site"); })] : []),
    ...((status.accounts?.length ?? 0) > 1 ? [el("hr"), ...status.accounts.map((a) => {
      const b = entry(a.id === status.account ? "check" : "person", accountName(a), async () => {
        if (a.id === status.account) return;
        await send("switch", { item: a.id });
        refresh();
      });
      if (a.id === status.account) b.classList.add("lit");
      else if (!a.unlocked) b.title = "Locked";
      return b;
    })] : []),
    el("hr"),
    entry("sync", "Sync now", async () => (await run("sync")) && toast("Syncing")),
    entry("open", "Open the app", () => send("show")),
    el("hr"),
    el("button", { type: "button", on: { click: confirmLock } }, icon("lock"), "Lock"));
});
// Asked in the same menu, so nothing on screen is lost by changing your mind.
function confirmLock(e) {
  // The click must not count as one outside the menu once its button is gone.
  e.stopPropagation();
  const stay = button("Cancel", () => toMenu(null), "wide");
  toMenu($("more"), el("div", { className: "sure" },
    el("p", { className: "lead" }, "Lock Cryptarch?"),
    el("p", {}, "This locks every account. To open them again you need your master password."),
    el("div", { className: "acts" }, stay, button("Lock", async () => {
      toMenu(null);
      await send("lock");
      refresh();
    }, "go wide"))));
  stay.focus();
}
document.addEventListener("click", (e) => {
  if (!$("menu").hidden && !$("menu").contains(e.target) && !$("more").contains(e.target) && !$("new").contains(e.target)) toMenu(null);
}, true);

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("menu").hidden) {
    e.preventDefault();
    return toMenu(null);
  }
  if (e.key === "Escape" && view !== "list" && status.state === "ready") {
    e.preventDefault();
    return list(true);
  }
  if (selecting || view !== "list" || document.activeElement !== $("query")) return;
  if (e.key === "ArrowDown" || e.key === "ArrowUp") {
    e.preventDefault();
    on = Math.max(0, Math.min(rows.length - 1, on + (e.key === "ArrowDown" ? 1 : -1)));
    mark();
    main.querySelectorAll(".row")[on]?.scrollIntoView({ block: "nearest" });
  } else if (e.key === "Enter" && rows[on]) {
    const x = rows[on];
    if (x.here && !x.protected) fill(x);
    else item(x.id);
  }
});

// After the files are updated the browser keeps running the old background
// script beside this new window. Restart the extension then; the next time it
// is opened, both are new. At most once a minute, in case that doesn't help.
const BUILD = 8;
async function open() {
  if ((await send("build").catch(() => null)) !== BUILD && Date.now() - (Number(localStorage.restarted) || 0) > 60000) {
    localStorage.restarted = Date.now();
    say("Cryptarch was updated", "Open this window again to go on.");
    return setTimeout(() => chrome.runtime.reload(), 1200);
  }
  refresh();
  setInterval(refresh, 700);
}
open();
