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

let toastTimer;
function toast(text) {
  $("toast").textContent = text;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($("toast").textContent = ""), 2200 + text.length * 45);
}
// Run a command and report problems. Returns null if it failed.
async function run(cmd, more) {
  const r = await send(cmd, more);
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
let pairing = false;
let clock = 0;

function show(name, ...kids) {
  view = name;
  clearInterval(clock);
  main.replaceChildren(...kids.filter(Boolean));
  main.scrollTop = 0;
}

async function refresh() {
  const s = await send("status");
  if (!s) return;
  const before = status;
  status = s;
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
  for (const id of ["query", "nav", "new", "menu"]) $(id).hidden = true;
  $("title").hidden = false;
  if (before.state === s.state && view === "message") return;
  message();
}

function message() {
  const say = (lead, text, ...rest) => show("message", el("p", { className: "lead" }, lead), el("p", {}, text), ...rest);
  const open = () => send("show");
  switch (status.state) {
    case "locked":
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

async function start() {
  for (const id of ["query", "nav", "new"]) $(id).hidden = false;
  $("title").hidden = true;
  shelf = status.here ? "site" : "all";
  await shelves();
  await list();
  $("query").focus();
}

async function shelves() {
  const r = await send("shelves");
  folders = r?.folders ?? [];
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
  $("shelf").replaceChildren(...options);
  $("shelf").value = shelf;
}

// ---- the list ----

let asked = 0;
async function list(keep) {
  const query = $("query").value;
  const mine = ++asked;
  if (shelf === "tree" && !query.trim()) return tree(keep, mine);
  // Typing searches the whole vault, not only this site.
  const r = await send("search", { query, shelf: query.trim() && (shelf === "site" || shelf === "tree") ? "all" : shelf });
  if (mine !== asked || r?.state !== "ready") return;
  const was = keep ? rows[on]?.id : null;
  rows = r.rows;
  on = Math.max(0, rows.findIndex((x) => x.id === was));
  const kids = rows.map(row);
  if (shelf === "health") kids.unshift(health());
  if (!rows.length) kids.push(el("p", {}, query ? "Nothing matches, even allowing for typos." : shelf === "health" ? "No problems found." : "Nothing here yet."));
  if (r.total > rows.length) kids.push(el("p", { className: "small" }, `Showing ${rows.length} of ${r.total}. Type to narrow it down.`));
  const top = main.scrollTop;
  show("list", ...kids);
  if (keep) main.scrollTop = top;
  mark();
}
function row(x) {
  return el("div", { className: "row", role: "option", on: { click: () => item(x.id) } },
    tile(x.name, x.site, x.id),
    el("span", {}, el("b", {}, ...marked(x.name, x.name_at)), el("small", {}, x.label ? `${x.label}: ` : "", ...marked(x.line, x.line_at))),
    x.here && !x.protected ? button("Fill", (e) => { e.stopPropagation(); fill(x); }, "fill") : null);
}

// Folders with their items inside. Vaults start open, folders start closed,
// and a folder's items are fetched when it is opened.
const opened = new Set(JSON.parse(sessionStorage.opened ?? "[]"));
async function tree(keep, mine) {
  const inside = async (name) => (await send("search", { shelf: name }))?.rows ?? [];
  const found = [];
  const out = [];
  const branch = (key, label, depth, open, count) => el("button", { className: "twig", type: "button", "aria-expanded": open, style: `padding-left:${8 + depth * 16}px`, on: { click: () => {
    if (!opened.delete(key)) opened.add(key);
    sessionStorage.opened = JSON.stringify([...opened]);
    list(true);
  } } }, el("span", { className: "arrow" }, open ? "\u25be" : "\u25b8"), el("span", { className: "name" }, label), el("small", {}, count || ""));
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
    out.push(branch(key, org ? group[0].org_name : "My vault", 0, open));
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
  const top = main.scrollTop;
  show("list", ...out);
  if (keep) main.scrollTop = top;
  mark();
}

function mark() {
  main.querySelectorAll(".row").forEach((e, n) => e.classList.toggle("on", n === on));
}
function health() {
  return el("div", { className: "field" }, el("div", {},
    el("p", { className: "small" }, "To find leaked passwords, check them with Have I Been Pwned. Only the first 5 characters of each password's hash are sent."),
    button("Check for leaks", async (e) => { e.target.textContent = "Checking…"; e.target.disabled = true; await run("leaks"); })));
}

async function fill(x, anyway) {
  const r = await send("fill", { item: x.id, anyway });
  if (r?.ok) return window.close();
  if (r?.elsewhere) {
    return show("confirm", el("p", { className: "lead" }, `${x.name} isn't saved for ${status.host}`),
      el("p", {}, "Fake sites often look like the real one. Check the address before you go on."),
      el("div", { className: "acts" }, button("Go back", () => item(x.id), "go"), button("Fill in anyway", () => fill(x, true), "bad")));
  }
  toast(r?.error ?? "That didn't work. Try again.");
}

// ---- one item ----

async function item(id, quiet) {
  const r = await send("item", { item: id });
  if (!r || r.state !== "ready") return;
  if (r.error && !r.protected) {
    if (!quiet) toast(r.error);
    return list();
  }
  current = r.id = id;
  const back = button("Back", () => list(true), "quiet");
  const head = el("div", { className: "head" }, tile(r.name, r.site, id), el("div", {}, el("h1", {}, r.name),
    el("small", {}, [r.kind, folders.filter((f) => f.id === r.folder || r.collections?.includes(f.id)).map((f) => (f.org ? `${f.org_name}: ${f.name}` : f.name)).join(", ")].filter(Boolean).join(" in "))));
  if (r.protected) {
    return show("item", back, head, el("p", {}, "This item asks for your master password, so it only opens in the app."), button("Open in Cryptarch", () => send("show_item", { item: id }), "go wide"));
  }
  const copy = (field) => button("Copy", async () => (await run("copy", { item: id, field })) && toast("Copied"), "quiet");
  const line = (label, value, field, hidden, ...extra) => {
    if (!value) return null;
    const out = el("output", { className: hidden ? "mono" : "" }, hidden ? "••••••••••••" : value);
    let open = !hidden;
    const eye = hidden && button("Show", (e) => {
      open = !open;
      out.replaceChildren(...(open ? colored(value) : ["••••••••••••"]));
      e.target.textContent = open ? "Hide" : "Show";
    }, "quiet");
    return el("div", { className: "field" }, el("div", {}, el("small", {}, label), out), ...extra, eye, field !== null && copy(field));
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
    code = el("div", { className: "field code" }, el("div", {}, el("small", {}, "One-time code"), out), left, copy("code"), el("div", { className: "track" }, bar));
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
  let sure = false;
  const acts = r.trashed ? [button("Restore", async () => (await run("restore", { item: id })) && list())] : [
    r.login && status.host && button("Fill", () => fill({ id, name: r.name }), "go"),
    r.can_edit && button("Edit", () => edit(r)),
    r.login && r.password && button("Share", () => share({ id, name: r.name })),
    r.can_edit && button(r.favorite ? "Unfavorite" : "Favorite", async () => {
      if (await run("edit", { item: id, draft: draftOf({ ...r, favorite: !r.favorite }) })) item(id);
    }),
    r.can_edit && button("Delete", async (e) => {
      if (!sure) {
        sure = true;
        e.target.textContent = "Move to trash?";
        e.target.className = "bad";
      } else if (await run("trash", { item: id })) {
        toast("Moved to trash");
        list();
      }
    }),
  ];
  const web = (u) => (/^https?:\/\//.test(u) ? u : u.includes("://") ? null : `https://${u}`);
  const top = main.scrollTop;
  show("item", back, head, el("div", { className: "acts" }, ...acts.filter(Boolean)),
    r.problem && el("p", { className: "bad" }, r.problem),
    line("Username", r.username, "username"),
    line("Password", r.password, "password", true),
    r.health && el("p", { className: "bad small" }, r.health),
    code,
    ...r.uris.map((u) => line("Website", u, null, false, web(u) && button("Open", () => chrome.tabs.create({ url: web(u) }), "quiet"))),
    ...(r.passkeys ?? []).map((k) => line("Passkey", `${k.user || "Account"} on ${k.site}${k.created ? `, saved ${when(k.created)}` : ""}`, null, false)),
    ...r.fields.map((f, n) => line(f.label, f.value, String(n), f.hidden)),
    r.login && r.password && el("div", { className: "acts", style: "margin:10px 0 0" },
      button(r.history.length ? `Revisions (${r.history.length})` : "Revisions", () => revisions(r)),
      el("small", {}, r.password_changed ? `Password changed ${when(r.password_changed)}` : r.changed ? `Last changed ${when(r.changed)}` : "")),
    line("Notes", r.notes, "notes"));
  if (quiet) main.scrollTop = top;
  if (code) clock = setInterval(code.tick, 100);
}

// ---- earlier passwords ----

const when = (d) => (d ? new Date(d).toLocaleDateString(undefined, { dateStyle: "medium" }) : "unknown date");

function revisions(r) {
  const one = (label, password, field, extra) => {
    const out = el("output", { className: "mono" }, "••••••••••••");
    let open = false;
    return el("div", { className: "field", style: "flex-wrap:wrap" }, el("div", { style: "flex-basis:100%" }, el("small", {}, label), out),
      button("Show", (e) => {
        open = !open;
        out.replaceChildren(...(open ? colored(password) : ["••••••••••••"]));
        e.target.textContent = open ? "Hide" : "Show";
      }, "quiet"),
      button("Copy", async () => (await run("copy", { item: r.id, field })) && toast("Copied"), "quiet"), extra);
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
    }, "quiet");
  };
  const since = r.history[0]?.date ?? r.password_changed ?? r.created;
  show("revisions", button("Back", () => item(r.id), "quiet"), el("h1", { style: "margin:4px 0 2px" }, "Password revisions"), el("p", {}, r.name),
    one(`Current, since ${when(since)}`, r.password, "password"),
    ...r.history.map((h, n) => one(`Replaced ${when(h.date)}`, h.password, `old:${n}`, r.can_edit && !r.trashed && restore(h))),
    el("p", { className: "small", style: "margin-top:10px" }, r.history.length
      ? "Bitwarden keeps the last 5 passwords. Restoring one only changes it here, not on the website."
      : "No earlier passwords yet. They appear here once the password is changed."));
}

// ---- adding and editing ----

const draftOf = (r) => ({ note: !r.login, name: r.name, username: r.username, password: r.password, totp: r.totp, uris: r.uris, notes: r.notes, folder: r.folder, favorite: r.favorite });

// Custom fields, such as an account ID.
function customEditor(start) {
  const rows = [];
  const wrap = el("div");
  const holder = el("div");
  const add = (c) => {
    const name = el("input", { value: c.name, placeholder: "Name", "aria-label": "Field name", autocomplete: "off", style: "width:38%" });
    const value = el("input", { value: c.value, placeholder: "Value", "aria-label": "Field value", autocomplete: "off", type: c.hidden ? "password" : "text", style: "flex:1;min-width:0;width:0" });
    const row = { get: () => ({ name: name.value, value: value.value, hidden: c.hidden, index: c.index ?? null }) };
    const line = el("div", { className: "acts", style: "flex-wrap:nowrap;margin:0 0 6px" }, name, value, button("Remove", () => {
      rows.splice(rows.indexOf(row), 1);
      line.remove();
    }, "quiet"));
    rows.push(row);
    holder.append(line);
    return name.value ? value : name;
  };
  start.forEach(add);
  wrap.append(el("label", {}, "More fields"), holder, el("div", { className: "acts", style: "margin:0" },
    button("Add account ID", () => add({ name: "Account ID", value: "" }).focus()), button("Add field", () => add({ name: "", value: "" }).focus())));
  return [wrap, () => rows.map((x) => x.get())];
}

async function edit(r) {
  const fresh = !r;
  if (fresh) {
    const g = await run("generate");
    r = { login: true, name: "", username: "", password: g?.password ?? "", totp: "", uris: status.host ? [`https://${status.host}`] : [], notes: "", folder: null, favorite: false };
  }
  const box = (label, tag, props) => {
    const id = `f-${label.replace(/\W/g, "")}`;
    const e = el(tag, { id, autocomplete: "off", spellcheck: false, ...props });
    return [e, el("div", {}, el("label", { for: id }, label), e)];
  };
  const [name, nameBox] = box("Name", "input", { value: r.name });
  const [user, userBox] = box("Username", "input", { value: r.username });
  const [pass, passBox] = box("Password", "input", { value: r.password, type: "password", className: "mono" });
  const [uris, urisBox] = box("Websites, one per line", "textarea", { value: r.uris.join("\n"), rows: 2 });
  const [totp, totpBox] = box("One-time code secret", "input", { value: r.totp, type: "password" });
  const [notes, notesBox] = box("Notes", "textarea", { value: r.notes, rows: 3 });
  const folder = el("select", { "aria-label": "Folder" }, el("option", { value: "" }, "No folder"), ...folders.filter((f) => !f.org).map((f) => el("option", { value: f.id }, f.name)));
  folder.value = r.folder ?? "";
  const star = el("input", { type: "checkbox", checked: r.favorite });
  const eye = button("Show", () => {
    const open = pass.type === "password";
    pass.type = totp.type = open ? "text" : "password";
    eye.textContent = open ? "Hide" : "Show";
  });
  const options = el("div", { hidden: true });
  passBox.append(el("div", { className: "acts", style: "margin:6px 0 0" }, eye, button("Generate", async () => {
    options.hidden = false;
    if (!options.firstChild) options.append(await recipe((p) => (pass.value = p)));
    else pass.value = (await run("generate"))?.password ?? pass.value;
  })), options);
  const [customBox, custom] = customEditor(r.custom ?? []);
  const login = [userBox, passBox, urisBox, totpBox];
  const kind = fresh && el("div", { className: "acts seg" }, ...["Login", "Secure note"].map((t, n) => button(t, (e) => {
    r.login = n === 0;
    login.forEach((x) => (x.hidden = !r.login));
    e.target.parentNode.childNodes.forEach((b, k) => b.setAttribute("aria-pressed", k === n));
  })));
  if (kind) kind.firstChild.setAttribute("aria-pressed", true);
  login.forEach((x) => (x.hidden = !r.login));
  const save = el("button", { className: "go" }, "Save");
  const cancel = () => (fresh ? list(true) : item(r.id));
  const form = el("form", { on: { submit: async (e) => {
    e.preventDefault();
    save.disabled = true;
    const draft = { note: !r.login, name: name.value, username: user.value, password: r.login ? pass.value : "", totp: totp.value, uris: uris.value.split("\n"), notes: notes.value, folder: folder.value || null, favorite: star.checked, custom: custom() };
    const done = await run("edit", { item: r.id ?? "", draft });
    save.disabled = false;
    if (done) {
      toast("Saved");
      item(done.saved);
    }
  } } }, el("div", { className: "acts" }, save, button("Cancel", cancel)), kind, nameBox, ...login, customBox, notesBox,
  el("div", { className: "acts", style: "margin-top:12px" }, folder, el("label", { className: "check" }, star, "Favorite")));
  show("edit", form);
  name.focus();
}

// ---- sharing ----

async function shares() {
  const r = await run("shares");
  if (!r) return;
  show("shares", button("Back", () => list(true), "quiet"), el("h1", { style: "margin:4px 0 4px" }, "Shared links"),
    el("p", {}, "Send text or a file to anyone. They only need the link, not an account."),
    el("div", { className: "acts" }, button("Share a file", () => send("share_file"), "go"), button("Share text", () => share(null))),
    !r.shares.length && el("p", {}, "No links yet. To share a login, open it and choose Share."),
    ...r.shares.map((x) => el("div", { className: "field" }, el("div", {}, el("small", {}, `${x.file ? "File. " : ""}${x.about}`), el("output", {}, x.name)),
      button("Copy", async () => { await navigator.clipboard.writeText(x.link); toast("Link copied"); }, "quiet"),
      button("Stop", async (e) => {
        e.target.disabled = true;
        if (await run("unshare", { item: x.id })) setTimeout(shares, 700);
      }, "quiet"))));
}

function share(item) {
  const back = () => (item ? list(true).then(() => show_item(item.id)) : shares());
  const field = (label, e) => el("div", {}, el("label", { for: (e.id = `s-${label.replace(/\W/g, "")}`) }, label), e);
  const pick = (options) => el("select", {}, ...options.map(([v, t]) => el("option", { value: v }, t)));
  const what = pick([["all", "Username, password and website"], ["password", "Password only"]]);
  const text = el("textarea", { rows: 4 });
  const name = el("input", { value: item?.name ?? "", autocomplete: "off" });
  const hours = pick([[1, "1 hour"], [24, "1 day"], [48, "2 days"], [72, "3 days"], [168, "7 days"], [336, "14 days"], [720, "30 days"]]);
  hours.value = 24;
  const opens = pick([[0, "Any number of times"], [1, "Once"], [3, "3 times"], [10, "10 times"]]);
  const access = pick([["anyone", "Anyone with the link"], ["password", "Anyone with the link and a password"], ["emails", "Only these email addresses"]]);
  const password = el("input", { type: "text", autocomplete: "off", className: "mono" });
  const emails = el("input", { placeholder: "pat@example.com, lee@example.com", autocomplete: "off" });
  const hide = el("input", { type: "checkbox" });
  const passwordBox = field("Password for the link", password);
  const emailBox = field("Email addresses", emails);
  const sync = () => {
    passwordBox.hidden = access.value !== "password";
    emailBox.hidden = access.value !== "emails";
  };
  access.addEventListener("change", sync);
  sync();
  const make = el("button", { className: "go" }, "Create link");
  const form = el("form", { on: { submit: async (e) => {
    e.preventDefault();
    make.disabled = true;
    make.textContent = "Creating…";
    const r = await run("share", { item: item?.id ?? "", share: {
      password_only: what.value === "password", name: name.value, text: item ? "" : text.value, hours: Number(hours.value), opens: Number(opens.value),
      access: access.value, password: password.value, emails: emails.value, hide_email: hide.checked } });
    make.disabled = false;
    make.textContent = "Create link";
    if (!r?.link) return;
    show("shared", el("h1", { style: "margin:4px 0 6px" }, "Your link is ready"), el("div", { className: "big mono", style: "font-size:13px" }, r.link),
      el("p", { style: "margin-top:10px" }, access.value === "password" ? "Send the password another way, such as by phone, not in the same message."
        : access.value === "emails" ? "They'll get a code by email to confirm it's them." : "Anyone you give it to can open it in a browser."),
      el("div", { className: "acts" }, button("Copy link", async () => { await navigator.clipboard.writeText(r.link); toast("Link copied"); }, "go"), button("Done", shares)));
  } } }, el("h1", { style: "margin:4px 0 2px" }, item ? "Share this login" : "Share text"), el("small", {}, "Encrypted on this computer. Only someone with the link can read it."),
  item ? field("What to share", what) : field("Text", text), field("Name, shown to the person you send it to", name),
  field("Stops working after", hours), field("Can be opened", opens), field("Who can open it", access), passwordBox, emailBox,
  el("label", { className: "check", style: "margin-top:12px", title: "Bitwarden then shows them a warning that the sender is hidden." }, hide, "Hide my email address from them"),
  el("div", { className: "acts", style: "margin-top:14px" }, make, button("Cancel", back)));
  form.querySelectorAll("select").forEach((x) => x.classList.add("wide"));
  show("share", form);
}
const show_item = (id) => item(id);

// ---- generator ----

const STYLES = [["Random", "Random"], ["Words", "Words"], ["Memorable", "Memorable"]];
async function recipe(use) {
  const wrap = el("div", { className: "opts" });
  let r = null;
  const make = async (change) => {
    const g = await run("generate", change ? { recipe: { ...r, ...change } } : {});
    if (!g) return;
    const redraw = !r || r.style !== g.recipe.style;
    r = g.recipe;
    use(g.password, g.bits);
    if (redraw) draw();
  };
  const range = (label, key, min, max) => {
    const n = el("span", {}, String(r[key]));
    return el("label", { className: "check" }, el("input", { type: "range", min, max, value: r[key], on: { input: (e) => { n.textContent = e.target.value; make({ [key]: Number(e.target.value) }); } } }), n, label);
  };
  const check = (label, key) => el("label", { className: "check" }, el("input", { type: "checkbox", checked: r[key], on: { change: (e) => make({ [key]: e.target.checked }) } }), label);
  const draw = () => {
    const random = r.style === "Random";
    const between = el("select", { "aria-label": "Between words", on: { change: (e) => make({ separator: e.target.value }) } },
      ...[["-", "Hyphens"], [" ", "Spaces"], [".", "Dots"], ["_", "Underscores"], ["", "Nothing"]].map(([v, t]) => el("option", { value: v }, t)));
    between.value = r.separator;
    wrap.replaceChildren(
      el("div", { className: "acts seg" }, ...STYLES.map(([id, t]) => { const b = button(t, () => make({ style: id })); b.setAttribute("aria-pressed", r.style === id); return b; })),
      el("div", { className: "acts" }, random ? range("characters", "length", 8, 64) : r.style === "Words" ? range("words", "words", 3, 10) : range("words", "parts", 2, 6)),
      el("div", { className: "acts" }, ...(random ? [check("Symbols", "symbols")] : [check("Capitals", "capitals"), check("Number", "number"), between])));
  };
  wrap.again = () => make();
  await make();
  return wrap;
}
async function generator() {
  const out = el("div", { className: "big mono" });
  const note = el("span", { className: "small" });
  const opts = await recipe((p, bits) => {
    out.replaceChildren(...colored(p));
    note.textContent = `${bits >= 75 ? "Very strong" : bits >= 55 ? "Strong" : bits >= 40 ? "Fair" : "Weak"}, about ${bits} bits`;
  });
  show("generator", button("Back", () => list(true), "quiet"), el("h1", { style: "margin:4px 0 10px" }, "Password generator"), out, el("p", { style: "margin:6px 0 0" }, note), opts,
    el("div", { className: "acts", style: "margin-top:14px" }, button("Copy", async () => {
      if (await run("copy_generated")) toast("Copied");
    }, "go"), button("Another", () => opts.again())));
}

// ---- controls ----

$("query").addEventListener("input", () => list());
$("shelf").addEventListener("change", (e) => {
  shelf = e.target.value;
  $("query").value = "";
  list();
});
$("new").addEventListener("click", () => edit());
$("gen").addEventListener("click", generator);
$("more").addEventListener("click", () => {
  const open = $("menu").hidden;
  $("menu").hidden = !open;
  $("more").setAttribute("aria-expanded", open);
  if (!open) return;
  const close = (f) => async () => { $("menu").hidden = true; await f(); };
  const auto = el("input", { type: "checkbox", checked: status.auto, on: { change: (e) => send("auto", { on: e.target.checked }) } });
  $("menu").replaceChildren(
    el("label", { className: "check" }, auto, "Fill in logins automatically"),
    ...(status.never ? [button("Offer to save logins here again", close(async () => { await send("allow_saving"); toast("Turned back on for this site"); }))] : []),
    button("Shared links", close(shares)),
    button("Sync now", close(async () => (await run("sync")) && toast("Syncing"))),
    button("Open the app", close(() => send("show"))),
    button("Lock", close(async () => { await send("lock"); refresh(); })));
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && view !== "list" && status.state === "ready") {
    e.preventDefault();
    return list(true);
  }
  if (view !== "list" || document.activeElement !== $("query")) return;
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

refresh();
setInterval(refresh, 700);
