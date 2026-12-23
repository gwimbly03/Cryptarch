// Finds login boxes and fills them. Never submits a form, and never changes a
// box that already has text unless the user picked a login by hand.
(() => {
  "use strict";
  if (window.__cryptarch) return;
  window.__cryptarch = true;
  // An update cuts this copy off and puts a new one in the page. They can't see
  // each other, so this one stops by itself as soon as it notices.
  const runtime = chrome.runtime;
  const life = new AbortController();
  const { signal } = life;
  const cutOff = () => {
    if (runtime?.id) return false;
    if (!signal.aborted) {
      life.abort();
      watch.disconnect();
      closeMenu();
    }
    return true;
  };

  const words = (e) => `${e.name} ${e.id} ${e.placeholder} ${e.getAttribute("aria-label") ?? ""}`.toLowerCase();
  const auto = (e) => (e.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/);
  const visible = (e) => {
    if (e.disabled || e.readOnly) return false;
    const r = e.getBoundingClientRect();
    return r.width > 20 && r.height > 8 && e.checkVisibility({ opacityProperty: true, visibilityProperty: true });
  };
  const isText = (e) => ["text", "email", "tel", ""].includes(e.type);

  // ---- boxes for a one-time code ----
  // Few sites mark them, so mostly the wording has to tell.
  const plain = (t) => t.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/[_.:-]+/g, " ").toLowerCase();
  const CODE = /\b(otp|totp|mfa|2fa|tfa)\b|one ?time ?(pass|code|pin)|pass ?code|authenticat(or|ion) ?(app )?(code|token)|verif(y|ication) ?(code|token)|two ?(factor|step)|\b[68] ?digit/;
  const MAYBE = /\b(code|token|answer|pin)\b/;
  const OTHER = /promo|coupon|discount|gift|voucher|referr|invit|\bzip\b|post(al)? ?code|country|\barea\b|dial|\bsort\b|captcha|backup|recovery|\bcvv?\b|\bcvc\b|\bcard\b|search|new ?password/;
  const ABOUT = /authenticat(or|ion)|two ?(factor|step)|2 ?(step|fa)|multi ?factor|verification code|one ?time/;
  // Codes that arrive by text or email aren't the ones in the vault.
  const around = (e) => plain((e.form ?? e.closest("main, [role=main], [role=dialog]") ?? document.body).textContent.slice(0, 4000));
  const sent = (text) => /\b(sent|sms|texted|emailed)\b/.test(text) && !/authenticator/.test(text);

  function findCode(boxes) {
    const able = boxes.filter((e) => isText(e) || e.type === "number" || e.type === "password").slice(0, 30);
    const marked = able.find((e) => auto(e).includes("one-time-code") && e.maxLength !== 1);
    if (marked) return [marked];
    // One box for each digit.
    for (let n = 0; n < able.length; n++) {
      let end = n;
      while (end < able.length && able[end].maxLength === 1 && able[end].form === able[n].form) end++;
      if (end - n === 6 || end - n === 8) return auto(able[n]).includes("one-time-code") || !sent(around(able[n])) ? able.slice(n, end) : [];
      n = Math.max(n, end - 1);
    }
    for (const e of able) {
      const known = auto(e);
      if ((e.maxLength > 0 && e.maxLength < 6) || known.some((a) => ["username", "email", "current-password", "new-password"].includes(a))) continue;
      const said = plain(names(e).join(" "));
      if (OTHER.test(said) || !(CODE.test(said) || MAYBE.test(said))) continue;
      const near = around(e);
      if (!sent(near) && (CODE.test(said) || ABOUT.test(near))) return [e];
    }
    return [];
  }

  // ---- making an account, or setting a password ----
  // Many of these have a single password box and don't mark it as a new one, so
  // it goes by the wording, and by what else is asked for: a sign-in never wants
  // to know someone's first name.
  const NEW = /\b(new|create|choose|set|confirm|repeat|re ?enter|re ?type|verify|initial|temporary)\b.{0,20}\bpass(word|phrase)\b|\bpass(word|phrase) ?(again|confirm)/;
  const PERSON = /\b(first|last|given|family|middle|display|full|sur) ?name\b|\bbirth(day|date)?\b|\bdate of birth\b/;
  const RULES = /strong enough|pass(word|phrase) strength|at least (\d+|\w+) (characters|letters|digits|numbers|of the following)|(must|should) (contain|include|be at least|be between)|combination of/;
  const JOIN = /^(sign ?up|register|join|create( an| a| your| my| new)* (account|user|profile|login)|add( a| new)* (user|account|member)|get started)\b/;
  const ENTER = /^(log ?in|sign ?in|log ?on|sign ?on)\b/;
  // Boxes the user said are for signing in after all.
  const known = new WeakSet();
  const near = (e) => {
    // The text that belongs to this box and to no other one.
    let area = e.parentElement;
    for (let p = area, n = 0; p && n < 5 && [...p.querySelectorAll("input")].filter((i) => isText(i) || i.type === "password").length === 1; p = p.parentElement, n++) area = p;
    return plain(area?.textContent.slice(0, 600) ?? "");
  };
  function isNew(e, boxes) {
    if (known.has(e) || auto(e).includes("current-password")) return false;
    if (auto(e).includes("new-password")) return true;
    const said = plain(names(e).join(" "));
    if (/\b(current|old|existing) ?pass/.test(said)) return false;
    if (NEW.test(said) || clearlyNew(e, boxes)) return true;
    const area = e.form ?? e.closest("[role=dialog], main, [role=main]") ?? document.body;
    const buttons = [...area.querySelectorAll("button, input[type=submit], [role=button]")].filter((b) => b.checkVisibility())
      .map((b) => plain(b.value || b.textContent || b.getAttribute("aria-label") || "").trim());
    if (buttons.some((b) => ENTER.test(b))) return false;
    return buttons.some((b) => JOIN.test(b));
  }
  // What only a new account or password asks for, whatever else is on the page.
  const clearlyNew = (e, boxes) => RULES.test(near(e)) || boxes.some((b) => isText(b) && b.form === e.form &&
      (auto(b).some((a) => ["given-name", "family-name", "bday"].includes(a)) || PERSON.test(plain(names(b).join(" ")))));
  // A new password's box, also while the page shows what is in it.
  const newBox = (e) => {
    if (e.type !== "password" && !(e.type === "text" && /^(new |confirm |choose a? ?|create a? ?)?pass(word|phrase)\b/.test(plain(names(e)[0] ?? "")))) return false;
    return isNew(e, [...document.querySelectorAll("input")].filter(visible));
  };

  function find() {
    const boxes = [...document.querySelectorAll("input")].filter(visible);
    const digits = findCode(boxes);
    const code = digits[0];
    const passwords = boxes.filter((e) => e.type === "password" && !digits.includes(e));
    // Sign-up and change-password forms are not logins.
    const password = passwords.find((e) => {
      const same = passwords.filter((p) => p.form === e.form);
      return (same.length === 1 || known.has(e) || auto(e).includes("current-password")) && !isNew(e, boxes);
    });
    let username;
    if (password) {
      const before = boxes.slice(0, boxes.indexOf(password)).filter((e) => isText(e) && !digits.includes(e) && e.form === password.form);
      username = before.find((e) => auto(e).includes("username")) ?? before.at(-1);
    } else if (!passwords.length) {
      // First page of a two-page sign-in.
      const loginPage = /log-?in|sign-?in|auth|sso/i.test(location.host + location.pathname);
      username = boxes.find((e) => isText(e) && !digits.includes(e) &&
        (auto(e).includes("username") || (loginPage && (e.type === "email" || /user|e-?mail|login/.test(words(e))))));
    }
    // Anything else the sign-in asks for before the password, such as an account ID.
    const extra = password
      ? boxes.slice(0, boxes.indexOf(password)).filter((e) => isText(e) && e !== username && !digits.includes(e) && e.form === password.form && !/search/i.test(words(e)))
      : [];
    return { username, password, code, digits, extra };
  }

  const kinds = (f) => ["username", "password", "code"].filter((k) => f[k]);

  // Everything the page calls a box, the best name first.
  function names(e) {
    const by = (e.getAttribute("aria-labelledby") ?? "").split(/\s+/).map((id) => id && document.getElementById(id)?.textContent);
    const out = [e.labels?.[0]?.textContent, ...by, e.getAttribute("aria-label"), e.placeholder];
    // Many forms put plain text next to the box instead of a real label.
    for (let p = e.parentElement, n = 0; p && n < 3 && p.querySelectorAll("input").length === 1; p = p.parentElement, n++) {
      const text = p.textContent.trim();
      if (text) {
        out.push(text);
        break;
      }
    }
    out.push(e.name, e.id);
    return [...new Set(out.map((t) => (t ?? "").replace(/\s+/g, " ").trim()).filter((t) => t && t.length <= 60))];
  }
  const want = (f) => ({ kinds: kinds(f), boxes: f.extra.slice(0, 20).map(names) });

  function put(e, value) {
    // Use the browser's own setter so page frameworks notice the change.
    e.focus();
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(e, value);
    e.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertText" }));
    e.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function fill(values, byHand) {
    if (!values) return false;
    const f = find();
    // A different name already typed means a different account; leave it all alone.
    if (!byHand && f.username?.value && values.username && f.username.value !== values.username) return false;
    let done = false;
    for (const k of ["username", "password", "code"]) {
      if (f[k] && values[k] && (byHand || !f[k].value)) {
        if (k === "code" && f.digits.length > 1) {
          if (values.code.length !== f.digits.length) continue;
          f.digits.forEach((e, n) => put(e, values.code[n]));
        } else put(f[k], values[k]);
        done = true;
      }
    }
    (values.extra ?? []).forEach((v, n) => {
      if (v && f.extra[n] && (byHand || !f.extra[n].value)) {
        put(f.extra[n], v);
        done = true;
      }
    });
    return done;
  }

  // Ask once for each set of boxes, so pages that redraw don't cause a flood.
  let asked = [];
  async function look() {
    const f = find();
    const now = [f.username, f.password, f.code, ...f.extra];
    if (!kinds(f).length || (now.length === asked.length && now.every((e, i) => e === asked[i]))) return;
    asked = now;
    try {
      fill(await chrome.runtime.sendMessage({ type: "page", ...want(f) }), false);
    } catch {
      // The extension was updated or removed; this copy is finished.
      watch.disconnect();
    }
  }

  let timer = 0;
  const soon = () => {
    if (!timer) timer = setTimeout(() => { timer = 0; look(); }, 150);
  };
  const watch = new MutationObserver(soon);
  watch.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["type", "style", "class", "hidden", "disabled"] });
  // Unlocking the app and coming back should fill a form that is already open.
  window.addEventListener("focus", () => { asked = []; soon(); }, { signal });

  const send = async (m) => {
    try {
      return await chrome.runtime.sendMessage(m);
    } catch {
      return null;
    }
  };

  // ---- anything drawn on the page ----
  // It lives in a closed shadow root the page can't read, in the browser's top
  // layer. It shows names and usernames, never passwords.

  const css = `
    :host { all: initial; }
    * { box-sizing: border-box; font: 14px/1.35 "Segoe UI", system-ui, sans-serif; }
    .box { --base: #14161b; --panel: #1b1e25; --raised: #272b35; --edge: #343a47; --text: #eceef2; --muted: #a3aab8; --spark: #ffb454; --bar: #565e6d;
      background: var(--panel); color: var(--text); border: 1px solid var(--edge); border-radius: 12px; box-shadow: 0 10px 30px #0006; padding: 5px; }
    .box.light { --base: #fbf9f5; --panel: #fbf9f5; --raised: #f1ece3; --edge: #dcd3c3; --text: #26231f; --muted: #5c554b; --spark: #985700; --bar: #b5aa98; box-shadow: 0 10px 30px #0003; }
    svg { display: block; width: 18px; height: 18px; flex: none; fill: none; stroke: currentColor; stroke-width: 1.7; stroke-linecap: round; stroke-linejoin: round; }
    button { border: 0; background: none; color: inherit; text-align: left; cursor: pointer; }
    button:focus-visible { outline: 2px solid var(--spark); }
    .list > button { display: flex; align-items: center; gap: 11px; width: 100%; height: 50px; border-radius: 8px; padding: 0 9px; }
    .list > button:hover, .list > button.on { background: var(--raised); }
    .list > button > span:nth-child(2) { flex: 1; min-width: 0; }
    .tile { flex: none; display: grid; place-items: center; width: 32px; height: 32px; border-radius: 9px; font-size: 15px; font-weight: 600; background: var(--bg, var(--raised)); color: var(--fg, var(--spark)); }
    .list > button.on .tile.plain, .list > button:hover .tile.plain { background: var(--edge); }
    .light .tile:not(.plain) { background: color-mix(in srgb, var(--fg) 55%, white); color: var(--bg); }
    .key { display: none; flex: none; padding: 1px 7px; font-size: 11.5px; color: var(--muted); border: 1px solid var(--bar); border-radius: 5px; }
    button.on .key { display: block; }
    b, small { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    b { font-weight: 600; } small { font-size: 12.5px; color: var(--muted); }
    mark { background: none; color: var(--spark); }
    .list { overflow-y: auto; }
    .list::-webkit-scrollbar { width: 10px; } .list::-webkit-scrollbar-track { background: transparent; }
    .list::-webkit-scrollbar-thumb { min-height: 36px; border: 3px solid transparent; border-radius: 5px; background: var(--bar) content-box; }
    .list::-webkit-scrollbar-thumb:hover { background-color: var(--muted); }
    .ask { width: 340px; padding: 15px; }
    .top { display: flex; align-items: center; gap: 12px; margin-bottom: 14px; } .top > div { min-width: 0; }
    .top b { font-size: 15px; } .top p { margin: 1px 0 0; font-size: 13px; color: var(--muted); overflow-wrap: anywhere; }
    .mark { width: 38px; height: 38px; stroke-linecap: butt; }
    .row { display: flex; gap: 7px; }
    .row button { flex: 1; padding: 8px 6px; border-radius: 8px; background: var(--raised); text-align: center; white-space: nowrap; }
    .row button:hover { background: var(--edge); }
    .row button.go { background: var(--spark); color: var(--base); font-weight: 600; } .row button.go:hover { background: color-mix(in srgb, var(--spark) 85%, white); }`;
  // A theme is a name, or a set of colors when the app follows the desktop's.
  const tint = (node, theme) => {
    for (const k of ["base", "panel", "raised", "edge", "text", "muted", "spark", "bar"]) {
      if (theme?.[k]) node.style.setProperty(`--${k}`, theme[k]); else node.style.removeProperty(`--${k}`);
    }
  };
  const shade = (theme) => (theme === "light" || (theme === "system" && matchMedia("(prefers-color-scheme: light)").matches) ? " light" : "");

  function layer(place) {
    const host = document.createElement("div");
    host.popover = "manual";
    host.style.cssText = `all:initial;position:fixed;inset:auto;margin:0;padding:0;border:0;background:none;overflow:visible;${place}`;
    const root = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = css;
    root.append(style);
    document.documentElement.append(host);
    host.showPopover();
    const born = performance.now();
    // A real click, on something the user has been able to see: not hidden,
    // faded out or covered by the page.
    const genuine = (e) => {
      if (!e.isTrusted || performance.now() - born < 250) return false;
      for (let n = host; n; n = n.parentElement) if (Number(getComputedStyle(n).opacity) < 0.9) return false;
      if (!host.checkVisibility({ visibilityProperty: true })) return false;
      return !e.clientX || document.elementFromPoint(e.clientX, e.clientY) === host;
    };
    return { host, root, genuine, close: () => host.remove() };
  }
  const el = (tag, text, cls) => {
    const e = document.createElement(tag);
    if (text) e.textContent = text;
    if (cls) e.className = cls;
    return e;
  };

  // Small pictures, the same as in the extension's window. The page's own rules
  // could block website icons here, so logins get their colored letter.
  const svg = (tag, props, ...kids) => {
    const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(props)) e.setAttribute(k, v);
    e.append(...kids);
    return e;
  };
  const ICONS = {
    passkey: "M8 11.5a4 4 0 1 0 0 8a4 4 0 1 0 0-8M11 12.7L19.5 4.2M15.5 8.2l3 3M18 5.7l2 2",
    lock: "M6.5 11h11A1.5 1.5 0 0 1 19 12.5v6a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 5 18.5v-6A1.5 1.5 0 0 1 6.5 11M8 11V8a4 4 0 0 1 8 0v3",
    dice: "M6.5 4h11A2.5 2.5 0 0 1 20 6.5v11a2.5 2.5 0 0 1-2.5 2.5h-11A2.5 2.5 0 0 1 4 17.5v-11A2.5 2.5 0 0 1 6.5 4M8.7 8.7v.01M15.3 8.7v.01M12 12v.01M8.7 15.3v.01M15.3 15.3v.01",
  };
  const TILES = [["#4a3416", "#ffc578"], ["#1c4034", "#8fe3bc"], ["#1d3a5c", "#9ccbff"], ["#522a31", "#ffb0b4"], ["#3a3160", "#cdbdff"], ["#3f401b", "#e3e08a"], ["#17434c", "#8fe2ee"]];
  function tile(name, picture) {
    const t = el("span", "", picture ? "tile plain" : "tile");
    if (picture) {
      t.append(svg("svg", { viewBox: "0 0 24 24" }, svg("path", { d: ICONS[picture] })));
      return t;
    }
    let h = 5381;
    for (const b of new TextEncoder().encode(name)) h = (Math.imul(h, 33) ^ b) >>> 0;
    const own = Array.isArray(theme?.tiles) ? theme.tiles : TILES;
    const [bg, fg] = own[(h >>> 3) % own.length];
    t.style.setProperty("--bg", bg);
    t.style.setProperty("--fg", fg);
    t.textContent = (name.match(/[\p{L}\p{N}]/u)?.[0] ?? "?").toUpperCase();
    return t;
  }
  const emblem = () => svg("svg", { viewBox: "0 0 64 64", class: "mark" },
    svg("circle", { cx: 32, cy: 32, r: 28, pathLength: 360, "stroke-dasharray": "96 24", transform: "rotate(-78 32 32)", stroke: "var(--text)", "stroke-width": 6.4 }),
    svg("circle", { cx: 32, cy: 32, r: 19, pathLength: 360, "stroke-dasharray": "140 40", transform: "rotate(-20 32 32)", stroke: "var(--bar)", "stroke-width": 4.2 }),
    svg("path", { d: "M32 23a5.8 5.8 0 0 1 2.4 11L36.8 42.2h-9.6L29.6 34A5.8 5.8 0 0 1 32 23", fill: "var(--spark)", stroke: "none" }));

  // ---- the list under a login box ----

  // Room for the browser's passkey message, in pixels.
  const PASSKEY = 72;
  let menu = null;
  function closeMenu() {
    latest++;
    menu?.close();
    menu = null;
  }

  // Where the list goes for a given number of rows. The browser shows its own
  // passkey message right under some boxes, and nothing on a page can go on top
  // of it, so the list opens above the box there, or below the message.
  function place(box, rows) {
    const at = box.getBoundingClientRect();
    const full = Math.min(rows * 50 + 12, 312);
    const width = Math.min(Math.max(at.width, 280), 420);
    const gap = auto(box).includes("webauthn") ? PASSKEY : 4;
    const over = at.top - 8;
    const under = innerHeight - at.bottom - gap - 4;
    const up = gap === PASSKEY ? over >= full || over > under : under < full && over > under;
    return {
      left: `${Math.max(4, Math.min(at.left, innerWidth - width - 4))}px`,
      width: `${width}px`,
      top: up ? "auto" : `${at.bottom + gap}px`,
      bottom: up ? `${innerHeight - at.top + 4}px` : "auto",
      height: `${Math.max(110, Math.min(full, up ? over : under))}px`,
    };
  }

  // What to offer for a box. `query` is what has been typed into a username box.
  async function choicesFor(box, query) {
    const f = find();
    if ((box.type === "password" && box !== f.password && !f.digits.includes(box)) || (box.type === "text" && newBox(box))) {
      theme = await send({ type: "theme" });
      const all = [...document.querySelectorAll("input")].filter((p) => visible(p) && p.form === box.form && (p === box || p.type === "password" || newBox(p)));
      const only = all.length === 1 && box.type === "password";
      return [{ picture: "dice", name: "Use a generated password", line: "You can save it afterwards", act: async () => {
        const g = await send({ type: "generate" });
        if (!g) return;
        for (const p of all) if (p.isConnected && !auto(p).includes("current-password")) put(p, g.password);
      } }, ...(only && !auto(box).includes("new-password") ? [{ picture: "lock", name: "Sign in instead", line: "Show the logins saved for this site", act: () => {
        known.add(box);
        setTimeout(() => openMenu(box));
      } }] : [])];
    }
    if (![f.username, f.password, ...f.digits, ...f.extra].includes(box)) return [];
    const r = await send({ type: "menu", query });
    theme = r?.theme;
    if (r?.state === "locked" || r?.state === "closed") return [{ picture: "lock", name: "Unlock Cryptarch", line: "Then click the box again", act: () => send({ type: "unlock" }) }];
    return [...await passkeys(query), ...(r?.logins ?? []).map((l) => ({
      ...l,
      login: true,
      line: l.protected ? `${l.line}, asks for your master password` : l.line,
      act: async () => {
        const v = await send({ type: "pick", item: l.id, ...want(find()) });
        if (v?.error) return v.error;
        fill(v, true);
      },
    }))];
  }

  // Passkeys for a page that is waiting for one.
  async function passkeys(query) {
    const keys = window.__cryptarchKeys;
    const wish = keys?.waiting;
    if (!wish) return [];
    const q = query.trim().toLowerCase();
    return ((await send({ type: "passkeys", wish })) ?? []).filter((k) => `${k.name} ${k.username}`.toLowerCase().includes(q)).map((k) => ({
      login: true, picture: "passkey", name: k.username || k.name, line: `Passkey for ${k.name}`,
      act: async () => {
        const r = await send({ type: "passkey", wish: { ...wish, pick: k.id } });
        if (!r?.passkey) return r?.error ? "Not signed in. Try again." : "That passkey is gone.";
        keys.waiting = null;
        keys.answer(wish.ask, r);
      },
    }));
  }

  const marked = (tag, text, at) => {
    const e = el(tag);
    const hit = new Set(at);
    e.append(...(hit.size ? [...text].map((c, n) => (hit.has(n) ? el("mark", c) : c)) : [text]));
    return e;
  };

  let theme;
  let latest = 0;
  async function openMenu(box, query = "") {
    const mine = ++latest;
    const choices = await choicesFor(box, query);
    // A newer keystroke or click has taken over, or the user has moved on.
    if (mine !== latest || document.activeElement !== box) return;
    // Copies up to 0.10.0 don't stop by themselves, but close their list on this.
    if (window.__cryptarchLate) dispatchEvent(new Event("resize"));
    if (!choices.length) return closeMenu();
    if (menu?.box !== box) {
      closeMenu();
      const m = layer("");
      const list = el("div", "", "box list");
      m.root.append(list);
      menu = { box, m, list, host: m.host, close: m.close };
    }
    const { m, list } = menu;
    list.className = `box list${shade(theme)}`;
    tint(list, theme);
    const { height, ...at } = place(box, choices.length);
    Object.assign(m.host.style, at);
    list.style.maxHeight = height;
    const buttons = choices.map((c) => {
      const b = el("button");
      b.tabIndex = -1;
      const line = marked("small", c.line, c.line_at);
      const text = el("span");
      text.append(marked("b", c.name, c.name_at), line);
      b.append(tile(c.name, c.picture), text, el("span", "Enter", "key"));
      const go = async () => {
        const problem = await c.act();
        if (problem) line.textContent = problem;
        else closeMenu();
      };
      b.addEventListener("mousedown", (e) => e.preventDefault()); // keep focus in the box
      b.addEventListener("click", (e) => m.genuine(e) && go());
      return { b, go };
    });
    list.replaceChildren(...buttons.map((x) => x.b));
    list.scrollTop = 0;
    // Nothing is chosen until the user presses Tab or Down, so Enter still submits.
    let on = -1;
    // Tab steps through logins like the Down key; Shift+Tab and Ctrl+P go back.
    // Other lists, such as the one that offers to unlock, leave these to the page.
    const cycles = choices.some((c) => c.login);
    const step = (e) => {
      if (e.key === "ArrowDown") return 1;
      if (e.key === "ArrowUp") return -1;
      if (!cycles || e.altKey || e.metaKey) return 0;
      if (e.key === "Tab" && !e.ctrlKey) return e.shiftKey ? -1 : 1;
      return e.ctrlKey && !e.shiftKey && e.key.toLowerCase() === "p" ? -1 : 0;
    };
    menu.key = (e) => {
      if (e.key === "Escape") closeMenu();
      else if (step(e)) {
        on = step(e) > 0 ? (on + 1) % buttons.length : (on <= 0 ? buttons.length : on) - 1;
        buttons.forEach((x, n) => x.b.classList.toggle("on", n === on));
        buttons[on].b.scrollIntoView({ block: "nearest" });
      } else if (e.key === "Enter" && on >= 0 && m.genuine(e)) buttons[on].go();
      else return;
      e.preventDefault();
      e.stopImmediatePropagation();
    };
  }

  const isBox = (e) => e instanceof HTMLInputElement && (isText(e) || e.type === "password" || e.type === "number");
  const on = (type, work, capture = false) => addEventListener(type, (e) => cutOff() || work(e), { capture, signal });
  let tabbed = 0;
  on("click", (e) => {
    if (e.isTrusted && isBox(e.target) && menu?.box !== e.target) openMenu(e.target);
  }, true);
  on("keydown", (e) => {
    if (!e.isTrusted) return;
    tabbed = e.key === "Tab" ? performance.now() : 0;
    if (menu) menu.key(e);
    else if (e.key === "ArrowDown" && isBox(e.target)) openMenu(e.target);
    if (e.key === "Enter" && isBox(e.target)) submitted(e.target.form);
  }, true);
  // Moving on with the keyboard offers a new password as a click does.
  on("focusin", (e) => {
    if (e.isTrusted && performance.now() - tabbed < 500 && isBox(e.target) && newBox(e.target)) openMenu(e.target);
  }, true);
  on("focusout", (e) => {
    if (menu?.box === e.target && document.hasFocus()) closeMenu();
  }, true);
  on("input", (e) => {
    if (!e.isTrusted || !isBox(e.target)) return;
    // Typing a name narrows the list. What is typed into any other box,
    // passwords above all, is never used as a search.
    if (e.target.type !== "password" && e.target === find().username) openMenu(e.target, e.target.value);
    else closeMenu();
  }, true);
  on("pointerdown", (e) => {
    if (menu && e.target !== menu.host && e.target !== menu.box) closeMenu();
  }, true);
  on("scroll", (e) => {
    if (menu && e.target !== menu.host) closeMenu();
  }, true);
  on("resize", (e) => e.isTrusted && closeMenu());

  // ---- offering to save ----

  let lastSent = "";
  function submitted(form) {
    const boxes = [...(form ?? document).querySelectorAll("input")];
    // A one-time code is never something to save.
    const { digits } = find();
    // On sign-up and change forms the new password is the last one filled in.
    const passwords = boxes.filter((e) => e.type === "password" && e.value && !digits.includes(e) && !auto(e).includes("one-time-code"));
    const fresh = passwords.filter((e) => auto(e).includes("new-password"));
    const password = (fresh.at(-1) ?? passwords.at(-1))?.value ?? "";
    const first = passwords.length ? boxes.indexOf(passwords[0]) : boxes.length;
    // Two-page sign-ins often repeat the name in a hidden box on the second page.
    const texts = boxes.slice(0, first).filter((e) => (isText(e) || e.type === "hidden") && e.value && !digits.includes(e));
    const name = texts.find((e) => auto(e).includes("username")) ?? texts.findLast((e) => e.type !== "hidden" && /\b(user ?name|user ?id|login|e ?mail)\b/.test(plain(names(e).join(" ")))) ?? texts.filter((e) => e.type !== "hidden").at(-1) ?? find().username;
    const username = name?.value ?? "";
    if (!password && !(username && name === find().username)) return;
    const others = password ? boxes.slice(0, first).filter((e) => isText(e) && visible(e) && e !== name && e.value && !digits.includes(e) && !auto(e).includes("one-time-code") && !/search/i.test(words(e))) : [];
    const extras = others.slice(0, 5).map((e) => ({ label: names(e)[0] ?? "", names: names(e), value: e.value }));
    const key = JSON.stringify([username, password, extras]);
    if (key === lastSent) return;
    lastSent = key;
    // A sign-in usually loads a new page, which asks for the offer itself.
    // This covers pages that stay put.
    send({ type: "typed", username, password, extras }).then((o) => o && setTimeout(() => offer(), 1200));
  }
  on("submit", (e) => submitted(e.target), true);
  on("click", (e) => {
    const b = e.isTrusted && e.target instanceof Element && e.target.closest("button, input[type=submit], input[type=button], [role=button]");
    if (b && document.querySelector("input[type=password], input[autocomplete~=username]")) submitted(b.closest("form"));
  }, true);

  let asking = false;
  async function offer() {
    if (window !== top || asking) return;
    const o = await send({ type: "offer" });
    if (!o) return;
    asking = true;
    const l = layer("top:14px;right:14px;");
    const box = el("div", "", `box ask${shade(o.theme)}`);
    tint(box, o.theme);
    const text = el("p", o.update ? `${o.name}${o.username ? ` (${o.username})` : ""}` : `${o.username || "No username"} on ${o.host}`);
    const row = el("div", "", "row");
    const done = () => {
      asking = false;
      l.close();
    };
    for (const [label, answer] of [[o.update && !o.extra ? "Update" : "Save", "save"], ["Not now", "no"], ["Never here", "never"]]) {
      const b = el("button", label, answer === "save" ? "go" : "");
      b.addEventListener("click", async (e) => {
        if (!l.genuine(e)) return;
        const r = await send({ type: "answer", answer });
        if (r?.error) text.textContent = r.error;
        else if (answer === "save") {
          head.replaceChildren(emblem(), el("b", "Saved in Cryptarch"));
          head.style.margin = "0";
          row.remove();
          setTimeout(done, 1500);
        } else done();
      });
      row.append(b);
    }
    const head = el("div", "", "top");
    const about = el("div");
    about.append(el("b", o.extra ? `Save the ${o.extra} too?` : o.update ? "Update this password?" : "Save this login?"), text);
    head.append(emblem(), about);
    box.append(head, row);
    l.root.append(box);
  }

  chrome.runtime.onMessage.addListener((m, sender, reply) => {
    if (sender.id !== chrome.runtime.id || sender.tab) return;
    if (m.type === "scan") reply(want(find()));
    if (m.type === "offer") offer();
    if (m.type === "fill") reply(m.origin === location.origin && fill(m.values, true));
  });

  look();
  offer();
})();
