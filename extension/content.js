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
      hideAccessory();
      watch.disconnect();
      closeMenu();
    }
    return true;
  };

  let config = { mappings: {}, inline: true };
  const fieldKey = (e) => {
    const label = e.id || e.name || e.getAttribute("aria-label") || e.placeholder;
    return label && label.length <= 100 ? [location.pathname, e.tagName, label].join("|") : "";
  };
  const mapped = (e) => config.mappings?.[fieldKey(e)];
  const words = (e) => `${e.name} ${e.id} ${e.placeholder} ${e.getAttribute("aria-label") ?? ""}`.toLowerCase();
  const auto = (e) => (e.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/);
  const visible = (e) => {
    if (e.disabled || e.readOnly) return false;
    const r = e.getBoundingClientRect();
    return r.width > 20 && r.height > 8 && e.checkVisibility({ opacityProperty: true, visibilityProperty: true });
  };
  const isText = (e) => e !== revealed && ["text", "email", "tel", ""].includes(e.type);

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
    const area = e.form ?? e.closest("[role=dialog], main, [role=main]") ?? e.getRootNode();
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
    return isNew(e, [...e.getRootNode().querySelectorAll("input")].filter(visible));
  };

  const cardTokens = new Map([
    ["cc-number", "number"], ["cc-name", "cardholderName"], ["cc-csc", "code"],
    ["cc-exp", "expiry"], ["cc-exp-month", "expMonth"], ["cc-exp-year", "expYear"],
  ]);
  const cardNumberLabel = (label) => /\b(?:credit ?card|card|cc) ?(?:number|num|no)\b/.test(label);
  function cardField(e) {
    if (mapped(e)) return ["number", "expiry"].includes(mapped(e)) ? mapped(e) : undefined;
    for (const token of auto(e)) if (cardTokens.has(token)) return cardTokens.get(token);
    const before = e.previousElementSibling;
    const caption = before?.matches("label, span, legend") ? before.textContent : "";
    const label = plain([...names(e), caption].join(" "));
    if (/\b(gift|loyalty|membership|reward) ?card/.test(label)) return;
    if (/\b(?:ccnum|card pan|cardnumber|creditcardnumber|encryptedcardnumber)\b/.test(label) || /^(?:credit|debit) card$/.test(label)) return "number";
    if (/\b(?:securitycode|cardcode|cvn|card cid|cv2|encryptedsecuritycode)\b/.test(label)) return "code";
    if (/\b(?:exp|expiry|expiration) ?(?:date ?)?(?:mm|mo)\b/.test(label)) return "expMonth";
    if (/\b(?:exp|expiry|expiration) ?(?:date ?)?(?:yy|yyyy|yr)\b/.test(label)) return "expYear";
    if (cardNumberLabel(label)) return "number";
    if (/\b(?:cvv2?|cvc2?|csc|card security code|card verification (?:value|code))\b/.test(label)) return "code";
    if (/\bsecurity code\b/.test(label) && [...(e.form ?? document).querySelectorAll("input")].some((p) =>
      p.form === e.form && (auto(p).includes("cc-number") || cardNumberLabel(plain(names(p).join(" ")))))) return "code";
    if (/\b(?:card ?holder(?: name)?|name on (?:the )?card)\b/.test(label)) return "cardholderName";
    if (/\bexp(?:iry|iration)? ?month\b/.test(label)) return "expMonth";
    if (/\bexp(?:iry|iration)? ?year\b/.test(label)) return "expYear";
    if (/\b(?:expiry|expiration|exp ?date|cc exp|mm\s*\/\s*yy(?:yy)?)\b/.test(label)) return "expiry";
  }

  const skipped = new WeakMap();
  function fillCard(box, card) {
    if (!box.isConnected || !visible(box) || cardField(box) !== "number") return "Select the card number field again.";
    const number = card.number?.replace(/\D/g, "");
    if (!number) return "This card has no number.";
    const area = box.form ?? box.closest('[role="dialog"], dialog') ?? document;
    const fields = [...area.querySelectorAll("input, select")].filter((e) => e.form === box.form && visible(e));
    const brand = /^4/.test(number) ? /visa/i : /^(5[1-5]|2[2-7])/.test(number) ? /master ?card/i : /^3[47]/.test(number) ? /amex|american express/i : null;
    const radio = brand && [...area.querySelectorAll('input[type="radio"]')].find((e) =>
      e.form === box.form && !e.disabled && e.checkVisibility({ opacityProperty: true, visibilityProperty: true }) &&
      brand.test([e.labels?.[0]?.textContent, e.getAttribute("aria-label"), e.value].join(" ")));
    if (radio && !radio.checked) radio.click();
    if (!box.isConnected || !visible(box)) return "Select the card number field again.";
    put(box, number);
    if (box.value.replace(/\D/g, "") !== number) return "Check the card number.";
    for (const e of fields) {
      if (e === box || !e.isConnected || !visible(e)) continue;
      const key = cardField(e);
      if (!key || key === "number") continue;
      tryCardDetail(e, key, card);
    }
  }

  function tryCardDetail(e, key, card) {
    const ok = putCardDetail(e, key, card);
    const missing = key === "expiry" ? !card.expMonth || !card.expYear : !card[key];
    if (ok) skipped.delete(e);
    else skipped.set(e, missing ? "Missing from the selected card" : "No matching option or format");
    return ok;
  }

  function putCardDetail(e, key, card) {
    const month = card.expMonth && card.expMonth.padStart(2, "0");
    const year = card.expYear?.replace(/^(\d\d)$/, "20$1");
    let value = card[key];
    if (key === "expMonth") value = month;
    if (key === "expYear") value = e.maxLength === 2 ? year?.slice(-2) : year;
    if (key === "expiry" && month && year) {
      const long = [6, 7].includes(e.maxLength) || /yyyy/i.test(e.placeholder);
      const separator = [4, 6].includes(e.maxLength) || e.type === "number" ? "" : "/";
      value = e.type === "month" ? `${year}-${month}` : month + separator + (long ? year : year.slice(-2));
    }
    if (!value) return false;
    if (e instanceof HTMLSelectElement) {
      if (key !== "expMonth" && key !== "expYear") return false;
      const matches = (s) => s.trim() && (key === "expYear" ? [year, year.slice(-2)].includes(s.trim()) : Number(s) === Number(month));
      const options = [...e.options].filter((o) => !o.disabled && o.value);
      const option = options.find((o) => matches(o.text)) ?? options.find((o) => matches(o.value)) ??
        (key === "expMonth" && options.length === 12 && options[Number(month) - 1]);
      if (!option) return false;
      e.value = option.value;
      e.dispatchEvent(new Event("input", { bubbles: true }));
      e.dispatchEvent(new Event("change", { bubbles: true }));
      return e.value === option.value;
    }
    if (!isBox(e) && e.type !== "month") return false;
    put(e, value, false);
    return key === "expiry" ? e.value.replace(/\D/g, "") === value.replace(/\D/g, "") : e.value === value;
  }

  async function cardChoices(box) {
    const numbers = [...(box.form ?? document).querySelectorAll("input")].filter((e) => e.form === box.form && visible(e) && cardField(e) === "number");
    const number = cardField(box) === "number" ? box : numbers.length === 1 ? numbers[0] : null;
    if (!number) return [];
    const r = await send({ type: "cards" });
    theme = r?.theme;
    if (r?.state === "locked" || r?.state === "closed") return [{ picture: "lock", name: "Unlock Cryptarch", line: "Then click the card number again", act: () => send({ type: "unlock" }) }];
    return (r?.rows ?? []).map((row) => ({
      picture: "card", name: row.name, line: row.line || "Saved card",
      act: async () => {
        const result = await send({ type: "pick_card", item: row.id });
        if (!result?.card) return result?.error || "Open or update Cryptarch and try again.";
        if (menu?.box !== box) return;
        return fillCard(number, result.card);
      },
    }));
  }

  const identityTokens = new Map(Object.entries({
    name: "fullName", "given-name": "firstName", "additional-name": "middleName", "family-name": "lastName",
    organization: "company", email: "email", tel: "phone", "tel-national": "phone",
    "street-address": "street", "address-line1": "address1", "address-line2": "address2", "address-line3": "address3",
    "address-level2": "city", "address-level1": "state", "postal-code": "postalCode", country: "country", "country-name": "country",
  }));
  const identityLabels = [
    [/\b(first|given) ?name\b/, "firstName"], [/\bmiddle ?name\b/, "middleName"],
    [/\b(last ?name|family ?name|surname)\b/, "lastName"], [/\b(full ?name|your name)\b|^name$/, "fullName"],
    [/\be ?mail\b/, "email"], [/\b(phone|mobile|telephone|tel)\b/, "phone"],
    [/\b(company|organization)\b/, "company"], [/\b(city|town|locality)\b/, "city"],
    [/\b(state|province|region)\b/, "state"], [/\b(zip|postal|post) ?(code)?\b/, "postalCode"],
    [/\bcountry\b/, "country"], [/\b(address ?(line ?)?2|apartment|suite|unit)\b/, "address2"],
    [/\baddress ?(line ?)?3\b/, "address3"], [/\b(street|address)\b/, "address1"],
  ];
  function identityField(e) {
    if (mapped(e)) return [...identityTokens.values()].includes(mapped(e)) ? mapped(e) : undefined;
    if (!(isText(e) || e instanceof HTMLSelectElement || e instanceof HTMLTextAreaElement)) return;
    for (const token of auto(e)) if (identityTokens.has(token)) return identityTokens.get(token);
    if (e.type === "email") return "email";
    if (e.type === "tel") return "phone";
    for (const name of names(e)) {
      const label = plain(name).trim();
      if (/password|user ?name|card|security|verification|coupon|promo|search/.test(label)) return;
      const match = identityLabels.find(([pattern]) => pattern.test(label));
      if (match) return match[1];
    }
  }
  const section = (e) => auto(e).filter((t) => /^(section-|shipping$|billing$)/.test(t)).join(" ");
  const identityFilled = new WeakSet();
  function fillIdentity(box, data) {
    if (!box.isConnected || !visible(box) || !identityField(box)) return "Select the field again.";
    const area = box.form ?? box.closest('dialog, [role="dialog"], [role="form"]') ?? document;
    const values = { ...data, fullName: [data.firstName, data.middleName, data.lastName].filter(Boolean).join(" "),
      street: [data.address1, data.address2, data.address3].filter(Boolean).join("\n") };
    const fields = [box, ...area.querySelectorAll("input,textarea,select")];
    let filled = false;
    for (const e of new Set(fields)) {
      if (e.form !== box.form || !visible(e) || cardField(e)) continue;
      const key = identityField(e);
      if (!key) continue;
      skipped.delete(e);
      if (section(e) !== section(box)) {
        skipped.set(e, "Different billing or shipping section");
        continue;
      }
      if (e !== box && e.value) {
        skipped.set(e, "Kept the existing entry");
        continue;
      }
      const value = values[key];
      if (!value) {
        skipped.set(e, "Missing from the selected identity");
        continue;
      }
      if (e instanceof HTMLSelectElement) {
        const match = [...e.options].find((o) => !o.disabled && [o.text, o.value].some((t) => t.trim().toLowerCase() === value.trim().toLowerCase()));
        if (!match) {
          skipped.set(e, "No matching dropdown option");
          continue;
        }
        e.value = match.value;
        e.dispatchEvent(new Event("input", { bubbles: true }));
        e.dispatchEvent(new Event("change", { bubbles: true }));
      } else {
        identityFilled.add(e);
        put(e, value, false);
      }
      if (!e.value) skipped.set(e, "The page rejected the value");
      filled ||= !!e.value;
    }
    if (!filled) return "No matching details saved for these fields.";
  }
  async function identityChoices(box) {
    const r = await send({ type: "identities" });
    if (r?.theme) theme = r.theme;
    if (r?.state === "locked" || r?.state === "closed") return [unlockChoice()];
    return (r?.rows ?? []).map((row) => ({
      picture: "person", name: row.name, line: row.line || "Fill identity",
      act: async () => {
        const result = await send({ type: "pick_identity", item: row.id });
        if (!result?.identity) return result?.error || "Open or update Cryptarch and try again.";
        if (menu?.box === box) return fillIdentity(box, result.identity);
      },
    }));
  }
  const unlockChoice = () => ({ picture: "lock", name: "Unlock Cryptarch", line: "Then click the box again", act: () => send({ type: "unlock" }) });

  // At the document boundary the browser reports the host, not the input.
  function focused() {
    let e = document.activeElement;
    while (e?.shadowRoot?.activeElement) e = e.shadowRoot.activeElement;
    return e;
  }

  // Keep unrelated components separate, especially inputs with no form owner.
  function find() {
    const active = focused();
    const preferred = isBox(active) ? active.getRootNode() : document;
    let best = findIn(preferred);
    if (preferred !== document) {
      if (kinds(best).length) return best;
      best = findIn(document);
    }
    for (const root of roots) {
      if (best.password) break;
      if (!root.host.isConnected) continue;
      const fields = findIn(root);
      if (fields.password || !kinds(best).length) best = fields;
    }
    return best;
  }

  function findIn(root) {
    const boxes = [...root.querySelectorAll("input")].filter((e) => visible(e) && !cardField(e));
    // Reddit wraps each login input in its own component and fieldset.
    // Only join an unambiguous, explicitly marked pair in the same form.
    const form = root.host?.closest("faceplate-form");
    if (form && boxes.length === 1 && !boxes[0].form) {
      const candidates = [];
      for (const host of form.querySelectorAll("faceplate-text-input")) {
        if (host.closest("faceplate-form") !== form || !host.shadowRoot) continue;
        for (const input of host.shadowRoot.querySelectorAll("input")) {
          if (!input.form && visible(input) && !cardField(input) &&
              (input.type === "password" || (isText(input) && auto(input).includes("username")))) candidates.push(input);
        }
      }
      const [user, pass] = candidates;
      if (candidates.length === 2 && candidates.includes(boxes[0]) && isText(user) &&
          pass.type === "password" && auto(pass).includes("current-password")) {
        boxes.splice(0, 1, user, pass);
      }
    }
    const mappedCode = boxes.find((e) => mapped(e) === "code");
    const digits = mappedCode ? [mappedCode] : findCode(boxes);
    const code = digits[0];
    const passwords = boxes.filter((e) => (e.type === "password" || e === revealed) && !digits.includes(e));
    // Sign-up and change-password forms are not logins.
    const password = passwords.find((e) => mapped(e) === "password") ?? passwords.find((e) => {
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
    username = boxes.find((e) => mapped(e) === "username" && isText(e)) ?? username;
    // Anything else the sign-in asks for before the password, such as an account ID.
    const extra = password
      ? boxes.slice(0, boxes.indexOf(password)).filter((e) => isText(e) && e !== username && !digits.includes(e) && e.form === password.form && !/search/i.test(words(e)))
      : [];
    return { username, password, code, digits, extra };
  }

  const kinds = (f) => ["username", "password", "code"].filter((k) => f[k]);

  // Everything the page calls a box, the best name first.
  function names(e) {
    const by = (e.getAttribute("aria-labelledby") ?? "").split(/\s+/).map((id) => id && e.getRootNode().getElementById(id)?.textContent);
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

  function put(e, value, focus = true) {
    if (focus) e.focus();
    // Use the browser's own setter so page frameworks notice the change.
    Object.getOwnPropertyDescriptor(e instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype, "value").set.call(e, value);
    e.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertText" }));
    e.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function sameFields(a, b) {
    const fields = (f) => [f.username, f.password, ...f.digits, ...f.extra];
    const before = fields(a), after = fields(b);
    return before.length === after.length && before.every((box, i) => box === after[i]);
  }

  function fill(values, byHand, f = find()) {
    if (!values) return false;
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
      const values = await chrome.runtime.sendMessage({ type: "page", ...want(f) });
      if (values && sameFields(f, find())) fill(values, false, f);
    } catch {
      // The extension was updated or removed; this copy is finished.
      watch.disconnect();
    }
  }

  let timer = 0;
  const soon = () => {
    if (!timer) timer = setTimeout(() => { timer = 0; look(); }, 150);
  };
  // Document observers cannot see mutations inside a shadow root. Discover
  // hosts once, then inspect only inserted subtrees and newly focused roots.
  const roots = new Set();
  const watch = new MutationObserver((records) => {
    for (const record of records) {
      for (const node of record.addedNodes) {
        if (node instanceof Element && node.isConnected) discover(node);
      }
    }
    for (const root of roots) if (!root.host.isConnected) roots.delete(root);
    soon();
  });
  const options = { childList: true, subtree: true, attributes: true, attributeFilter: ["type", "style", "class", "hidden", "disabled"] };
  function observeRoot(root) {
    if (!root || roots.has(root)) return;
    roots.add(root);
    watch.observe(root, options);
    discover(root);
  }
  function discover(node) {
    observeRoot(node.shadowRoot);
    for (const child of node.querySelectorAll("*")) observeRoot(child.shadowRoot);
  }
  watch.observe(document.documentElement, options);
  discover(document.documentElement);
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
    eye: "M2 12Q12 -3 22 12Q12 27 2 12M9 12a3 3 0 1 0 6 0a3 3 0 1 0 -6 0",
    person: "M12 4a4 4 0 1 0 0 8a4 4 0 1 0 0-8M5 21a7 7 0 0 1 14 0",
    card: "M3 5h18v14H3zM3 10h18M6 15h4",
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
    const field = cardField(box);
    if (field) return window.isSecureContext && (field === "number" || field === "cardholderName" || field === "code" || field === "expiry") ?
      cardChoices(box) : [];
    const f = findIn(box.getRootNode());
    if ((box.type === "password" && box !== f.password && !f.digits.includes(box)) || (box.type === "text" && newBox(box))) {
      theme = await send({ type: "theme" });
      const all = [...box.getRootNode().querySelectorAll("input")].filter((p) => visible(p) && !cardField(p) && p.form === box.form && (p === box || p.type === "password" || newBox(p)));
      const recent = await send({ type: "recent" });
      if (recent?.disabled) return [];
      const only = all.length === 1 && box.type === "password";
      const insert = (request) => async () => {
        const g = await send(request);
        if (menu?.box !== box) return;
        if (!g?.password) return g?.error ?? "Can't generate here. Try opening the page directly.";
        // Fill the selected field first. Focusing another field can trigger validation.
        if (!box.isConnected || !visible(box) || auto(box).includes("current-password")) return "Select the new password field again.";
        put(box, g.password);
        if (box.value !== g.password) return "The page rejected the password. Check its requirements.";
        for (const p of all) {
          if (p !== box && p.isConnected && visible(p) && !cardField(p) && p.form === box.form && !auto(p).includes("current-password")) put(p, g.password);
        }
      };
      return [{ picture: "dice", name: "Use a generated password", line: "Saved in Generator history", act: insert({ type: "generate" }) },
        ...(recent?.recent ? [{ picture: "lock", name: "Reuse last generated password", line: recent.when, act: insert({ type: "recover", item: recent.recent }) }] : []),
        ...(only && !auto(box).includes("new-password") ? [{ picture: "lock", name: "Sign in instead", line: "Show the logins saved for this site", act: () => {
        known.add(box);
        setTimeout(() => openMenu(box));
      } }] : [])];
    }
    const identities = window.isSecureContext && identityField(box) && !f.digits.includes(box) && !query ? await identityChoices(box) : [];
    if (config.aliases && !config.disabled && identityField(box) === "email" && window.isSecureContext && !query) {
      identities.push({ name: "Create email alias", line: "Use the mailbox configured in settings", picture: "person", act: async () => {
        const result = await send({ type: "alias" });
        if (!result?.address) return result?.error || "Cannot create an alias here.";
        if (focused() === box && visible(box)) put(box, result.address);
      } });
    }
    if (![f.username, f.password, ...f.digits, ...f.extra].includes(box)) return identities;
    const r = await send({ type: "menu", query });
    theme = r?.theme;
    if (r?.disabled) return [];
    if (r?.similar) return [{ picture: "lock", name: "Possible lookalike site", line: `Check ${location.hostname} against ${r.similar}`, act: () => null }];
    if (r?.state === "locked" || r?.state === "closed") return [{ picture: "lock", name: "Unlock Cryptarch", line: "Then click the box again", act: () => send({ type: "unlock" }) }];
    return [...await passkeys(query), ...(r?.logins ?? []).map((l) => ({
      ...l,
      login: true,
      line: l.protected ? `${l.line}, asks for your master password` : l.line,
      act: async () => {
        const v = await send({ type: "pick", item: l.id, ...want(f) });
        if (v?.error) return v.error;
        if (focused() === box && visible(box) && sameFields(f, findIn(box.getRootNode()))) fill(v, true, f);
      },
    })), ...identities];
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
  async function openMenu(box, query = "", provided) {
    const mine = ++latest;
    const choices = provided ?? await choicesFor(box, query);
    // A newer keystroke or click has taken over, or the user has moved on.
    if (mine !== latest || focused() !== box) return;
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

  const isBox = (e) => e instanceof HTMLTextAreaElement || e instanceof HTMLInputElement && (isText(e) || e.type === "password" || e.type === "number");
  const on = (type, work, capture = false) => addEventListener(type, (e) => cutOff() || work(e, e.composedPath()[0]), { capture, signal });
  let tabbed = 0;
  on("click", (e, target) => {
    if (!accessory && e.isTrusted && isBox(target)) fieldButtons(target);
    if (e.isTrusted && isBox(target) && menu?.box !== target) openMenu(target);
  }, true);
  on("keydown", (e, target) => {
    if (!e.isTrusted) return;
    tabbed = e.key === "Tab" ? performance.now() : 0;
    if (menu) menu.key(e);
    else if (e.key === "ArrowDown" && isBox(target)) openMenu(target);
    if (e.key === "Enter" && isBox(target)) submitted(target.form ?? target.getRootNode());
  }, true);
  // Moving on with the keyboard offers a new password as a click does.
  on("focusin", (e, target) => {
    if (e.isTrusted && performance.now() - tabbed < 500 && isBox(target) && newBox(target)) openMenu(target);
  }, true);
  on("focusout", (e, target) => {
    if (menu?.box === target && document.hasFocus()) closeMenu();
  }, true);
  on("input", (e, target) => {
    if (!e.isTrusted || !isBox(target)) return;
    skipped.delete(target);
    // Typing a name narrows the list. What is typed into any other box,
    // passwords above all, is never used as a search.
    if (target.type !== "password" && target === find().username) openMenu(target, target.value);
    else closeMenu();
  }, true);
  on("pointerdown", (e, target) => {
    if (menu && target !== accessory && target !== menu.host && target !== menu.box) closeMenu();
  }, true);
  on("scroll", (e) => {
    if (menu && e.target !== menu.host) closeMenu();
  }, true);
  on("resize", (e) => e.isTrusted && closeMenu());

  // Only the focused field gets buttons. Never rewrite the page's layout.
  let accessory, revealed, contextBox;
  function hideAccessory() {
    if (revealed?.type === "text") revealed.type = "password";
    revealed = null;
    accessory?.remove();
    accessory = null;
  }
  function togglePassword(e) {
    if (e === revealed) {
      e.type = "password";
      revealed = null;
    } else if (e.type === "password") {
      revealed = e;
      e.type = "text";
    }
  }
  function fieldButtons(box) {
    hideAccessory();
    if (!isBox(box) || !config.inline || config.disabled || !visible(box)) return;
    const f = findIn(box.getRootNode());
    if (!(box.type === "password" || cardField(box) || identityField(box) || mapped(box) || [f.username, f.code].includes(box))) return;
    const r = box.getBoundingClientRect();
    if (r.width < 100 || r.height < 18) return;
    const size = Math.min(24, r.height - 2);
    const host = document.createElement("div");
    host.style.cssText = `all:initial;position:fixed;z-index:2147483646;right:${innerWidth - r.right + 4}px;top:${r.top + (r.height - size) / 2}px`;
    const root = host.attachShadow({ mode: "closed" });
    const add = (title, name, action) => {
      const b = el("button");
      b.title = title;
      b.setAttribute("aria-label", title);
      b.tabIndex = -1;
      b.style.cssText = `all:initial;display:inline-grid;place-items:center;cursor:pointer;background:#29263b;color:#ffce64;border-radius:6px;margin-left:3px;width:${size}px;height:${size}px`;
      b.append(svg("svg", { width: size * .75, height: size * .75, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 1.8 }, svg("path", { d: ICONS[name] })));
      b.addEventListener("mousedown", (e) => e.preventDefault());
      b.addEventListener("click", (e) => {
        if (e.isTrusted && focused() === box && document.elementFromPoint(e.clientX, e.clientY) === host) action();
      });
      root.append(b);
    };
    if (box.type === "password" && !box.parentNode?.querySelector('button[aria-label*="password" i], [title*="show password" i]')) {
      add("Show or hide password", "eye", () => togglePassword(box));
    }
    add("Open Cryptarch", "lock", () => menu?.box === box ? closeMenu() : openMenu(box));
    document.documentElement.append(host);
    accessory = host;
  }
  on("focusin", (e, target) => {
    if (e.isTrusted) {
      const root = target.getRootNode();
      if (root instanceof ShadowRoot && !roots.has(root)) {
        observeRoot(root);
        soon();
      }
      fieldButtons(target);
    }
  }, true);
  on("focusout", hideAccessory, true);
  on("blur", hideAccessory);
  on("scroll", (e, target) => { if (target !== menu?.host) hideAccessory(); }, true);
  on("resize", hideAccessory);
  on("contextmenu", (e, target) => {
    contextBox = e.isTrusted && isBox(target) && visible(target) ? target : null;
  }, true);

  const notice = (box, text) => openMenu(box, "", [{ name: "Cryptarch", line: text, act: () => null }]);
  async function fieldAction(m) {
    const box = contextBox;
    contextBox = null;
    if (!box?.isConnected || !visible(box) || m.origin !== location.origin) return;
    box.focus();
    closeMenu();
    if (m.action === "toggle") return togglePassword(box);
    if (m.action.startsWith("map:")) {
      const key = fieldKey(box);
      if (!key) return notice(box, "This field needs a stable name, ID or label.");
      const role = m.action.slice(4);
      if (role === "password" && box.type !== "password") return notice(box, "Choose a masked password field.");
      const mappings = await send({ type: "map_field", key, role });
      if (mappings) config.mappings = mappings;
      return notice(box, mappings ? (role === "clear" ? "Mapping removed" : "Saved for this site") : "Could not save this mapping.");
    }
    if (m.disabled) return notice(box, "Autofill is disabled on this site.");
    if (m.action === "alias") {
      if (!isText(box)) return notice(box, "Choose an email or text field.");
      const result = await send({ type: "alias" });
      if (result?.address && focused() === box) put(box, result.address);
      else notice(box, result?.error || "Use an HTTPS page for aliases.");
      return;
    }
    const field = m.action;
    if (field === "password" && box.type !== "password") return notice(box, "Choose a masked password field.");
    const r = await send({ type: "menu", query: "" });
    if (r?.similar) return notice(box, "Possible lookalike of " + r.similar);
    if (r?.state === "locked") return openMenu(box, "", [unlockChoice()]);
    if (!r?.logins?.length) return notice(box, "No matching logins for this site.");
    return openMenu(box, "", r.logins.map((l) => ({ ...l, login: true, act: async () => {
      const result = await send({ type: "pick", item: l.id, kinds: [field], boxes: [] });
      if (!result?.[field]) return result?.error || "No saved value for this field.";
      if (focused() === box && visible(box) && (field !== "password" || box.type === "password")) put(box, result[field]);
    } })));
  }

  const dragType = "application/x-cryptarch";
  on("dragover", (e, target) => {
    if (e.isTrusted && isBox(target) && e.dataTransfer?.types.includes(dragType)) e.preventDefault();
  }, true);
  on("drop", async (e, target) => {
    const box = target;
    if (!e.isTrusted || !isBox(box) || !e.dataTransfer?.types.includes(dragType)) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    const [field, token] = e.dataTransfer.getData(dragType).split(":");
    if (!visible(box) || !token || !["password", "username"].includes(field)) return;
    box.focus();
    if (field === "password" && box.type !== "password") return notice(box, "Drop passwords into masked fields.");
    const result = await send({ type: "drop", token, field });
    if (!result?.[field]) return notice(box, result?.error || "Drag from a matching login on this site.");
    if (focused() === box && visible(box) && (field !== "password" || box.type === "password")) put(box, result[field]);
  }, true);

  // ---- offering to save ----

  let lastSent = "";
  function submitted(form) {
    const boxes = [...(form ?? document).querySelectorAll("input")].filter((e) => !cardField(e) && (!identityFilled.has(e) || identityField(e) === "email"));
    // A one-time code is never something to save.
    const { digits, username: loginName } = findIn(form?.getRootNode() ?? document);
    // On sign-up and change forms the new password is the last one filled in.
    const passwords = boxes.filter((e) => (e.type === "password" || e === revealed) && e.value && !digits.includes(e) && !auto(e).includes("one-time-code"));
    const fresh = passwords.filter((e) => auto(e).includes("new-password"));
    const password = (fresh.at(-1) ?? passwords.at(-1))?.value ?? "";
    const first = passwords.length ? boxes.indexOf(passwords[0]) : boxes.length;
    // Two-page sign-ins often repeat the name in a hidden box on the second page.
    const texts = boxes.slice(0, first).filter((e) => (isText(e) || e.type === "hidden") && e.value && !digits.includes(e));
    const name = texts.find((e) => auto(e).includes("username")) ?? texts.findLast((e) => e.type !== "hidden" && /\b(user ?name|user ?id|login|e ?mail)\b/.test(plain(names(e).join(" ")))) ?? texts.filter((e) => e.type !== "hidden").at(-1) ?? loginName;
    const username = name?.value ?? "";
    if (!password && !(username && name === loginName)) return;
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
    // Both the page timer and the background notification can request this offer.
    asking = true;
    const o = await send({ type: "offer" });
    if (!o) { asking = false; return; }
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
        const reply = send({ type: "answer", answer });
        // Dismiss locally even if the background offer has expired.
        if (answer === "no") return done();
        const r = await reply;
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

  // The popup reads this in the extension's isolated world. Field values and
  // page-provided labels stay in the document. Bind each review to these nodes.
  let reviewed;
  window.__cryptarchInspect = () => {
    const token = crypto.getRandomValues(new Uint32Array(4)).join("-");
    const login = find();
    const fields = [];
    const targets = new Map();
    const secure = window.isSecureContext && location.protocol === "https:" && self.origin !== "null";
    const controls = document.querySelectorAll('input:not([type=hidden]), textarea, select');
    for (const e of controls) {
      if (fields.length >= 60) break;
      if (!isBox(e) && e.type !== "month" && !(e instanceof HTMLSelectElement)) continue;
      const card = cardField(e);
      const identity = !card && identityField(e);
      const kind = card || (login.digits.includes(e) ? "one-time code" : e === login.password ? "password" :
        e === login.username ? "username" : e.type === "password" && newBox(e) ? "new password" : identity);
      let reason = e.disabled ? "Disabled by the site" : e.readOnly ? "Read-only" : !visible(e) ? "Hidden or too small" :
        !kind ? "No recognized label or autocomplete hint" : (card || identity) && !secure ? "Requires HTTPS" :
        card ? "Choose a card below" : identity && e !== login.username ? "Choose an identity in a contact field" :
        kind === "new password" ? "Click to generate or recover" : "Recognized login field";
      if (visible(e) && skipped.has(e)) reason = skipped.get(e);
      if (card && secure && visible(e)) {
        if (targets.has(card)) {
          targets.set(card, null);
          reason = "Multiple matches. Use the form directly.";
          for (const f of fields) if (f.kind === card && f.reason === "Choose a card below") f.reason = reason;
        } else targets.set(card, e);
      }
      fields.push({ kind: kind || e.type, reason });
    }
    reviewed = { token, targets };
    return { token, origin: location.origin, fields, keys: [...targets].filter(([, e]) => e).map(([key]) => key) };
  };
  function fillReviewed(m) {
    if (!reviewed || reviewed.token !== m.token || location.origin !== m.origin || !window.isSecureContext) return 0;
    const { targets } = reviewed;
    reviewed = null;
    let count = 0;
    for (const [key, e] of targets) {
      if (!e?.isConnected || !visible(e) || cardField(e) !== key) continue;
      if (key === "number") {
        const number = m.card.number?.replace(/\D/g, "");
        if (!number) continue;
        put(e, number, false);
        if (e.value.replace(/\D/g, "") === number) count++;
      } else if (tryCardDetail(e, key, m.card)) count++;
    }
    return count;
  }

  chrome.runtime.onMessage.addListener((m, sender, reply) => {
    if (sender.id !== chrome.runtime.id || sender.tab) return;
    if (m.type === "fieldAction") { fieldAction(m); reply(true); }
    if (m.type === "reviewedCard") reply(fillReviewed(m));
    if (m.type === "scan") reply(want(find()));
    if (m.type === "offer") offer();
    if (m.type === "fill") reply(m.origin === location.origin && fill(m.values, true));
  });

  send({ type: "field_settings" }).then((settings) => {
    if (settings) config = settings;
    const active = focused();
    if (isBox(active)) fieldButtons(active);
    look();
  });
  offer();
})();
