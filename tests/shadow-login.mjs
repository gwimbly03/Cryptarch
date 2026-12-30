// BROWSER=chromium node tests/shadow-login.mjs (Node 22+)
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const profile = mkdtempSync(join(tmpdir(), "cryptarch-login-"));
const browser = spawn(process.env.BROWSER || "brave-origin", [
  "--headless=new", "--no-first-run", "--disable-background-networking",
  "--user-data-dir=" + profile, "--remote-debugging-pipe", "about:blank",
], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
const script = readFileSync(new URL("../extension/content.js", import.meta.url), "utf8");
let buffer = "", id = 0, sessionId;
const pending = new Map();
browser.stdio[4].setEncoding("utf8").on("data", chunk => {
  const parts = (buffer + chunk).split("\0");
  buffer = parts.pop();
  for (const part of parts) {
    const msg = JSON.parse(part);
    pending.get(msg.id)?.(msg);
    pending.delete(msg.id);
  }
});
function call(method, params = {}) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(method + " timed out")), 5000);
    pending.set(++id, msg => {
      clearTimeout(timer);
      if (msg.error) reject(new Error(msg.error.message));
      else resolve(msg.result);
    });
    browser.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + "\0");
  });
}
async function evaluate(expression) {
  const r = await call("Runtime.evaluate", { expression, returnByValue: true });
  assert.ok(!r.exceptionDetails, r.exceptionDetails?.exception.description);
  return r.result.value;
}

try {
  for (const layout of ["ordinary", "nested", "reddit-password", "reddit-username"]) {
    sessionId = undefined;
    const { targetId } = await call("Target.createTarget", { url: "about:blank" });
    ({ sessionId } = await call("Target.attachToTarget", { targetId, flatten: true }));
    await evaluate(`
      const messages = [];
      addEventListener("error", e => messages.push({type:"error",message:e.message}));
      addEventListener("unhandledrejection",e=>messages.push({type:"error",message:String(e.reason)}));
      window.chrome ??= {};
      let receive;
      chrome.runtime = { id: "test", onMessage: { addListener(fn) { receive = fn; } },
        async sendMessage(m) {
          messages.push(m);
          if (m.type === "menu") return { logins: [{ id: "1", name: "Demo", line: "Login" }] };
          if (m.type === "pick") return { username: "demo", password: "fixture" };
        }
      };
      const shadow = parent => parent.appendChild(document.createElement("div")).attachShadow({mode:"open"});
      const root = ${layout === "nested"} ? shadow(shadow(document.body)) : document.body;
      ${script}
    `);
    // Insert the form after the initial scan.
    await evaluate(`
      root.innerHTML = '<form><input autocomplete="username"><input type="password" autocomplete="current-password"></form>';
      const [user, pass] = root.querySelectorAll("input");
      if (${layout.startsWith("reddit")}) {
        root.innerHTML = "<faceplate-form><fieldset></fieldset><fieldset></fieldset></faceplate-form>";
        user.autocomplete = "username webauthn";
        for (const [i, field] of [user, pass].entries()) {
          const host = document.createElement("faceplate-text-input");
          root.querySelectorAll("fieldset")[i].append(host);
          host.attachShadow({ mode: "open" }).append(field);
        }
      }
      const unrelated = shadow(document.body);
      unrelated.innerHTML = '<input type="password" autocomplete="current-password">';
      pass.click();
    `);
    await delay(350);
    assert.equal(await evaluate('messages.some(m => m.type === "menu")'), false, "synthetic click");
    const {x,y} = await evaluate(`
      const selected = ${layout === "reddit-username"} ? user : pass;
      const r = selected.getBoundingClientRect();
      ({x:r.x+10,y:r.y+10})
    `);
    for (const type of ["mousePressed", "mouseReleased"])
      await call("Input.dispatchMouseEvent", { type, x, y, button: "left", clickCount: 1 });
    await delay(350); // menu rejects interactions during its first 250 ms
    assert.ok(await evaluate('!!document.querySelector(":popover-open")'), "missing login prompt");
    assert.deepEqual(await evaluate('messages.find(m => m.type === "page")?.kinds'), ["username", "password"]);
    for (const key of ["ArrowDown", "Enter"])
      await call("Input.dispatchKeyEvent", { type: "keyDown", key });
    assert.deepEqual(await evaluate('messages.find(m => m.type === "pick")?.kinds'), ["username", "password"]);
    assert.deepEqual(await evaluate("[user.value, pass.value]"), ["demo", "fixture"]);
    assert.equal(await evaluate('unrelated.querySelector("input").value'), "");

    // Moving focus while the menu request is pending must cancel the prompt.
    await evaluate(`
      let release;
      chrome.runtime.sendMessage = async m => {
        if (m.type === "menu") return new Promise(resolve => { release = resolve; });
      };
    `);
    for (const type of ["mousePressed", "mouseReleased"])
      await call("Input.dispatchMouseEvent", { type, x, y, button: "left", clickCount: 1 });
    await evaluate('(selected === user ? pass : user).focus(); release({ state: "locked" })');
    assert.equal(await evaluate('!!document.querySelector(":popover-open")'), false, "stale prompt");
    assert.deepEqual(await evaluate('messages.filter(m => m.type === "error")'), []);
    console.log(layout, "login passed");
    if (layout === "ordinary") {
      await evaluate(`
        const attach = Element.prototype.attachShadow;
        let promptRoot;
        Element.prototype.attachShadow = function(opts) {
          return promptRoot = attach.call(this, opts);
        };
        chrome.runtime.sendMessage = async m => {
          messages.push(m);
          if (m.type === "offer") return { username: "demo", host: "example.org" };
          if (m.type === "answer") return { error: "Offer expired" };
        };
        // The background notification and the page timer can arrive together.
        const notify = () => receive({type:"offer"}, {id:"test"});
        notify(); notify();
      `);
      await delay(350);
      assert.equal(await evaluate('document.querySelectorAll(":popover-open").length'), 1, "duplicate save prompts");
      const point = await evaluate(`(() => {
        const b = [...promptRoot.querySelectorAll("button")].find(b => b.textContent === "Not now");
        const r = b.getBoundingClientRect();
        return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
      })()`);
      for (const type of ["mousePressed", "mouseReleased"])
        await call("Input.dispatchMouseEvent", { type, ...point, button: "left", clickCount: 1 });
      assert.equal(await evaluate('!!document.querySelector(":popover-open")'), false, "dismiss expired offer");
      assert.deepEqual(await evaluate('messages.filter(m => m.type === "answer")'), [{type:"answer", answer:"no"}]);
    }
  }
} finally {
  sessionId = undefined;
  await call("Browser.close").catch(() => browser.kill("SIGKILL"));
  if (browser.exitCode === null && !browser.signalCode) await new Promise(resolve => browser.once("exit", resolve));
  rmSync(profile, { recursive: true, force: true });
}
