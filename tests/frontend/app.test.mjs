/**
 * Unit tests for Lectern's progressive-enhancement UI script (`app.js`).
 *
 * Covers `[data-confirm]` form guards, `[data-theme-select]` / `[data-theme-toggle]`
 * bindings via `window.LecternSettings`, and `[data-copy-target]` clipboard handling
 * including `navigator.clipboard.writeText`, rapid double-click timer resets,
 * offscreen `.copy-fallback-textarea` fallback without inline `.style` mutations,
 * and safe no-op branches.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";

const APP_JS_PATH = path.resolve("internal/web/static/app.js");
const APP_SOURCE = fs.readFileSync(APP_JS_PATH, "utf8");

function createAppSandbox({
  withSettings = true,
  selects = [],
  toggles = [],
  elementsById = {},
  clipboardWrite = undefined,
  execCommandImpl = () => true,
  confirmImpl = () => true,
} = {}) {
  const docListeners = new Map();
  const appended = [];
  const removed = [];
  const boundSelects = [];
  const boundToggles = [];
  const confirmCalls = [];
  const timers = new Map();
  const clearedTimers = [];
  let nextTimerId = 1;

  const createdTextareas = [];
  const document = {
    body: {
      appendChild(node) {
        appended.push(node);
      },
      removeChild(node) {
        removed.push(node);
      },
    },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    querySelectorAll(selector) {
      if (selector === "[data-theme-select]") return selects;
      if (selector === "[data-theme-toggle]") return toggles;
      return [];
    },
    getElementById(id) {
      return Object.prototype.hasOwnProperty.call(elementsById, id)
        ? elementsById[id]
        : null;
    },
    createElement(tag) {
      if (tag === "textarea") {
        const attrs = new Map();
        const ta = {
          tagName: "TEXTAREA",
          value: "",
          className: "",
          selected: false,
          get style() {
            throw new Error("app.js must not mutate inline .style on fallback textarea");
          },
          setAttribute(k, v) {
            attrs.set(k, String(v));
          },
          getAttribute(k) {
            return attrs.has(k) ? attrs.get(k) : null;
          },
          select() {
            ta.selected = true;
          },
        };
        createdTextareas.push(ta);
        return ta;
      }
      throw new Error(`unexpected createElement(${tag})`);
    },
    execCommand(cmd) {
      assert.equal(cmd, "copy");
      return execCommandImpl();
    },
  };

  const windowObj = {
    confirm(msg) {
      confirmCalls.push(msg);
      return confirmImpl(msg);
    },
    setTimeout(fn, ms) {
      const id = nextTimerId++;
      timers.set(id, { fn, ms });
      return id;
    },
    clearTimeout(id) {
      clearedTimers.push(id);
      timers.delete(id);
    },
    ...(withSettings
      ? {
          LecternSettings: {
            bindThemeSelect(el) {
              boundSelects.push(el);
            },
            bindThemeToggle(el) {
              boundToggles.push(el);
            },
          },
        }
      : {}),
  };

  const navigator = {};
  if (clipboardWrite !== undefined) {
    navigator.clipboard = { writeText: clipboardWrite };
  }

  const context = vm.createContext({ window: windowObj, document, navigator });
  vm.runInContext(APP_SOURCE, context, { filename: "app.js" });

  return {
    appended,
    removed,
    boundSelects,
    boundToggles,
    confirmCalls,
    createdTextareas,
    clearedTimers,
    timers,
    dispatch(type, event) {
      for (const fn of docListeners.get(type) ?? []) {
        fn(event);
      }
    },
    flushTimers() {
      for (const [id, entry] of [...timers.entries()]) {
        timers.delete(id);
        entry.fn();
      }
    },
  };
}

function makeButton(copyTarget, textContent = "Copy") {
  const btn = {
    textContent,
    dataset: copyTarget === undefined ? {} : { copyTarget },
    closest(selector) {
      return selector === "[data-copy-target]" && copyTarget !== undefined ? btn : null;
    },
  };
  return btn;
}

test("guards [data-confirm] forms and binds theme controls safely", () => {
  const sel = { id: "s1" };
  const tog = { id: "t1" };
  const env = createAppSandbox({
    selects: [sel],
    toggles: [tog],
    confirmImpl: (msg) => msg === "Allow?",
  });
  assert.deepEqual(env.boundSelects, [sel]);
  assert.deepEqual(env.boundToggles, [tog]);

  let blocked = false;
  env.dispatch("submit", {
    target: { dataset: { confirm: "Deny?" } },
    preventDefault() {
      blocked = true;
    },
  });
  assert.equal(blocked, true);

  let allowedBlocked = false;
  env.dispatch("submit", {
    target: { dataset: { confirm: "Allow?" } },
    preventDefault() {
      allowedBlocked = true;
    },
  });
  assert.equal(allowedBlocked, false);

  let plainBlocked = false;
  env.dispatch("submit", {
    target: { dataset: {} },
    preventDefault() {
      plainBlocked = true;
    },
  });
  assert.equal(plainBlocked, false);
  assert.deepEqual(env.confirmCalls, ["Deny?", "Allow?"]);

  // Safe no-op when LecternSettings is absent.
  const noSettings = createAppSandbox({ withSettings: false, selects: [sel], toggles: [tog] });
  assert.deepEqual(noSettings.boundSelects, []);
  assert.deepEqual(noSettings.boundToggles, []);
});

test("copies via navigator.clipboard.writeText and resets timer on rapid double-click", async () => {
  const written = [];
  const env = createAppSandbox({
    elementsById: { code1: { textContent: "hello wiki" } },
    clipboardWrite: (text) => {
      written.push(text);
      return Promise.resolve();
    },
  });
  const btn = makeButton("code1", "Copy Prompt");

  env.dispatch("click", { target: btn });
  await Promise.resolve();
  assert.deepEqual(written, ["hello wiki"]);
  assert.equal(btn.textContent, "Copied");
  assert.equal(btn.dataset.origLabel, "Copy Prompt");
  assert.equal(env.timers.size, 1);
  const firstTimerId = [...env.timers.keys()][0];
  assert.equal(env.timers.get(firstTimerId).ms, 1800);

  // Rapid second click clears prior timer and retains original label.
  env.dispatch("click", { target: btn });
  await Promise.resolve();
  assert.equal(btn.textContent, "Copied");
  assert.equal(btn.dataset.origLabel, "Copy Prompt");
  assert.deepEqual(env.clearedTimers, [firstTimerId]);
  assert.equal(env.timers.size, 1);

  env.flushTimers();
  assert.equal(btn.textContent, "Copy Prompt");
});

test("falls back cleanly to .copy-fallback-textarea without inline .style mutations", async () => {
  // 1. Missing navigator.clipboard -> execCommand returns true.
  const envOk = createAppSandbox({
    elementsById: { g1: { textContent: "fallback-text" } },
    execCommandImpl: () => true,
  });
  const btnOk = makeButton("g1", "Copy");
  envOk.dispatch("click", { target: btnOk });
  assert.equal(btnOk.textContent, "Copied");
  assert.equal(envOk.createdTextareas.length, 1);
  const ta = envOk.createdTextareas[0];
  assert.equal(ta.className, "copy-fallback-textarea");
  assert.equal(ta.value, "fallback-text");
  assert.equal(ta.getAttribute("readonly"), "");
  assert.equal(ta.selected, true);
  assert.deepEqual(envOk.appended, [ta]);
  assert.deepEqual(envOk.removed, [ta]);

  // 2. Rejected writeText -> execCommand returns false -> "Copy failed".
  const envFail = createAppSandbox({
    elementsById: { g2: { textContent: "secret-less" } },
    clipboardWrite: () => Promise.reject(new Error("denied")),
    execCommandImpl: () => false,
  });
  const btnFail = makeButton("g2", "Copy");
  envFail.dispatch("click", { target: btnFail });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(btnFail.textContent, "Copy failed");
  assert.equal(envFail.createdTextareas[0].className, "copy-fallback-textarea");

  // 3. Throwing execCommand -> caught -> "Copy failed".
  const envThrow = createAppSandbox({
    elementsById: { g3: { textContent: "boom" } },
    execCommandImpl: () => {
      throw new Error("execCommand unsupported");
    },
  });
  const btnThrow = makeButton("g3", "Copy");
  envThrow.dispatch("click", { target: btnThrow });
  assert.equal(btnThrow.textContent, "Copy failed");

  // 4. Safe no-ops for non-matching clicks, empty target id, and missing element.
  const btnEmpty = makeButton("", "Copy");
  const btnMissing = makeButton("does-not-exist", "Copy");
  envOk.dispatch("click", { target: { closest: () => null } });
  envOk.dispatch("click", { target: btnEmpty });
  envOk.dispatch("click", { target: btnMissing });
  assert.equal(envOk.createdTextareas.length, 1);
});

test("toggles [data-md-switch] panes independently and preserves raw copy source", async () => {
  function makeMdBox() {
    const paneFormatted = { dataset: { mdPane: "formatted" }, hidden: false };
    const paneRaw = { dataset: { mdPane: "raw" }, hidden: true };
    const mkSwitch = (mode, pressed) => {
      const attrs = new Map([["aria-pressed", pressed ? "true" : "false"]]);
      const btn = {
        dataset: { mdSwitch: mode },
        setAttribute(k, v) {
          attrs.set(k, String(v));
        },
        getAttribute(k) {
          return attrs.get(k);
        },
        closest(selector) {
          if (selector === "[data-md-switch]") return btn;
          if (selector === "[data-md-box]") return box;
          return null;
        },
      };
      return btn;
    };
    const btnFmt = mkSwitch("formatted", true);
    const btnRaw = mkSwitch("raw", false);
    const box = {
      querySelectorAll(selector) {
        if (selector === "[data-md-pane]") return [paneFormatted, paneRaw];
        if (selector === "[data-md-switch]") return [btnFmt, btnRaw];
        return [];
      },
    };
    return { paneFormatted, paneRaw, btnFmt, btnRaw };
  }

  const boxA = makeMdBox();
  const boxB = makeMdBox();
  const written = [];
  const env = createAppSandbox({
    elementsById: { "doc-a-raw": { textContent: "---\ntitle: A\n---\n# A\n" } },
    clipboardWrite: (t) => {
      written.push(t);
      return Promise.resolve();
    },
  });

  // Switch boxA to Raw; boxB stays Formatted.
  env.dispatch("click", { target: boxA.btnRaw });
  assert.equal(boxA.paneFormatted.hidden, true);
  assert.equal(boxA.paneRaw.hidden, false);
  assert.equal(boxA.btnFmt.getAttribute("aria-pressed"), "false");
  assert.equal(boxA.btnRaw.getAttribute("aria-pressed"), "true");
  assert.equal(boxB.paneFormatted.hidden, false);
  assert.equal(boxB.paneRaw.hidden, true);

  // Switch back to Formatted and copy raw canonical source (including frontmatter).
  env.dispatch("click", { target: boxA.btnFmt });
  assert.equal(boxA.paneFormatted.hidden, false);
  assert.equal(boxA.paneRaw.hidden, true);
  assert.equal(boxA.btnFmt.getAttribute("aria-pressed"), "true");
  assert.equal(boxA.btnRaw.getAttribute("aria-pressed"), "false");

  const copyBtn = makeButton("doc-a-raw", "Copy");
  env.dispatch("click", { target: copyBtn });
  await Promise.resolve();
  assert.deepEqual(written, ["---\ntitle: A\n---\n# A\n"]);
});
