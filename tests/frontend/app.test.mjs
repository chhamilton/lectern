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

function createMiniElement(tag) {
  const attrs = new Map();
  const classSet = new Set();
  const el = {
    tagName: tag.toUpperCase(),
    className: "",
    textContent: "",
    value: "",
    type: "",
    rows: 0,
    placeholder: "",
    hidden: false,
    dataset: {},
    children: [],
    parentNode: null,
    get firstChild() {
      return el.children.length > 0 ? el.children[0] : null;
    },
    get style() {
      throw new Error("app.js must not mutate inline .style on review UI elements");
    },
    classList: {
      add(c) {
        classSet.add(c);
      },
      remove(c) {
        classSet.delete(c);
        el.className = [...classSet].join(" ");
      },
      contains(c) {
        return classSet.has(c) || el.className.split(/\s+/).includes(c);
      },
    },
    setAttribute(k, v) {
      attrs.set(k, String(v));
    },
    getAttribute(k) {
      return attrs.has(k) ? attrs.get(k) : null;
    },
    appendChild(child) {
      child.parentNode = el;
      el.children.push(child);
      return child;
    },
    removeChild(child) {
      const idx = el.children.indexOf(child);
      if (idx >= 0) {
        el.children.splice(idx, 1);
        child.parentNode = null;
      }
      return child;
    },
    querySelector(sel) {
      return el.querySelectorAll(sel)[0] ?? null;
    },
    querySelectorAll(sel) {
      const hits = [];
      const walk = (node) => {
        for (const ch of node.children ?? []) {
          if (matchesSimpleSelector(ch, sel)) hits.push(ch);
          walk(ch);
        }
      };
      walk(el);
      return hits;
    },
    closest(sel) {
      let cur = el;
      while (cur) {
        if (matchesSimpleSelector(cur, sel)) return cur;
        cur = cur.parentNode;
      }
      return null;
    },
    focus() {},
    select() {},
  };
  return el;
}

function matchesSimpleSelector(el, sel) {
  if (!el || !sel) return false;
  if (sel === "textarea") return el.tagName === "TEXTAREA";
  if (sel === ".comment-composer") return el.className === "comment-composer";
  if (sel === ".diff-sub-hidden") return el.classList.contains("diff-sub-hidden");
  if (sel === 'textarea[name="comment"]') return el.tagName === "TEXTAREA" && el.getAttribute("name") === "comment";
  if (sel === "[data-fold-row][data-fold-group]") return el.dataset.foldRow !== undefined && el.dataset.foldGroup !== undefined;
  const multiFold = sel.match(/^\[data-fold-row\]\[data-fold-group="([^"]+)"\]$/);
  if (multiFold) return el.dataset.foldRow !== undefined && el.dataset.foldGroup === multiFold[1];
  const foldItem = sel.match(/^\[data-fold-item="([^"]+)"\]$/);
  if (foldItem) return el.dataset.foldItem === foldItem[1];
  const sfGroup = sel.match(/^\[data-subfold-group="([^"]+)"\]$/);
  if (sfGroup) return el.dataset.subfoldGroup === sfGroup[1];
  const sfDiv = sel.match(/^\[data-subfold-divider="([^"]+)"\]$/);
  if (sfDiv) return el.dataset.subfoldDivider === sfDiv[1];
  const attrOnly = sel.match(/^\[data-([a-z-]+)\]$/);
  if (attrOnly) {
    const key = attrOnly[1].replace(/-([a-z])/g, (_, c) => c.toUpperCase());
    return el.dataset && Object.prototype.hasOwnProperty.call(el.dataset, key);
  }
  return false;
}

test("switches dual-mode diffs, expands progressive folds, and manages staged inline comments", () => {
  const storageMap = new Map();
  const docListeners = new Map();
  const confirmCalls = [];

  const root = createMiniElement("main");
  root.dataset = { reviewRoot: "", changeId: "rev-1", reviewCommit: "sha1" };

  // Page-wide mode buttons.
  const globalFmtBtn = createMiniElement("button");
  globalFmtBtn.dataset = { diffMode: "formatted" };
  globalFmtBtn.setAttribute("aria-pressed", "true");
  const globalRawBtn = createMiniElement("button");
  globalRawBtn.dataset = { diffMode: "raw-sxs" };
  globalRawBtn.setAttribute("aria-pressed", "false");
  const expandAllFilesBtn = createMiniElement("button");
  expandAllFilesBtn.dataset = { expandAllFiles: "" };
  root.appendChild(globalFmtBtn);
  root.appendChild(globalRawBtn);
  root.appendChild(expandAllFilesBtn);

  // Markdown file card with Formatted SxS and Raw SxS panes + fold divider + comment slot.
  const card = createMiniElement("section");
  card.dataset = { diffFile: "" };
  const paneFmt = createMiniElement("div");
  paneFmt.dataset = { diffPane: "formatted" };
  const paneRaw = createMiniElement("div");
  paneRaw.dataset = { diffPane: "raw-sxs" };
  paneRaw.hidden = true;
  const cardFmtBtn = createMiniElement("button");
  cardFmtBtn.dataset = { diffMode: "formatted" };
  cardFmtBtn.setAttribute("aria-pressed", "true");
  const cardRawBtn = createMiniElement("button");
  cardRawBtn.dataset = { diffMode: "raw-sxs" };
  cardRawBtn.setAttribute("aria-pressed", "false");
  const foldFileBtn = createMiniElement("button");
  foldFileBtn.dataset = { foldFile: "" };
  card.appendChild(cardFmtBtn);
  card.appendChild(cardRawBtn);
  card.appendChild(foldFileBtn);
  card.appendChild(paneFmt);
  card.appendChild(paneRaw);

  // Fold group with 3 hidden items + divider in Raw pane.
  const foldRow = createMiniElement("tr");
  foldRow.dataset = { foldRow: "", foldGroup: "1" };
  const remSpan = createMiniElement("span");
  remSpan.dataset = { foldRemaining: "" };
  remSpan.textContent = "3 unchanged lines hidden";
  const stepBtn = createMiniElement("button");
  stepBtn.dataset = { foldStep: "2", foldGroup: "1" };
  const allBtn = createMiniElement("button");
  allBtn.dataset = { foldAll: "", foldGroup: "1" };
  foldRow.appendChild(remSpan);
  foldRow.appendChild(stepBtn);
  foldRow.appendChild(allBtn);
  paneRaw.appendChild(foldRow);
  const f1 = createMiniElement("tr");
  f1.dataset = { foldItem: "1" };
  f1.hidden = true;
  const f2 = createMiniElement("tr");
  f2.dataset = { foldItem: "1" };
  f2.hidden = true;
  const f3 = createMiniElement("tr");
  f3.dataset = { foldItem: "1" };
  f3.hidden = true;
  paneRaw.appendChild(f1);
  paneRaw.appendChild(f2);
  paneRaw.appendChild(f3);

  // Subfold table row inside Formatted pane.
  const sfBtn = createMiniElement("button");
  sfBtn.dataset = { subfoldExpand: "tbl-1-1" };
  const sfDiv = createMiniElement("tr");
  sfDiv.dataset = { subfoldDivider: "tbl-1-1" };
  sfDiv.appendChild(sfBtn);
  const sfHidden = createMiniElement("tr");
  sfHidden.className = "diff-sub-hidden";
  sfHidden.classList.add("diff-sub-hidden");
  sfHidden.dataset = { subfoldGroup: "tbl-1-1" };
  paneFmt.appendChild(sfDiv);
  paneFmt.appendChild(sfHidden);

  // Matching comment slots in BOTH panes.
  const addBtn = createMiniElement("button");
  addBtn.dataset = { addComment: "", path: "wiki/concepts/a.md", line: "10" };
  const slotRowFmt = createMiniElement("tr");
  slotRowFmt.dataset = { commentSlotRow: "" };
  slotRowFmt.hidden = true;
  const slotFmt = createMiniElement("div");
  slotFmt.dataset = { commentSlot: "", path: "wiki/concepts/a.md", line: "10" };
  slotRowFmt.appendChild(slotFmt);
  paneFmt.appendChild(addBtn);
  paneFmt.appendChild(slotRowFmt);

  const slotRowRaw = createMiniElement("tr");
  slotRowRaw.dataset = { commentSlotRow: "" };
  slotRowRaw.hidden = true;
  const slotRaw = createMiniElement("div");
  slotRaw.dataset = { commentSlot: "", path: "wiki/concepts/a.md", line: "10" };
  slotRowRaw.appendChild(slotRaw);
  paneRaw.appendChild(slotRowRaw);
  root.appendChild(card);

  // Non-markdown card with only raw-sxs / unified panes.
  const txtCard = createMiniElement("section");
  txtCard.dataset = { diffFile: "" };
  const txtRawPane = createMiniElement("div");
  txtRawPane.dataset = { diffPane: "raw-sxs" };
  const txtUniPane = createMiniElement("div");
  txtUniPane.dataset = { diffPane: "unified" };
  txtUniPane.hidden = true;
  txtCard.appendChild(txtRawPane);
  txtCard.appendChild(txtUniPane);
  root.appendChild(txtCard);

  // Sticky bar + revise form + approve form.
  const bar = createMiniElement("div");
  bar.dataset = { reviewBar: "" };
  bar.hidden = true;
  const barCount = createMiniElement("strong");
  barCount.dataset = { reviewBarCount: "" };
  const barSum = createMiniElement("span");
  barSum.dataset = { reviewBarSummary: "" };
  bar.appendChild(barCount);
  bar.appendChild(barSum);
  root.appendChild(bar);

  const commentsHidden = createMiniElement("input");
  const reviseForm = createMiniElement("form");
  reviseForm.dataset = { reviseForm: "" };
  const overallTA = createMiniElement("textarea");
  overallTA.setAttribute("name", "comment");
  reviseForm.appendChild(overallTA);
  root.appendChild(reviseForm);

  const approveForm = createMiniElement("form");
  approveForm.dataset = { approveForm: "", confirm: "Approve?" };

  const document = {
    body: { appendChild() {}, removeChild() {} },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    querySelector(sel) {
      return sel === "[data-review-root]" ? root : null;
    },
    querySelectorAll() {
      return [];
    },
    getElementById(id) {
      return id === "review-comments-json" ? commentsHidden : null;
    },
    createElement: createMiniElement,
  };
  const windowObj = {
    localStorage: {
      getItem: (k) => (storageMap.has(k) ? storageMap.get(k) : null),
      setItem: (k, v) => storageMap.set(k, String(v)),
      removeItem: (k) => storageMap.delete(k),
    },
    confirm(msg) {
      confirmCalls.push(msg);
      return false;
    },
    setTimeout() {
      return 1;
    },
    clearTimeout() {},
  };
  const context = vm.createContext({ window: windowObj, document, navigator: {} });
  vm.runInContext(APP_SOURCE, context, { filename: "app.js" });

  const dispatch = (type, ev) => {
    for (const fn of docListeners.get(type) ?? []) fn(ev);
  };

  // 1. Page-wide diff mode switches markdown card to raw-sxs and keeps non-markdown on raw-sxs.
  dispatch("click", { target: globalRawBtn });
  assert.equal(paneFmt.hidden, true);
  assert.equal(paneRaw.hidden, false);
  assert.equal(globalRawBtn.getAttribute("aria-pressed"), "true");
  assert.equal(txtRawPane.hidden, false);
  dispatch("click", { target: globalFmtBtn });
  assert.equal(paneFmt.hidden, false);
  assert.equal(paneRaw.hidden, true);
  assert.equal(txtRawPane.hidden, false); // non-markdown gracefully stays on raw-sxs

  // 2. Progressive fold step reveals 2 lines and updates remaining count, then Expand all reveals last line.
  dispatch("click", { target: stepBtn });
  assert.equal(f1.hidden, false);
  assert.equal(f2.hidden, false);
  assert.equal(f3.hidden, true);
  assert.equal(remSpan.textContent, "1 unchanged lines hidden");
  assert.equal(foldRow.hidden, false);
  dispatch("click", { target: allBtn });
  assert.equal(f3.hidden, false);
  assert.equal(foldRow.hidden, true);

  // 3. Sub-fold table expansion removes diff-sub-hidden and hides divider.
  dispatch("click", { target: sfBtn });
  assert.equal(sfHidden.classList.contains("diff-sub-hidden"), false);
  assert.equal(sfDiv.hidden, true);

  // 4. Add staged inline comment -> synced across both slots, localStorage, hidden JSON input, and sticky bar.
  dispatch("click", { target: addBtn });
  assert.equal(slotRowFmt.hidden, false);
  const composer = slotFmt.querySelector(".comment-composer");
  assert.ok(composer);
  const ta = composer.querySelector("textarea");
  ta.value = "Tighten claim";
  const saveBtn = composer.children[1].children[0];
  dispatch("click", { target: saveBtn });

  assert.equal(slotFmt.children.length, 1);
  assert.equal(slotRaw.children.length, 1);
  assert.equal(slotRowRaw.hidden, false);
  assert.equal(bar.hidden, false);
  assert.equal(barCount.textContent, "1 staged comment");
  assert.deepEqual(JSON.parse(commentsHidden.value), [
    { path: "wiki/concepts/a.md", line: 10, comment: "Tighten claim" },
  ]);
  assert.ok(storageMap.has("lectern.reviewDraft.rev-1.sha1"));

  // 5. Approve guard warns when staged comments exist.
  let approveBlocked = false;
  dispatch("submit", {
    target: approveForm,
    preventDefault() {
      approveBlocked = true;
    },
  });
  assert.equal(approveBlocked, true);
  assert.match(confirmCalls[0], /1 staged inline review comment/);

  // 6. Edit staged comment.
  const editBtn = slotFmt.children[0].children[1].children[0];
  dispatch("click", { target: editBtn });
  const editComp = slotFmt.querySelector(".comment-composer");
  editComp.querySelector("textarea").value = "Updated claim";
  dispatch("click", { target: editComp.children[1].children[0] });
  assert.deepEqual(JSON.parse(commentsHidden.value), [
    { path: "wiki/concepts/a.md", line: 10, comment: "Updated claim" },
  ]);

  // 7. Submit revise form (native fallback without fetch) preserves comments_json AND does NOT wipe localStorage pre-POST.
  let reviseBlocked = false;
  dispatch("submit", {
    target: reviseForm,
    preventDefault() {
      reviseBlocked = true;
    },
  });
  assert.equal(reviseBlocked, false);
  assert.equal(storageMap.has("lectern.reviewDraft.rev-1.sha1"), true);
});

test("R12-P1-3: preserves staged drafts on failed fetch submit, prunes stale commit keys, and scopes line slots by clicked row", async () => {
  const storageMap = new Map([
    ["lectern.reviewDraft.rev-2.oldsha", JSON.stringify([{ path: "wiki/concepts/a.md", line: 1, comment: "stale" }])],
  ]);
  const docListeners = new Map();
  let navigatedTo = null;
  let fetchMode = "fail";

  const root = createMiniElement("main");
  root.dataset = { reviewRoot: "", changeId: "rev-2", reviewCommit: "newsha" };

  // Two distinct rows sharing line 5: Base delete row (left) and Proposed insert/replace row (right).
  const table = createMiniElement("table");
  const baseRow = createMiniElement("tr");
  const baseSlotRow = createMiniElement("tr");
  baseSlotRow.dataset = { commentSlotRow: "" };
  baseSlotRow.hidden = true;
  const baseSlot = createMiniElement("div");
  baseSlot.dataset = { commentSlot: "", path: "wiki/concepts/a.md", line: "5", side: "left" };
  baseSlotRow.appendChild(baseSlot);
  const baseBtn = createMiniElement("button");
  baseBtn.dataset = { addComment: "", path: "wiki/concepts/a.md", line: "5", side: "left" };
  baseRow.appendChild(baseBtn);
  baseRow.nextElementSibling = baseSlotRow;

  const propRow = createMiniElement("tr");
  const propSlotRow = createMiniElement("tr");
  propSlotRow.dataset = { commentSlotRow: "" };
  propSlotRow.hidden = true;
  const propSlot = createMiniElement("div");
  propSlot.dataset = { commentSlot: "", path: "wiki/concepts/a.md", line: "5", side: "right" };
  propSlotRow.appendChild(propSlot);
  const propBtn = createMiniElement("button");
  propBtn.dataset = { addComment: "", path: "wiki/concepts/a.md", line: "5", side: "right" };
  propRow.appendChild(propBtn);
  propRow.nextElementSibling = propSlotRow;

  table.appendChild(baseRow);
  table.appendChild(baseSlotRow);
  table.appendChild(propRow);
  table.appendChild(propSlotRow);
  root.appendChild(table);

  const bar = createMiniElement("div");
  bar.dataset = { reviewBar: "" };
  bar.hidden = true;
  const barCount = createMiniElement("strong");
  barCount.dataset = { reviewBarCount: "" };
  const barSum = createMiniElement("span");
  barSum.dataset = { reviewBarSummary: "" };
  const barErr = createMiniElement("div");
  barErr.dataset = { reviewBarError: "" };
  barErr.hidden = true;
  bar.appendChild(barCount);
  bar.appendChild(barSum);
  bar.appendChild(barErr);
  root.appendChild(bar);

  const commentsHidden = createMiniElement("input");
  const reviseForm = createMiniElement("form");
  reviseForm.action = "/reviews/rev-2/revise";
  reviseForm.dataset = { reviseForm: "" };
  const overallTA = createMiniElement("textarea");
  overallTA.setAttribute("name", "comment");
  overallTA.value = "";
  reviseForm.appendChild(overallTA);
  root.appendChild(reviseForm);

  const document = {
    body: { appendChild() {}, removeChild() {} },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    querySelector(sel) {
      return sel === "[data-review-root]" ? root : null;
    },
    querySelectorAll() {
      return [];
    },
    getElementById(id) {
      return id === "review-comments-json" ? commentsHidden : null;
    },
    createElement: createMiniElement,
  };
  const windowObj = {
    localStorage: {
      get length() {
        return storageMap.size;
      },
      key: (i) => [...storageMap.keys()][i] ?? null,
      getItem: (k) => (storageMap.has(k) ? storageMap.get(k) : null),
      setItem: (k, v) => storageMap.set(k, String(v)),
      removeItem: (k) => storageMap.delete(k),
    },
    location: {
      assign(url) {
        navigatedTo = url;
      },
    },
    async fetch() {
      if (fetchMode === "fail") {
        return {
          ok: false,
          status: 409,
          async json() {
            return { error: "review branch moved" };
          },
          async text() {
            return "review branch moved";
          },
        };
      }
      return {
        ok: true,
        status: 200,
        async json() {
          return { redirect: "/admin/jobs/rev-2" };
        },
        async text() {
          return JSON.stringify({ redirect: "/admin/jobs/rev-2" });
        },
      };
    },
    confirm: () => true,
    setTimeout: () => 1,
    clearTimeout() {},
  };
  class FakeFormData {
    constructor() {
      this._entries = [
        ["comment", overallTA.value],
        ["comments_json", commentsHidden.value],
      ];
    }
    [Symbol.iterator]() {
      return this._entries[Symbol.iterator]();
    }
  }
  const context = vm.createContext({
    window: windowObj,
    document,
    navigator: {},
    FormData: FakeFormData,
    URLSearchParams,
  });
  vm.runInContext(APP_SOURCE, context, { filename: "app.js" });
  const dispatch = (type, ev) => {
    for (const fn of docListeners.get(type) ?? []) fn(ev);
  };

  // Stale oldsha key must be pruned on init.
  assert.equal(storageMap.has("lectern.reviewDraft.rev-2.oldsha"), false);

  // Clicking Proposed line 5 must open in propSlotRow, NOT baseSlotRow.
  dispatch("click", { target: propBtn });
  assert.equal(baseSlotRow.hidden, true);
  assert.equal(propSlotRow.hidden, false);
  const comp = propSlot.querySelector(".comment-composer");
  assert.ok(comp);
  comp.querySelector("textarea").value = "Proposed line comment";
  dispatch("click", { target: comp.children[1].children[0] });
  assert.equal(storageMap.has("lectern.reviewDraft.rev-2.newsha"), true);

  // Failed submit via fetch must preserve localStorage draft and surface error inline.
  dispatch("submit", { target: reviseForm, preventDefault() {} });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(storageMap.has("lectern.reviewDraft.rev-2.newsha"), true);
  assert.match(barErr.textContent, /review branch moved/);

  // Successful submit clears localStorage draft and navigates.
  fetchMode = "ok";
  dispatch("submit", { target: reviseForm, preventDefault() {} });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(storageMap.has("lectern.reviewDraft.rev-2.newsha"), false);
  assert.equal(navigatedTo, "/admin/jobs/rev-2");
});
