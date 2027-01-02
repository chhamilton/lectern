/**
 * Unit tests for Lectern's client-side settings store (`prefs.js`).
 *
 * Exercises structured JSON persistence (dicts, arrays, strings, numbers,
 * booleans, null), defensive cloning, prototype-pollution protection,
 * corrupt-storage recovery, 3-state system/light/dark theme resolution,
 * live OS prefers-color-scheme updates, select/button binding, and cross-tab
 * `storage` synchronization.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";

const PREFS_JS_PATH = path.resolve("internal/web/static/prefs.js");
const PREFS_SOURCE = fs.readFileSync(PREFS_JS_PATH, "utf8");

function createBrowserSandbox({
  initialStorage = {},
  prefersLight = false,
  throwOnStorage = false,
  omitMatchMedia = false,
  legacyMediaListener = false,
} = {}) {
  const store = new Map(Object.entries(initialStorage));
  const windowListeners = new Map();
  const mediaListeners = new Set();

  const localStorage = {
    getItem(key) {
      if (throwOnStorage) throw new Error("storage blocked");
      return store.has(key) ? store.get(key) : null;
    },
    setItem(key, value) {
      if (throwOnStorage) throw new Error("storage quota exceeded");
      store.set(key, String(value));
    },
    removeItem(key) {
      if (throwOnStorage) throw new Error("storage blocked");
      store.delete(key);
    },
    clear() {
      if (throwOnStorage) throw new Error("storage blocked");
      store.clear();
    },
  };

  const mediaQueryList = {
    matches: prefersLight,
    ...(legacyMediaListener
      ? {
          addListener(fn) {
            mediaListeners.add(fn);
          },
          removeListener(fn) {
            mediaListeners.delete(fn);
          },
        }
      : {
          addEventListener(type, fn) {
            if (type === "change") mediaListeners.add(fn);
          },
          removeEventListener(type, fn) {
            if (type === "change") mediaListeners.delete(fn);
          },
        }),
  };

  const documentElement = {
    dataset: {},
    get style() {
      throw new Error("prefs.js must not mutate inline .style");
    },
  };

  const windowObj = {
    localStorage,
    ...(omitMatchMedia
      ? {}
      : {
          matchMedia(query) {
            assert.equal(query, "(prefers-color-scheme: light)");
            return mediaQueryList;
          },
        }),
    addEventListener(type, fn) {
      if (!windowListeners.has(type)) windowListeners.set(type, new Set());
      windowListeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      windowListeners.get(type)?.delete(fn);
    },
    dispatchStorageEvent(key) {
      for (const fn of windowListeners.get("storage") ?? []) {
        fn({ key });
      }
    },
    dispatchSchemeChange(nextPrefersLight) {
      mediaQueryList.matches = nextPrefersLight;
      for (const fn of mediaListeners) {
        fn({ matches: nextPrefersLight });
      }
    },
  };

  const context = vm.createContext({
    window: windowObj,
    document: { documentElement },
    Object,
    Array,
    Set,
    JSON,
  });

  vm.runInContext(PREFS_SOURCE, context, { filename: "prefs.js" });
  return {
    settings: windowObj.LecternSettings,
    documentElement,
    localStorage,
    windowObj,
    store,
  };
}

function createFakeControl() {
  const attrs = new Map();
  const listeners = new Map();
  return {
    value: "",
    dataset: {},
    setAttribute(name, value) {
      attrs.set(name, String(value));
    },
    getAttribute(name) {
      return attrs.get(name) ?? null;
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn);
    },
    trigger(type) {
      for (const fn of listeners.get(type) ?? []) {
        fn();
      }
    },
  };
}

test("defaults to system theme and resolves OS dark or light before first paint", () => {
  const darkEnv = createBrowserSandbox({ prefersLight: false });
  assert.equal(darkEnv.settings.STORAGE_KEY, "lectern.settings");
  assert.equal(darkEnv.settings.SCHEMA_VERSION, 1);
  assert.deepEqual(structuredClone(darkEnv.settings.THEME_MODES), [
    "system",
    "light",
    "dark",
  ]);
  assert.equal(darkEnv.settings.getTheme(), "system");
  assert.equal(darkEnv.settings.getResolvedTheme(), "dark");
  assert.equal(darkEnv.documentElement.dataset.theme, "dark");
  assert.equal(darkEnv.documentElement.dataset.themePreference, "system");

  const lightEnv = createBrowserSandbox({ prefersLight: true });
  assert.equal(lightEnv.settings.getTheme(), "system");
  assert.equal(lightEnv.settings.getResolvedTheme(), "light");
  assert.equal(lightEnv.documentElement.dataset.theme, "light");
  assert.equal(lightEnv.documentElement.dataset.themePreference, "system");

  const appCSS = fs.readFileSync(path.resolve("internal/web/static/app.css"), "utf8");
  assert.match(appCSS, /color-scheme:\s*dark;/);
  assert.match(appCSS, /color-scheme:\s*light;/);
  assert.match(appCSS, /\.copy-fallback-textarea\s*\{/);

  const noMatchMedia = createBrowserSandbox({ omitMatchMedia: true });
  assert.equal(noMatchMedia.settings.getResolvedTheme(), "dark");
  assert.equal(noMatchMedia.documentElement.dataset.theme, "dark");
});

test("reacts to live OS color-scheme changes only when preference is system", () => {
  const { settings, documentElement, windowObj } = createBrowserSandbox({
    prefersLight: false,
  });
  const events = [];
  const unsub = settings.subscribe((next, source) => {
    events.push({ theme: next.ui.theme, source });
  });

  windowObj.dispatchSchemeChange(true);
  assert.equal(documentElement.dataset.theme, "light");
  assert.deepEqual(events, [{ theme: "system", source: "system" }]);

  settings.setTheme("dark");
  events.length = 0;
  windowObj.dispatchSchemeChange(true);
  assert.equal(documentElement.dataset.theme, "dark");
  assert.deepEqual(events, []);

  settings.setTheme("light");
  events.length = 0;
  windowObj.dispatchSchemeChange(false);
  assert.equal(documentElement.dataset.theme, "light");
  assert.deepEqual(events, []);

  unsub();

  // Also covers legacy addListener fallback.
  const legacy = createBrowserSandbox({
    prefersLight: false,
    legacyMediaListener: true,
  });
  legacy.windowObj.dispatchSchemeChange(true);
  assert.equal(legacy.documentElement.dataset.theme, "light");
});

test("supports nested values, defensive cloning, reset, and prototype-pollution defense", () => {
  const { settings, store } = createBrowserSandbox();
  settings.set("queue.filters", ["failed", "queued"]);
  settings.set("editor.fontSize", 14);
  settings.set("ui.compact", true);
  settings.patch({
    profile: { label: "Primary", tags: ["wiki"], pinned: null },
  });

  const persisted = JSON.parse(store.get("lectern.settings"));
  assert.deepEqual(persisted, {
    version: 1,
    ui: { theme: "system", compact: true },
    queue: { filters: ["failed", "queued"] },
    editor: { fontSize: 14 },
    profile: { label: "Primary", tags: ["wiki"], pinned: null },
  });

  const filters = settings.get("queue.filters", []);
  filters.push("mutated");
  assert.deepEqual(structuredClone(settings.get("queue.filters", [])), [
    "failed",
    "queued",
  ]);
  assert.equal(settings.get("missing.path", "fallback"), "fallback");

  // Forbidden keys must be ignored on get/set/patch.
  settings.set("__proto__.polluted", true);
  settings.set("constructor.prototype.polluted", true);
  settings.patch(JSON.parse('{"__proto__":{"evil":true},"safe":1}'));
  assert.equal({}.polluted, undefined);
  assert.equal({}.evil, undefined);
  assert.equal(settings.get("__proto__.polluted", "safe"), "safe");
  assert.equal(settings.get("safe", 0), 1);

  settings.reset();
  assert.deepEqual(structuredClone(settings.read()), {
    version: 1,
    ui: { theme: "system" },
  });
});

test("binds theme select/toggle controls, cycles modes, and syncs across tabs", () => {
  const { settings, documentElement, store, windowObj } = createBrowserSandbox({
    initialStorage: {
      "lectern.settings": JSON.stringify({
        version: 1,
        ui: { theme: "light" },
        custom: { note: "keep-me" },
      }),
    },
    prefersLight: false,
  });

  assert.equal(settings.getTheme(), "light");
  assert.equal(documentElement.dataset.theme, "light");

  const sel = createFakeControl();
  const btn = createFakeControl();
  const unbindSel = settings.bindThemeSelect(sel);
  const unbindBtn = settings.bindThemeToggle(btn);

  assert.equal(sel.value, "light");
  assert.equal(btn.getAttribute("aria-pressed"), "true");
  assert.equal(btn.dataset.themeState, "light");

  // Cycle: light -> dark -> system -> light.
  btn.trigger("click");
  assert.equal(settings.getTheme(), "dark");
  assert.equal(sel.value, "dark");
  assert.equal(btn.getAttribute("aria-pressed"), "false");
  assert.equal(documentElement.dataset.theme, "dark");
  assert.equal(settings.get("custom.note", ""), "keep-me");

  btn.trigger("click");
  assert.equal(settings.getTheme(), "system");
  assert.equal(sel.value, "system");
  assert.equal(documentElement.dataset.theme, "dark");

  sel.value = "light";
  sel.trigger("change");
  assert.equal(settings.getTheme(), "light");
  assert.equal(documentElement.dataset.theme, "light");

  const events = [];
  settings.subscribe((next, source) =>
    events.push({ theme: next.ui.theme, source }),
  );
  store.set(
    "lectern.settings",
    JSON.stringify({ version: 1, ui: { theme: "dark" } }),
  );
  windowObj.dispatchStorageEvent("lectern.settings");

  assert.equal(settings.getTheme(), "dark");
  assert.equal(sel.value, "dark");
  assert.equal(btn.dataset.themeState, "dark");
  assert.equal(documentElement.dataset.theme, "dark");
  assert.deepEqual(events, [{ theme: "dark", source: "storage" }]);

  // Unrelated storage key must be ignored.
  windowObj.dispatchStorageEvent("other.key");
  assert.equal(events.length, 1);

  unbindSel();
  unbindBtn();
});

test("recovers cleanly from corrupt JSON, invalid themes, and throwing localStorage", () => {
  const corrupt = createBrowserSandbox({
    initialStorage: { "lectern.settings": "{not-valid-json" },
    prefersLight: false,
  });
  assert.equal(corrupt.settings.getTheme(), "system");
  assert.equal(corrupt.documentElement.dataset.theme, "dark");
  assert.equal(corrupt.settings.setTheme("sepia"), "system");

  const blocked = createBrowserSandbox({
    throwOnStorage: true,
    prefersLight: true,
  });
  assert.equal(blocked.settings.getTheme(), "system");
  assert.equal(blocked.documentElement.dataset.theme, "light");
  assert.equal(blocked.settings.setTheme("dark"), "dark");
  assert.equal(blocked.settings.getTheme(), "dark");
  assert.equal(blocked.documentElement.dataset.theme, "dark");
});
