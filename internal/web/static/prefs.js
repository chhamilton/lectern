"use strict";
/**
 * Lectern client-side settings store (localStorage JSON) & theme bootstrapper.
 *
 * Persists a single structured, versioned JSON object under `lectern.settings`
 * supporting arbitrarily nested dicts, arrays, strings, numbers, booleans, and null:
 *
 *   {
 *     "version": 1,
 *     "ui": {
 *       "theme": "system"
 *     }
 *   }
 *
 * Loaded synchronously in `<head>` on every Web UI page so the resolved theme
 * applies before first paint with zero flash under strict `script-src 'self'` CSP.
 */
(() => {
  "use strict";
  const STORAGE_KEY = "lectern.settings";
  const SCHEMA_VERSION = 1;
  const THEME_MODES = Object.freeze(["system", "light", "dark"]);
  const DEFAULTS = Object.freeze({
    version: SCHEMA_VERSION,
    ui: Object.freeze({
      theme: "system",
    }),
  });
  const listeners = new Set();
  const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
  const MEDIA_QUERY = "(prefers-color-scheme: light)";

  const isValidTheme = (val) =>
    val === "system" || val === "light" || val === "dark";

  const isPlainObject = (val) =>
    val !== null && typeof val === "object" && !Array.isArray(val);

  const cloneJson = (val) => {
    if (Array.isArray(val)) {
      return val.map((item) => cloneJson(item));
    }
    if (isPlainObject(val)) {
      const out = {};
      for (const [k, v] of Object.entries(val)) {
        if (FORBIDDEN_KEYS.has(k)) continue;
        out[k] = cloneJson(v);
      }
      return out;
    }
    return val;
  };

  const deepMerge = (base, override) => {
    const result = cloneJson(base);
    for (const [key, val] of Object.entries(override)) {
      if (FORBIDDEN_KEYS.has(key)) continue;
      const existing = Object.prototype.hasOwnProperty.call(result, key)
        ? result[key]
        : undefined;
      if (isPlainObject(val) && isPlainObject(existing)) {
        result[key] = deepMerge(existing, val);
      } else if (val !== undefined) {
        result[key] = cloneJson(val);
      }
    }
    return result;
  };

  const normalizeState = (raw) => {
    const merged = deepMerge(DEFAULTS, isPlainObject(raw) ? raw : {});
    if (typeof merged.version !== "number" || merged.version < 1) {
      merged.version = SCHEMA_VERSION;
    }
    const uiRaw = merged.ui;
    const uiObj = isPlainObject(uiRaw) ? uiRaw : {};
    uiObj.theme = isValidTheme(uiObj.theme) ? uiObj.theme : "system";
    merged.ui = uiObj;
    return merged;
  };

  const readState = () => {
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (!raw) return normalizeState({});
      return normalizeState(JSON.parse(raw));
    } catch {
      return normalizeState({});
    }
  };

  let cache = readState();

  const notify = (nextState, source) => {
    const snap = cloneJson(nextState);
    for (const fn of listeners) {
      try {
        fn(snap, source);
      } catch {
        // Ignore subscriber errors so one callback never breaks others.
      }
    }
  };

  const writeState = (nextState) => {
    cache = normalizeState(nextState);
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(cache));
    } catch {
      // Private browsing or storage quota exceeded: keep in-memory state.
    }
    notify(cache, "local");
    return cloneJson(cache);
  };

  const parsePath = (path) => {
    const rawParts = Array.isArray(path)
      ? path.filter((p) => typeof p === "string" && p.length > 0)
      : typeof path === "string"
        ? path.split(".").filter(Boolean)
        : [];
    if (rawParts.some((p) => FORBIDDEN_KEYS.has(p))) {
      return null;
    }
    return rawParts;
  };

  function getValue(path, fallback) {
    const parts = parsePath(path);
    if (parts === null) return fallback;
    let cur = cache;
    for (const key of parts) {
      if (
        !isPlainObject(cur) ||
        !Object.prototype.hasOwnProperty.call(cur, key) ||
        FORBIDDEN_KEYS.has(key)
      ) {
        return fallback;
      }
      const next = cur[key];
      if (next === undefined) return fallback;
      cur = next;
    }
    return cloneJson(cur);
  }

  const setValue = (path, value) => {
    const parts = parsePath(path);
    if (parts === null || parts.length === 0) return cloneJson(cache);
    const next = cloneJson(cache);
    let cur = next;
    for (let i = 0; i < parts.length - 1; i += 1) {
      const key = parts[i];
      if (key === undefined || FORBIDDEN_KEYS.has(key)) {
        return cloneJson(cache);
      }
      const existing = Object.prototype.hasOwnProperty.call(cur, key)
        ? cur[key]
        : undefined;
      if (!isPlainObject(existing)) {
        const created = {};
        cur[key] = created;
        cur = created;
      } else {
        cur = existing;
      }
    }
    const leafKey = parts[parts.length - 1];
    if (leafKey === undefined || FORBIDDEN_KEYS.has(leafKey)) {
      return cloneJson(cache);
    }
    cur[leafKey] = cloneJson(value);
    return writeState(next);
  };

  const patchState = (partial) => {
    if (!isPlainObject(partial)) return cloneJson(cache);
    return writeState(deepMerge(cache, partial));
  };

  const resetState = () => writeState(DEFAULTS);

  const subscribe = (listener) => {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  };

  const lightMedia =
    typeof window.matchMedia === "function"
      ? window.matchMedia(MEDIA_QUERY)
      : null;

  const resolveTheme = (pref) => {
    const normalized = isValidTheme(pref) ? pref : "system";
    if (normalized === "light" || normalized === "dark") {
      return normalized;
    }
    if (lightMedia && typeof lightMedia.matches === "boolean") {
      return lightMedia.matches ? "light" : "dark";
    }
    return "dark";
  };

  const getTheme = () => {
    const t = getValue("ui.theme", "system");
    return isValidTheme(t) ? t : "system";
  };

  const getResolvedTheme = () => resolveTheme(getTheme());

  const applyTheme = (pref) => {
    const normalized = isValidTheme(pref) ? pref : "system";
    const resolved = resolveTheme(normalized);
    const root = document.documentElement;
    if (root) {
      root.dataset.theme = resolved;
      root.dataset.themePreference = normalized;
      root.style.colorScheme = resolved;
    }
    return resolved;
  };

  const setTheme = (pref) => {
    const normalized = isValidTheme(pref) ? pref : "system";
    applyTheme(normalized);
    setValue("ui.theme", normalized);
    return normalized;
  };

  const cycleTheme = () => {
    const cur = getTheme();
    const idx = THEME_MODES.indexOf(cur);
    const next = THEME_MODES[(idx + 1) % THEME_MODES.length];
    return setTheme(next);
  };

  const syncSelectEl = (el, pref) => {
    if (!el) return;
    const normalized = isValidTheme(pref) ? pref : "system";
    el.value = normalized;
    if (el.dataset) {
      el.dataset.themeState = normalized;
      el.dataset.resolvedTheme = resolveTheme(normalized);
    }
  };

  const bindThemeSelect = (selectEl) => {
    if (!selectEl) return () => {};
    syncSelectEl(selectEl, getTheme());
    const onChange = () => {
      setTheme(selectEl.value);
    };
    selectEl.addEventListener("change", onChange);
    const unsub = subscribe((next) => {
      const pref = isValidTheme(next.ui && next.ui.theme)
        ? next.ui.theme
        : "system";
      applyTheme(pref);
      syncSelectEl(selectEl, pref);
    });
    return () => {
      selectEl.removeEventListener("change", onChange);
      unsub();
    };
  };

  const syncToggleButton = (btn, pref) => {
    if (!btn) return;
    const normalized = isValidTheme(pref) ? pref : "system";
    const resolved = resolveTheme(normalized);
    const nextIdx = (THEME_MODES.indexOf(normalized) + 1) % THEME_MODES.length;
    const nextMode = THEME_MODES[nextIdx];
    const label = "Theme: " + normalized + " (switch to " + nextMode + ")";
    btn.setAttribute("aria-label", label);
    btn.setAttribute("title", label);
    btn.setAttribute("aria-pressed", resolved === "light" ? "true" : "false");
    if (btn.dataset) {
      btn.dataset.themeState = normalized;
      btn.dataset.resolvedTheme = resolved;
    }
  };

  const bindThemeToggle = (btnEl) => {
    if (!btnEl) return () => {};
    syncToggleButton(btnEl, getTheme());
    const onClick = () => {
      cycleTheme();
    };
    btnEl.addEventListener("click", onClick);
    const unsub = subscribe((next) => {
      const pref = isValidTheme(next.ui && next.ui.theme)
        ? next.ui.theme
        : "system";
      applyTheme(pref);
      syncToggleButton(btnEl, pref);
    });
    return () => {
      btnEl.removeEventListener("click", onClick);
      unsub();
    };
  };

  // Sync across open tabs when localStorage changes.
  window.addEventListener("storage", (event) => {
    if (event.key !== null && event.key !== STORAGE_KEY) return;
    cache = readState();
    applyTheme(getTheme());
    notify(cache, "storage");
  });

  // React to live OS color-scheme changes while preference is "system".
  const onSystemSchemeChange = () => {
    if (getTheme() !== "system") return;
    applyTheme("system");
    notify(cache, "system");
  };
  if (lightMedia) {
    if (typeof lightMedia.addEventListener === "function") {
      lightMedia.addEventListener("change", onSystemSchemeChange);
    } else if (typeof lightMedia.addListener === "function") {
      lightMedia.addListener(onSystemSchemeChange);
    }
  }

  // Apply persisted/system theme immediately before first paint.
  applyTheme(getTheme());

  window.LecternSettings = Object.freeze({
    STORAGE_KEY,
    SCHEMA_VERSION,
    THEME_MODES,
    DEFAULTS,
    read: () => cloneJson(cache),
    write: writeState,
    get: getValue,
    set: setValue,
    patch: patchState,
    reset: resetState,
    subscribe,
    getTheme,
    resolveTheme,
    getResolvedTheme,
    setTheme,
    cycleTheme,
    applyTheme,
    bindThemeSelect,
    bindThemeToggle,
  });
})();
