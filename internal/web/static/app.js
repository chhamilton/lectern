(function () {
  "use strict";

  function fallbackCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.className = "copy-fallback-textarea";
    ta.setAttribute("readonly", "");
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }

  function flashButton(btn, label) {
    if (!btn) return;
    if (!btn.dataset.origLabel) {
      btn.dataset.origLabel = btn.textContent;
    }
    btn.textContent = label;
    if (btn._copyTimer) {
      window.clearTimeout(btn._copyTimer);
    }
    btn._copyTimer = window.setTimeout(function () {
      btn.textContent = btn.dataset.origLabel;
      btn._copyTimer = null;
    }, 1800);
  }

  function setCardDiffMode(card, mode) {
    if (!card) return;
    var targetMode = mode;
    var wantedPane = null;
    var panes = card.querySelectorAll("[data-diff-pane]");
    if (!panes || panes.length === 0) return;
    for (var i = 0; i < panes.length; i += 1) {
      if (panes[i].dataset.diffPane === targetMode) {
        wantedPane = panes[i];
        break;
      }
    }
    if (!wantedPane && targetMode === "formatted") {
      targetMode = "raw-sxs";
      for (var j = 0; j < panes.length; j += 1) {
        if (panes[j].dataset.diffPane === targetMode) {
          wantedPane = panes[j];
          break;
        }
      }
    }
    if (!wantedPane) return;
    for (var p = 0; p < panes.length; p += 1) {
      panes[p].hidden = panes[p].dataset.diffPane !== targetMode;
    }
    var btns = card.querySelectorAll("[data-diff-mode]");
    for (var b = 0; b < btns.length; b += 1) {
      btns[b].setAttribute(
        "aria-pressed",
        btns[b].dataset.diffMode === targetMode ? "true" : "false",
      );
    }
  }

  function revealFoldStep(scope, group, step) {
    if (!scope || !group) return;
    var items = scope.querySelectorAll('[data-fold-item="' + group + '"]');
    var revealed = 0;
    var remaining = 0;
    for (var i = 0; i < items.length; i += 1) {
      if (items[i].hidden) {
        if (step <= 0 || revealed < step) {
          items[i].hidden = false;
          revealed += 1;
        } else {
          remaining += 1;
        }
      }
    }
    var dividers = scope.querySelectorAll('[data-fold-row][data-fold-group="' + group + '"]');
    for (var d = 0; d < dividers.length; d += 1) {
      if (remaining === 0) {
        dividers[d].hidden = true;
      } else {
        var remEl = dividers[d].querySelector
          ? dividers[d].querySelector("[data-fold-remaining]")
          : null;
        if (remEl) {
          var isLines = (remEl.textContent || "").indexOf("lines") >= 0;
          remEl.textContent =
            remaining + (isLines ? " unchanged lines hidden" : " unchanged blocks hidden");
        }
      }
    }
  }

  function expandAllFoldsInScope(scope) {
    if (!scope) return;
    var items = scope.querySelectorAll("[data-fold-item]");
    for (var i = 0; i < items.length; i += 1) {
      items[i].hidden = false;
    }
    var dividers = scope.querySelectorAll("[data-fold-row]");
    for (var d = 0; d < dividers.length; d += 1) {
      dividers[d].hidden = true;
    }
    var subHidden = scope.querySelectorAll(".diff-sub-hidden");
    for (var s = 0; s < subHidden.length; s += 1) {
      if (subHidden[s].classList && subHidden[s].classList.remove) {
        subHidden[s].classList.remove("diff-sub-hidden");
      }
    }
    var subDivs = scope.querySelectorAll("[data-subfold-divider]");
    for (var sd = 0; sd < subDivs.length; sd += 1) {
      subDivs[sd].hidden = true;
    }
  }

  // Review inline comment draft manager (scoped to [data-review-root]).
  var reviewRoot = document.querySelector
    ? document.querySelector("[data-review-root]")
    : null;
  var draftKey = "";
  var drafts = [];

  function loadDrafts() {
    if (!draftKey || !window.localStorage) return [];
    try {
      var raw = window.localStorage.getItem(draftKey);
      if (!raw) return [];
      var parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  function saveDrafts() {
    if (!draftKey || !window.localStorage) return;
    try {
      if (drafts.length === 0) {
        window.localStorage.removeItem(draftKey);
      } else {
        window.localStorage.setItem(draftKey, JSON.stringify(drafts));
      }
    } catch {
      // Ignore quota / privacy mode errors cleanly.
    }
  }

  function syncDraftFormState() {
    if (!reviewRoot) return;
    var hiddenInput = document.getElementById("review-comments-json");
    if (hiddenInput) {
      var payload = [];
      for (var i = 0; i < drafts.length; i += 1) {
        payload.push({
          path: drafts[i].path,
          line: drafts[i].line,
          comment: drafts[i].comment,
        });
      }
      hiddenInput.value = payload.length > 0 ? JSON.stringify(payload) : "";
    }
    var bar = reviewRoot.querySelector
      ? reviewRoot.querySelector("[data-review-bar]")
      : null;
    if (bar) {
      bar.hidden = drafts.length === 0;
      var cnt = bar.querySelector ? bar.querySelector("[data-review-bar-count]") : null;
      if (cnt) {
        cnt.textContent =
          drafts.length + (drafts.length === 1 ? " staged comment" : " staged comments");
      }
      var sum = bar.querySelector ? bar.querySelector("[data-review-bar-summary]") : null;
      if (sum) {
        var labels = [];
        for (var j = 0; j < drafts.length && j < 3; j += 1) {
          labels.push(drafts[j].path + (drafts[j].line > 0 ? ":" + drafts[j].line : ""));
        }
        if (drafts.length > 3) {
          labels.push("+" + (drafts.length - 3) + " more");
        }
        sum.textContent = labels.join(", ");
      }
    }
  }

  function slotKey(p, line, side) {
    return String(p || "") + "::" + String(side || "right") + "::" + String(line || 0);
  }

  function showReviewBarError(msg) {
    if (!reviewRoot) return;
    var bar = reviewRoot.querySelector ? reviewRoot.querySelector("[data-review-bar]") : null;
    if (bar && msg) {
      bar.hidden = false;
    }
    var errEl = reviewRoot.querySelector ? reviewRoot.querySelector("[data-review-bar-error]") : null;
    if (errEl) {
      errEl.textContent = msg || "";
      errEl.hidden = !msg;
    }
  }

  function pruneStaleDraftKeys(chId, activeKey) {
    if (!chId || !window.localStorage || typeof window.localStorage.length !== "number" || typeof window.localStorage.key !== "function") {
      return;
    }
    var prefix = "lectern.reviewDraft." + chId + ".";
    var toRemove = [];
    for (var i = 0; i < window.localStorage.length; i += 1) {
      var k = window.localStorage.key(i);
      if (k && k.indexOf(prefix) === 0 && k !== activeKey) {
        toRemove.push(k);
      }
    }
    for (var j = 0; j < toRemove.length; j += 1) {
      window.localStorage.removeItem(toRemove[j]);
    }
  }

  function updateSlotRowVisibility(slot) {
    if (!slot || !slot.closest) return;
    var row = slot.closest("[data-comment-slot-row]");
    if (!row) return;
    var hasCards = slot.children && slot.children.length > 0;
    row.hidden = !hasCards;
  }

  function clearChildren(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function renderCommentCard(item) {
    var card = document.createElement("div");
    card.className = "inline-comment-card";
    card.dataset.commentId = item.id;

    var body = document.createElement("div");
    body.className = "inline-comment-body";
    var meta = document.createElement("span");
    meta.className = "inline-comment-meta";
    meta.textContent =
      "Draft comment · " + item.path + (item.line > 0 ? ":" + item.line : " (file)");
    var text = document.createElement("div");
    text.textContent = item.comment;
    body.appendChild(meta);
    body.appendChild(text);

    var actions = document.createElement("div");
    actions.className = "inline-comment-actions";
    var editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "btn sm";
    editBtn.dataset.editComment = item.id;
    editBtn.textContent = "Edit";
    var rmBtn = document.createElement("button");
    rmBtn.type = "button";
    rmBtn.className = "btn sm";
    rmBtn.dataset.removeComment = item.id;
    rmBtn.textContent = "Remove";
    actions.appendChild(editBtn);
    actions.appendChild(rmBtn);

    card.appendChild(body);
    card.appendChild(actions);
    return card;
  }

  function renderAllCommentSlots() {
    if (!reviewRoot) return;
    var byAnchor = Object.create(null);
    for (var i = 0; i < drafts.length; i += 1) {
      var k = slotKey(drafts[i].path, drafts[i].line, drafts[i].side);
      if (!byAnchor[k]) byAnchor[k] = [];
      byAnchor[k].push(drafts[i]);
    }
    var slots = reviewRoot.querySelectorAll("[data-comment-slot]");
    for (var s = 0; s < slots.length; s += 1) {
      var slot = slots[s];
      var composer = slot.querySelector ? slot.querySelector(".comment-composer") : null;
      clearChildren(slot);
      var list = byAnchor[slotKey(slot.dataset.path, slot.dataset.line, slot.dataset.side)] || [];
      for (var c = 0; c < list.length; c += 1) {
        slot.appendChild(renderCommentCard(list[c]));
      }
      if (composer) {
        slot.appendChild(composer);
      }
      updateSlotRowVisibility(slot);
    }
    syncDraftFormState();
  }

  function openCommentComposer(slot, existing) {
    if (!slot) return;
    var prev = slot.querySelector ? slot.querySelector(".comment-composer") : null;
    if (prev && slot.removeChild) {
      slot.removeChild(prev);
    }
    var form = document.createElement("div");
    form.className = "comment-composer";
    var ta = document.createElement("textarea");
    ta.rows = 3;
    ta.value = existing ? existing.comment : "";
    ta.placeholder = "Describe the requested change for this anchor...";
    var acts = document.createElement("div");
    acts.className = "comment-composer-actions";
    var saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "btn primary sm";
    saveBtn.dataset.saveComment = "true";
    saveBtn.dataset.path = slot.dataset.path || "";
    saveBtn.dataset.line = String(slot.dataset.line || "0");
    saveBtn.dataset.side = slot.dataset.side || "right";
    if (existing) {
      saveBtn.dataset.editId = existing.id;
    }
    saveBtn.textContent = existing ? "Update comment" : "Stage comment";
    var cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "btn sm";
    cancelBtn.dataset.cancelComment = "true";
    cancelBtn.textContent = "Cancel";
    acts.appendChild(saveBtn);
    acts.appendChild(cancelBtn);
    form.appendChild(ta);
    form.appendChild(acts);
    slot.appendChild(form);
    updateSlotRowVisibility(slot);
    if (ta.focus) ta.focus();
  }

  if (reviewRoot && reviewRoot.dataset) {
    var chId = reviewRoot.dataset.changeId || "";
    var revSHA = reviewRoot.dataset.reviewCommit || "";
    if (chId) {
      draftKey = "lectern.reviewDraft." + chId + "." + revSHA;
      pruneStaleDraftKeys(chId, draftKey);
      drafts = loadDrafts();
      renderAllCommentSlots();
    }
  }

  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    if (!form) return;
    if (form.dataset && form.dataset.reviseForm !== undefined) {
      syncDraftFormState();
      var ta = form.querySelector ? form.querySelector('textarea[name="comment"]') : null;
      var overall = ta ? (ta.value || "").trim() : "";
      if (overall === "" && drafts.length === 0) {
        ev.preventDefault();
        if (ta && ta.focus) ta.focus();
        return;
      }
      var totalCount = drafts.length + (overall !== "" ? 1 : 0);
      if (totalCount > 50) {
        ev.preventDefault();
        showReviewBarError("Too many comments (" + totalCount + "/50 max including overall comment). Remove draft comments before submitting.");
        return;
      }
      showReviewBarError("");
      // Never wipe drafts/localStorage before server acceptance.
      if (typeof window.fetch === "function" && form.action && typeof FormData === "function" && typeof URLSearchParams === "function") {
        ev.preventDefault();
        var bodyStr = new URLSearchParams(new FormData(form)).toString();
        window
          .fetch(form.action, {
            method: "POST",
            headers: {
              Accept: "application/json",
              "Content-Type": "application/x-www-form-urlencoded",
            },
            body: bodyStr,
          })
          .then(function (res) {
            return res
              .json()
              .catch(function () {
                return null;
              })
              .then(function (data) {
                if (res.ok) {
                  drafts = [];
                  saveDrafts();
                  var dest = (data && data.redirect) || "/admin/jobs/" + encodeURIComponent(reviewRoot.dataset.changeId || "");
                  if (window.location && typeof window.location.assign === "function") {
                    window.location.assign(dest);
                  }
                } else {
                  var msg = (data && data.error) || "Revision submission failed (HTTP " + res.status + "). Drafts preserved.";
                  showReviewBarError(msg);
                }
              });
          })
          .catch(function () {
            showReviewBarError("Network error while submitting revision. Staged drafts preserved.");
          });
      }
      return;
    }
    if (form.dataset && form.dataset.confirm) {
      var msg = form.dataset.confirm;
      if (form.dataset.approveForm !== undefined && drafts.length > 0) {
        msg =
          "You have " +
          drafts.length +
          " staged inline review comment" +
          (drafts.length === 1 ? "" : "s") +
          " not yet submitted. Approve and merge anyway?";
      }
      if (!window.confirm(msg)) {
        ev.preventDefault();
      }
    }
  });

  if (window.LecternSettings) {
    var selects = document.querySelectorAll("[data-theme-select]");
    for (var i = 0; i < selects.length; i += 1) {
      window.LecternSettings.bindThemeSelect(selects[i]);
    }
    var toggles = document.querySelectorAll("[data-theme-toggle]");
    for (var j = 0; j < toggles.length; j += 1) {
      window.LecternSettings.bindThemeToggle(toggles[j]);
    }
  }

  document.addEventListener("click", function (ev) {
    var target = ev.target;
    if (!target || !target.closest) return;

    var mdBtn = target.closest("[data-md-switch]");
    if (mdBtn) {
      var mode = mdBtn.dataset.mdSwitch;
      var box = mdBtn.closest("[data-md-box]");
      if (box && (mode === "formatted" || mode === "raw")) {
        var panes = box.querySelectorAll("[data-md-pane]");
        for (var p = 0; p < panes.length; p += 1) {
          panes[p].hidden = panes[p].dataset.mdPane !== mode;
        }
        var btns = box.querySelectorAll("[data-md-switch]");
        for (var b = 0; b < btns.length; b += 1) {
          btns[b].setAttribute(
            "aria-pressed",
            btns[b].dataset.mdSwitch === mode ? "true" : "false",
          );
        }
      }
      return;
    }

    var diffModeBtn = target.closest("[data-diff-mode]");
    if (diffModeBtn) {
      var dMode = diffModeBtn.dataset.diffMode;
      var fileCard = diffModeBtn.closest("[data-diff-file]");
      if (fileCard) {
        setCardDiffMode(fileCard, dMode);
      } else if (reviewRoot) {
        var cards = reviewRoot.querySelectorAll("[data-diff-file]");
        for (var c = 0; c < cards.length; c += 1) {
          setCardDiffMode(cards[c], dMode);
        }
        var rootBtns = reviewRoot.querySelectorAll("[data-diff-mode]");
        for (var rb = 0; rb < rootBtns.length; rb += 1) {
          if (!rootBtns[rb].closest("[data-diff-file]")) {
            rootBtns[rb].setAttribute(
              "aria-pressed",
              rootBtns[rb].dataset.diffMode === dMode ? "true" : "false",
            );
          }
        }
      }
      return;
    }

    var foldStepBtn = target.closest("[data-fold-step]");
    if (foldStepBtn) {
      var fPane = foldStepBtn.closest("[data-diff-pane]");
      var step = parseInt(foldStepBtn.dataset.foldStep, 10) || 15;
      revealFoldStep(fPane, foldStepBtn.dataset.foldGroup, step);
      return;
    }

    var foldAllBtn = target.closest("[data-fold-all]");
    if (foldAllBtn) {
      var faPane = foldAllBtn.closest("[data-diff-pane]");
      revealFoldStep(faPane, foldAllBtn.dataset.foldGroup, 0);
      return;
    }

    var foldFileBtn = target.closest("[data-fold-file]");
    if (foldFileBtn) {
      expandAllFoldsInScope(foldFileBtn.closest("[data-diff-file]"));
      return;
    }

    var expandAllBtn = target.closest("[data-expand-all-files]");
    if (expandAllBtn && reviewRoot) {
      expandAllFoldsInScope(reviewRoot);
      return;
    }

    var subfoldBtn = target.closest("[data-subfold-expand]");
    if (subfoldBtn) {
      var gid = subfoldBtn.dataset.subfoldExpand;
      var sfScope = subfoldBtn.closest("[data-diff-pane]") || reviewRoot;
      if (sfScope && gid) {
        var rows = sfScope.querySelectorAll('[data-subfold-group="' + gid + '"]');
        for (var sr = 0; sr < rows.length; sr += 1) {
          if (rows[sr].classList && rows[sr].classList.remove) {
            rows[sr].classList.remove("diff-sub-hidden");
          }
        }
        var sdivs = sfScope.querySelectorAll('[data-subfold-divider="' + gid + '"]');
        for (var sdi = 0; sdi < sdivs.length; sdi += 1) {
          sdivs[sdi].hidden = true;
        }
      }
      return;
    }

    var addCommentBtn = target.closest("[data-add-comment]");
    if (addCommentBtn && reviewRoot) {
      var pathVal = addCommentBtn.dataset.path || "";
      var lineVal = addCommentBtn.dataset.line || "0";
      var sideVal = addCommentBtn.dataset.side || "right";
      var chosen = null;
      var tr = addCommentBtn.parentNode;
      while (tr && tr.tagName && tr.tagName.toUpperCase() !== "TR") {
        tr = tr.parentNode;
      }
      if (tr && tr.nextElementSibling && tr.nextElementSibling.dataset && tr.nextElementSibling.dataset.commentSlotRow !== undefined) {
        chosen = tr.nextElementSibling.querySelector ? tr.nextElementSibling.querySelector("[data-comment-slot]") : null;
      }
      if (!chosen) {
        var hostScope =
          addCommentBtn.closest("[data-diff-pane]") ||
          addCommentBtn.closest(".fm-delta-wrap") ||
          addCommentBtn.closest("[data-diff-file]") ||
          reviewRoot;
        var hostSlots = hostScope.querySelectorAll("[data-comment-slot]");
        for (var hs = 0; hs < hostSlots.length; hs += 1) {
          var hsSide = hostSlots[hs].dataset.side || "right";
          if (hostSlots[hs].dataset.path === pathVal && String(hostSlots[hs].dataset.line) === String(lineVal) && hsSide === sideVal) {
            chosen = hostSlots[hs];
            break;
          }
        }
      }
      openCommentComposer(chosen, null);
      return;
    }

    var saveCommentBtn = target.closest("[data-save-comment]");
    if (saveCommentBtn && reviewRoot) {
      var comp = saveCommentBtn.closest(".comment-composer");
      var compTA = comp && comp.querySelector ? comp.querySelector("textarea") : null;
      var bodyText = compTA ? (compTA.value || "").trim() : "";
      if (!bodyText) {
        if (compTA && compTA.focus) compTA.focus();
        return;
      }
      var editId = saveCommentBtn.dataset.editId || "";
      if (editId) {
        for (var ed = 0; ed < drafts.length; ed += 1) {
          if (drafts[ed].id === editId) {
            drafts[ed].comment = bodyText;
            break;
          }
        }
      } else {
        drafts.push({
          id: "c-" + Date.now() + "-" + Math.floor(Math.random() * 10000),
          path: saveCommentBtn.dataset.path || "",
          line: parseInt(saveCommentBtn.dataset.line, 10) || 0,
          side: saveCommentBtn.dataset.side || "right",
          comment: bodyText,
        });
      }
      if (comp && comp.parentNode && comp.parentNode.removeChild) {
        comp.parentNode.removeChild(comp);
      }
      saveDrafts();
      renderAllCommentSlots();
      return;
    }

    var cancelCommentBtn = target.closest("[data-cancel-comment]");
    if (cancelCommentBtn) {
      var cComp = cancelCommentBtn.closest(".comment-composer");
      var cSlot = cComp ? cComp.parentNode : null;
      if (cComp && cSlot && cSlot.removeChild) {
        cSlot.removeChild(cComp);
      }
      updateSlotRowVisibility(cSlot);
      return;
    }

    var editCommentBtn = target.closest("[data-edit-comment]");
    if (editCommentBtn && reviewRoot) {
      var targetId = editCommentBtn.dataset.editComment;
      var found = null;
      for (var fi = 0; fi < drafts.length; fi += 1) {
        if (drafts[fi].id === targetId) {
          found = drafts[fi];
          break;
        }
      }
      if (found) {
        openCommentComposer(editCommentBtn.closest("[data-comment-slot]"), found);
      }
      return;
    }

    var rmCommentBtn = target.closest("[data-remove-comment]");
    if (rmCommentBtn && reviewRoot) {
      var rmId = rmCommentBtn.dataset.removeComment;
      drafts = drafts.filter(function (d) {
        return d.id !== rmId;
      });
      saveDrafts();
      renderAllCommentSlots();
      return;
    }

    var clearBtn = target.closest("[data-clear-comments]");
    if (clearBtn && reviewRoot) {
      drafts = [];
      saveDrafts();
      renderAllCommentSlots();
      return;
    }

    var btn = target.closest("[data-copy-target]");
    if (!btn) return;
    var copyId = btn.dataset.copyTarget;
    if (!copyId) return;
    var el = document.getElementById(copyId);
    if (!el) return;
    var text = el.textContent || "";
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(
        function () {
          flashButton(btn, "Copied");
        },
        function () {
          flashButton(btn, fallbackCopy(text) ? "Copied" : "Copy failed");
        },
      );
    } else {
      flashButton(btn, fallbackCopy(text) ? "Copied" : "Copy failed");
    }
  });
})();
