/**
 * VibeShield AI — CSP-safe Alpine components for Dashboard, Domain Verify & Landing Guest Bar.
 */
(function () {
  "use strict";

  document.addEventListener("alpine:init", () => {
    window.Alpine.data("newProjectModal", () => ({
      open: false,
      mode: "url",
      lastTrigger: null,
      show() {
        this.lastTrigger = document.activeElement;
        this.open = true;
        this.$nextTick(() => {
          if (window.VibeShield) window.VibeShield.initWidgets(this.$el);
          const input = document.getElementById("id_proj_name");
          if (input) input.focus();
        });
      },
      hide() {
        if (!this.open) return;
        this.open = false;
        if (this.lastTrigger && typeof this.lastTrigger.focus === "function") {
          this.lastTrigger.focus();
        }
      },
      selectUrl() {
        this.mode = "url";
      },
      selectGithub() {
        this.mode = "github";
      },
      selectZip() {
        this.mode = "zip";
      },
      get isUrl() {
        return this.mode === "url";
      },
      get isGithub() {
        return this.mode === "github";
      },
      get isZip() {
        return this.mode === "zip";
      },
      get urlTabClass() {
        return this.mode === "url"
          ? "bg-surface-elevated border-brand text-ink"
          : "bg-canvas border-border-hairline text-ink-muted hover:text-ink hover:border-border-interactive";
      },
      get githubTabClass() {
        return this.mode === "github"
          ? "bg-surface-elevated border-brand text-ink"
          : "bg-canvas border-border-hairline text-ink-muted hover:text-ink hover:border-border-interactive";
      },
      get zipTabClass() {
        return this.mode === "zip"
          ? "bg-surface-elevated border-brand text-ink"
          : "bg-canvas border-border-hairline text-ink-muted hover:text-ink hover:border-border-interactive";
      },
    }));

    window.Alpine.data("verifyTabs", () => ({
      tab: "meta",
      selectMeta() {
        this.tab = "meta";
      },
      selectFile() {
        this.tab = "file";
      },
      selectDns() {
        this.tab = "dns";
      },
      get isMeta() {
        return this.tab === "meta";
      },
      get isFile() {
        return this.tab === "file";
      },
      get isDns() {
        return this.tab === "dns";
      },
      get metaActive() {
        return this.tab === "meta" ? "true" : "false";
      },
      get fileActive() {
        return this.tab === "file" ? "true" : "false";
      },
      get dnsActive() {
        return this.tab === "dns" ? "true" : "false";
      },
    }));
  });

  function initGuestScanForm() {
    const form = document.getElementById("vs-guest-scan-form");
    const input = document.getElementById("vs-guest-repo-url");
    const btn = document.getElementById("vs-guest-scan-btn");
    const label = document.getElementById("vs-guest-scan-label");
    const errEl = document.getElementById("vs-guest-scan-error");
    if (!form || !input || form.dataset.vsGuestBound === "1") return;
    form.dataset.vsGuestBound = "1";

    let submitting = false;

    function showError(msg) {
      if (!errEl) return;
      if (msg) {
        errEl.textContent = msg;
        errEl.classList.remove("hidden");
      } else {
        errEl.textContent = "";
        errEl.classList.add("hidden");
      }
    }

    function setLoading(loading) {
      submitting = loading;
      if (btn) btn.disabled = loading;
      if (label) label.textContent = loading ? "Starting scan…" : "Scan free";
    }

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (submitting) return;

      let url = (input.value || "").trim();
      if (!url) {
        showError("Please paste a public GitHub repository URL (e.g. https://github.com/owner/repo).");
        input.focus();
        return;
      }
      if (!/^https?:\/\//i.test(url)) {
        url = "https://" + url.replace(/^\/+/, "");
      }

      showError("");
      setLoading(true);
      try {
        const headers = window.VibeShield
          ? window.VibeShield.csrfHeaders({ "Content-Type": "application/json" })
          : { "Content-Type": "application/json" };
        const resp = await fetch("/api/v1/guest-scans/", {
          method: "POST",
          credentials: "same-origin",
          headers,
          body: JSON.stringify({ github_repo_url: url }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          showError(data.detail || data.error || `Could not start scan (HTTP ${resp.status}).`);
          setLoading(false);
          return;
        }
        if (data.id) {
          window.location.href = `/scans/${data.id}/`;
          return;
        }
        showError("Scan created without an ID. Please retry.");
        setLoading(false);
      } catch (_err) {
        showError("Network error submitting scan. Please try again.");
        setLoading(false);
      }
    });
  }

  function initDeleteDialog() {
    const dialog = document.getElementById("vs-delete");
    if (!dialog?.showModal) return;
    const form = dialog.querySelector("form");
    const submit = form?.querySelector('[type="submit"]');
    const heading = dialog.querySelector("h2");
    const description = dialog.querySelector("#vs-delete-description");
    if (!submit || !heading || !description) return;
    document.querySelectorAll("[data-delete-url]").forEach((button) => {
      button.addEventListener("click", () => {
        const { projectName, scanLabel, deleteUrl } = button.dataset;
        const action = projectName ? "Delete project" : "Delete scan";
        if (!deleteUrl || (!projectName && !scanLabel)) return;
        heading.textContent = action + "?";
        description.textContent = projectName
          ? "This will permanently delete “" + projectName + "” and all its scans, findings and chats. This cannot be undone."
          : "This will permanently delete the scan for “" + scanLabel + "” and its findings. This cannot be undone.";
        form.action = deleteUrl;
        submit.textContent = action;
        submit.disabled = false;
        dialog.showModal();
      });
    });
    form.addEventListener("submit", () => { submit.disabled = true; });
    window.addEventListener("pageshow", () => dialog.close());
  }

  function initScoreTips() {
    const tip = document.getElementById("vs-score-tip");
    const scoreLabel = tip?.querySelector("strong");
    const timeLabel = tip?.querySelector("span");
    const delta = tip?.querySelector("small");
    if (!scoreLabel || !timeLabel || !delta) return;
    let active = null;
    let pinned = null;

    function hide() {
      active?.classList.remove("is-active");
      active = null;
      tip.hidden = true;
    }

    function dismiss() {
      pinned?.setAttribute("aria-pressed", "false");
      pinned = null;
      hide();
    }

    function show(point) {
      const marker = point.querySelector(".vs-spark-dot");
      if (active === point || !marker) return;
      hide();
      active = point;
      point.classList.add("is-active");
      const { score, time, change } = point.dataset;
      scoreLabel.textContent = "Readiness " + score + "/100";
      timeLabel.textContent = time;
      delta.hidden = change === "";
      delta.textContent = change === "0" ? "Unchanged since previous scan"
        : (Number(change) > 0 ? "+" : "") + change + " since previous scan";
      tip.hidden = false;
      const dot = marker.getBoundingClientRect();
      const left = (dot.left + dot.right - tip.offsetWidth) / 2;
      const top = dot.top - tip.offsetHeight - 9;
      tip.style.left = Math.max(8, Math.min(left, document.documentElement.clientWidth - tip.offsetWidth - 8)) + "px";
      tip.style.top = (top >= 8 ? top : dot.bottom + 9) + "px";
    }

    function toggle(point) {
      const wasPinned = point === pinned;
      dismiss();
      if (wasPinned) return;
      pinned = point;
      point.setAttribute("aria-pressed", "true");
      show(point);
    }

    document.querySelectorAll(".vs-spark-point").forEach((point) => {
      point.addEventListener("pointerenter", (e) => {
        if (e.pointerType !== "touch") show(point);
      });
      point.addEventListener("pointerleave", () => pinned ? show(pinned) : hide());
      point.addEventListener("focus", () => show(point));
      point.addEventListener("blur", dismiss);
      point.addEventListener("click", () => toggle(point));
      point.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          toggle(point);
        }
      });
    });
    document.addEventListener("pointerdown", (e) => {
      if (!e.target.closest(".vs-spark-point")) dismiss();
    });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") dismiss(); });
    window.addEventListener("scroll", dismiss, { passive: true });
    window.addEventListener("resize", dismiss);
  }

  function initSaveProjectModal() {
    const modal = document.getElementById("vs-save-project-modal");
    const card = document.getElementById("vs-save-project-card");
    const form = document.getElementById("vs-save-project-form");
    const nameInput = document.getElementById("vs-save-project-name");
    const urlInput = document.getElementById("vs-save-project-url");
    const targetEl = document.getElementById("vs-save-project-target");
    const closeBtn = document.getElementById("vs-save-project-close");
    const cancelBtn = document.getElementById("vs-save-project-cancel");
    if (!modal || !form || modal.dataset.vsBound === "1") return;
    modal.dataset.vsBound = "1";

    let lastTrigger = null;

    function hide() {
      if (modal.classList.contains("hidden")) return;
      modal.classList.add("hidden");
      if (lastTrigger && typeof lastTrigger.focus === "function") {
        lastTrigger.focus();
      }
    }

    function show(btn) {
      lastTrigger = btn || document.activeElement;
      form.action = btn.dataset.action || "";
      if (nameInput) nameInput.value = btn.dataset.suggestedName || "";
      if (urlInput) urlInput.value = "";
      if (targetEl) targetEl.textContent = btn.dataset.targetLabel || "";
      modal.classList.remove("hidden");
      if (nameInput) nameInput.focus();
      if (window.VibeShield) window.VibeShield.initWidgets(modal);
    }

    document.querySelectorAll("[data-vs-save-project]").forEach((btn) => {
      if (btn.dataset.vsBound === "1") return;
      btn.dataset.vsBound = "1";
      btn.addEventListener("click", () => show(btn));
    });

    if (closeBtn) closeBtn.addEventListener("click", hide);
    if (cancelBtn) cancelBtn.addEventListener("click", hide);
    modal.addEventListener("click", (event) => {
      if (card && !card.contains(event.target)) hide();
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !modal.classList.contains("hidden")) {
        hide();
      }
    });
  }

  function bootPageHelpers() {
    initGuestScanForm();
    initDeleteDialog();
    initScoreTips();
    initSaveProjectModal();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bootPageHelpers);
  } else {
    bootPageHelpers();
  }
})();
