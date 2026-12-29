/**
 * VibeShield AI — CSP-safe Alpine components for Dashboard, Domain Verify & Landing Guest Bar.
 */
(function () {
  "use strict";

  document.addEventListener("alpine:init", () => {
    window.Alpine.data("newProjectModal", () => ({
      open: false,
      mode: "url",
      show() {
        this.open = true;
        this.$nextTick(() => {
          if (window.VibeShield) window.VibeShield.initWidgets(this.$el);
        });
      },
      hide() {
        this.open = false;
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
          ? "bg-brand/15 border-brand text-ink"
          : "bg-canvas border-border-hairline text-ink-muted";
      },
      get githubTabClass() {
        return this.mode === "github"
          ? "bg-brand/15 border-brand text-ink"
          : "bg-canvas border-border-hairline text-ink-muted";
      },
      get zipTabClass() {
        return this.mode === "zip"
          ? "bg-brand/15 border-brand text-ink"
          : "bg-canvas border-border-hairline text-ink-muted";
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
      get metaTabClass() {
        return this.tab === "meta"
          ? "border-brand text-ink bg-brand/15"
          : "border-transparent text-ink-muted hover:text-ink";
      },
      get fileTabClass() {
        return this.tab === "file"
          ? "border-brand text-ink bg-brand/15"
          : "border-transparent text-ink-muted hover:text-ink";
      },
      get dnsTabClass() {
        return this.tab === "dns"
          ? "border-brand text-ink bg-brand/15"
          : "border-transparent text-ink-muted hover:text-ink";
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
      if (label) label.textContent = loading ? "Starting scan…" : "Scan Free";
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

  function initConfirmForms() {
    document.querySelectorAll("form[data-vs-confirm]").forEach((form) => {
      if (form.dataset.vsConfirmBound === "1") return;
      form.dataset.vsConfirmBound = "1";
      form.addEventListener("submit", (event) => {
        const msg = form.dataset.vsConfirm || "Are you sure?";
        if (!window.confirm(msg)) {
          event.preventDefault();
        }
      });
    });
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

    function hide() {
      modal.classList.add("hidden");
    }

    function show(btn) {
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
  }

  function bootPageHelpers() {
    initGuestScanForm();
    initConfirmForms();
    initSaveProjectModal();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bootPageHelpers);
  } else {
    bootPageHelpers();
  }
})();
