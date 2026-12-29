/**
 * VibeShield AI — Idempotent UI Initializer & Motion Helpers
 *
 * Rules:
 *  - Uses htmx.onLoad() so swapped fragments AND their root element initialize cleanly.
 *  - Strictly idempotent via WeakMap / dataset guards.
 *  - Destroys prior Chart.js instances before recreating.
 *  - Sets dynamic bar widths & SVG offsets via element.style (zero inline style="" in HTML).
 *  - Auto-attaches X-CSRFToken to every htmx and fetch mutation.
 *  - Score gauge animates once per completed result view (never replays on filter swaps).
 */
(function () {
  "use strict";

  const chartRegistry = new WeakMap();
  const animatedGauges = new Set();
  let toastTimer = null;

  function prefersReducedMotion() {
    return Boolean(
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
  }

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && meta.content && meta.content !== "NOTPROVIDED") {
      return meta.content;
    }
    const match = document.cookie.match(/(?:^|;\s*)csrftoken=([^;]+)/);
    return match ? decodeURIComponent(match[1]) : "";
  }

  function csrfHeaders(extra = {}) {
    return Object.assign({ "X-CSRFToken": getCsrfToken() }, extra);
  }

  function showToast(message) {
    const toast = document.getElementById("vs-global-toast");
    const label = document.getElementById("vs-global-toast-label");
    if (!toast || !label) return;
    label.textContent = message;
    toast.setAttribute("data-open", "true");
    if (toastTimer) window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => {
      toast.setAttribute("data-open", "false");
    }, 1800);
  }

  async function copyText(text, triggerBtn) {
    const payload = String(text || "");
    if (!payload) return;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(payload);
      } else {
        const ta = document.createElement("textarea");
        ta.value = payload;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
      }
      if (triggerBtn) {
        const labelEl = triggerBtn.querySelector("[data-copy-label]");
        const original = triggerBtn.dataset.origLabel || (labelEl ? labelEl.textContent.trim() : "");
        triggerBtn.dataset.origLabel = original;
        triggerBtn.dataset.copied = "true";
        if (labelEl) labelEl.textContent = "Copied";
        window.setTimeout(() => {
          triggerBtn.dataset.copied = "false";
          if (labelEl) labelEl.textContent = original;
        }, 1500);
      }
      showToast("Copied to clipboard");
    } catch (_err) {
      showToast("Unable to copy — select and copy manually.");
    }
  }

  function scoreColor(score) {
    if (score >= 80) return "#10B981"; // Healthy / Verified
    if (score >= 50) return "#EED266"; // Needs review (Medium)
    return "#FF867C"; // High risk (Critical)
  }

  function querySelfAndAll(root, selector) {
    const nodes = [];
    if (!root || root.nodeType !== 1) return nodes;
    if (root.matches && root.matches(selector)) {
      nodes.push(root);
    }
    if (root.querySelectorAll) {
      nodes.push(...root.querySelectorAll(selector));
    }
    return nodes;
  }

  function destroyChartIfExists(canvas) {
    if (typeof window.Chart === "undefined") return;
    const prev = chartRegistry.get(canvas) || window.Chart.getChart(canvas);
    if (prev && typeof prev.destroy === "function") {
      prev.destroy();
    }
    chartRegistry.delete(canvas);
  }

  function animateNumber(el, targetValue, durationMs, skipAnimation) {
    if (!el) return;
    if (skipAnimation || prefersReducedMotion()) {
      el.textContent = String(targetValue);
      el.style.color = scoreColor(targetValue);
      return;
    }
    const start = performance.now();
    const from = 0;
    function step(now) {
      const progress = Math.min(1, (now - start) / durationMs);
      // Matches cubic-bezier(0.22, 1, 0.36, 1)-like deceleration feel
      const eased = 1 - Math.pow(1 - progress, 3.2);
      const current = Math.round(from + (targetValue - from) * eased);
      el.textContent = String(current);
      el.style.color = scoreColor(current);
      if (progress < 1) {
        requestAnimationFrame(step);
      }
    }
    requestAnimationFrame(step);
  }

  function initScoreGauges(root) {
    if (typeof window.Chart === "undefined") return;
    querySelfAndAll(root, "canvas[data-vs-gauge]").forEach((canvas) => {
      const raw = Number(canvas.dataset.score);
      if (Number.isNaN(raw)) return;
      const score = Math.max(0, Math.min(100, raw));
      const key = canvas.dataset.scoreTarget || "";
      const alreadyPlayed = key && animatedGauges.has(key);
      if (key) animatedGauges.add(key);

      destroyChartIfExists(canvas);
      const isFullRing = canvas.dataset.gaugeStyle === "full";
      const chart = new window.Chart(canvas, {
        type: "doughnut",
        data: {
          datasets: [
            {
              data: [score, 100 - score],
              backgroundColor: [scoreColor(score), "#2A2C27"],
              borderWidth: 0,
              borderRadius: 4,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: true,
          rotation: isFullRing ? 0 : -90,
          circumference: isFullRing ? 360 : 180,
          cutout: isFullRing ? "82%" : "80%",
          animation: { duration: alreadyPlayed || prefersReducedMotion() ? 0 : 750 },
          plugins: { legend: { display: false }, tooltip: { enabled: false } },
        },
      });
      chartRegistry.set(canvas, chart);

      if (key) {
        animateNumber(document.getElementById(key), score, 750, alreadyPlayed);
      }
    });
  }

  function initSeverityDistributionBars(root) {
    querySelfAndAll(root, "[data-vs-bar-pct]").forEach((el) => {
      const pct = Math.max(0, Math.min(100, Number(el.dataset.vsBarPct) || 0));
      el.style.width = `${pct}%`;
    });
  }

  function initSeverityCharts(root) {
    if (typeof window.Chart === "undefined") return;
    querySelfAndAll(root, "canvas[data-vs-severity-chart]").forEach((canvas) => {
      let dataObj = {};
      try {
        dataObj = JSON.parse(canvas.dataset.counts || "{}");
      } catch (_e) {
        dataObj = {};
      }
      destroyChartIfExists(canvas);
      const chart = new window.Chart(canvas, {
        type: "bar",
        data: {
          labels: ["Critical", "High", "Medium", "Low", "Info"],
          datasets: [
            {
              label: "Open Findings",
              data: [
                dataObj.CRITICAL || 0,
                dataObj.HIGH || 0,
                dataObj.MEDIUM || 0,
                dataObj.LOW || 0,
                dataObj.INFO || 0,
              ],
              backgroundColor: ["#FF867C", "#FFA365", "#EED266", "#89C9F5", "#67695F"],
              borderRadius: 4,
              maxBarThickness: 28,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: { duration: prefersReducedMotion() ? 0 : 500 },
          plugins: { legend: { display: false } },
          scales: {
            x: {
              grid: { display: false },
              ticks: { color: "#A5A398", font: { family: "Inter, sans-serif", size: 11 } },
            },
            y: {
              beginAtZero: true,
              ticks: { color: "#919387", precision: 0, font: { family: "JetBrains Mono, monospace", size: 11 } },
              grid: { color: "#2A2C27" },
            },
          },
        },
      });
      chartRegistry.set(canvas, chart);
    });
  }

  function initHistoryCharts(root) {
    if (typeof window.Chart === "undefined") return;
    querySelfAndAll(root, "canvas[data-vs-history-chart]").forEach((canvas) => {
      let points = [];
      try {
        points = JSON.parse(canvas.dataset.points || "[]");
      } catch (_e) {
        points = [];
      }
      if (!points.length) return;
      const isSpark = canvas.dataset.spark === "1";
      destroyChartIfExists(canvas);
      const chart = new window.Chart(canvas, {
        type: "line",
        data: {
          labels: points.map((p) => p.label),
          datasets: [
            {
              label: "Readiness Score",
              data: points.map((p) => p.score),
              borderColor: "#E5A93C",
              backgroundColor: "rgba(229, 169, 60, 0.12)",
              borderWidth: isSpark ? 1.5 : 2,
              tension: 0.3,
              fill: !isSpark,
              pointRadius: isSpark ? 2 : 3,
              pointBackgroundColor: "#F2F0EA",
              pointBorderColor: "#E5A93C",
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: { duration: prefersReducedMotion() ? 0 : 450 },
          plugins: { legend: { display: false }, tooltip: { enabled: !isSpark } },
          scales: {
            x: {
              display: !isSpark,
              grid: { display: false },
              ticks: { color: "#919387", font: { family: "JetBrains Mono, monospace", size: 11 } },
            },
            y: {
              display: !isSpark,
              min: 0,
              max: 100,
              ticks: { color: "#919387", font: { family: "JetBrains Mono, monospace", size: 11 } },
              grid: { color: "#2A2C27" },
            },
          },
        },
      });
      chartRegistry.set(canvas, chart);
    });
  }

  function renderDiffElement(container, modeOverride) {
    if (typeof window.Diff2HtmlUI === "undefined") return;
    const rawDiff = container.dataset.diff || "";
    if (!rawDiff.trim()) return;
    const isMobile = window.innerWidth < 768;
    const outputFormat = modeOverride || (isMobile ? "line-by-line" : container.dataset.format || "side-by-side");
    container.dataset.format = outputFormat;

    const ui = new window.Diff2HtmlUI(container, rawDiff, {
      drawFileList: false,
      matching: "lines",
      outputFormat,
      colorScheme: "dark",
      highlight: true,
    });
    ui.draw();
    ui.highlightCode();
  }

  function initDiffs(root) {
    querySelfAndAll(root, "[data-vs-diff]").forEach((el) => {
      if (el.dataset.vsInit === "1") return;
      el.dataset.vsInit = "1";
      renderDiffElement(el);
    });
  }

  function initCodeHighlighting(root) {
    if (typeof window.hljs === "undefined") return;
    querySelfAndAll(root, "pre code[data-vs-hl]").forEach((block) => {
      if (block.dataset.vsInit === "1") return;
      block.dataset.vsInit = "1";
      window.hljs.highlightElement(block);
    });
  }

  function initIcons(root) {
    if (typeof window.lucide === "undefined") return;
    window.lucide.createIcons({
      nameAttr: "data-lucide",
      root: root && root.nodeType === 1 ? root : document,
    });
  }

  function initCopyButtons(root) {
    querySelfAndAll(root, "[data-vs-copy-target]").forEach((btn) => {
      if (btn.dataset.vsCopyBound === "1") return;
      btn.dataset.vsCopyBound = "1";
      btn.addEventListener("click", () => {
        const targetEl = document.getElementById(btn.dataset.vsCopyTarget);
        if (targetEl) {
          copyText(targetEl.textContent || targetEl.value || "", btn);
        }
      });
    });
  }

  function initDiffToggles(root) {
    querySelfAndAll(root, "[data-vs-diff-toggle]").forEach((btn) => {
      if (btn.dataset.vsToggleBound === "1") return;
      btn.dataset.vsToggleBound = "1";
      btn.addEventListener("click", () => {
        const target = document.getElementById(btn.dataset.vsDiffToggle);
        const mode = btn.dataset.mode || "line-by-line";
        if (!target) return;
        renderDiffElement(target, mode);
        const group = btn.closest("[data-vs-diff-toggle-group]");
        if (group) {
          group.querySelectorAll("[data-vs-diff-toggle]").forEach((b) => {
            const active = b === btn;
            b.setAttribute("aria-pressed", String(active));
            b.dataset.active = String(active);
          });
        }
      });
    });
  }

  function initChatTriggers(root) {
    querySelfAndAll(root, "[data-vs-open-chat]").forEach((btn) => {
      if (btn.dataset.vsChatBound === "1") return;
      btn.dataset.vsChatBound = "1";
      btn.addEventListener("click", () => {
        window.dispatchEvent(
          new CustomEvent("vs:open-chat", {
            detail: {
              findingId: btn.dataset.findingId || "",
              scanId: btn.dataset.scanId || "",
              findingTitle: btn.dataset.findingTitle || "",
              findingSeverity: btn.dataset.findingSeverity || "",
              findingSource: btn.dataset.findingSource || "",
              findingCwe: btn.dataset.findingCwe || "",
              findingPath: btn.dataset.findingPath || "",
            },
          })
        );
      });
    });
  }

  function initStatusTabs(root) {
    querySelfAndAll(root, "[data-vs-status-tab]").forEach((btn) => {
      if (btn.dataset.vsTabBound === "1") return;
      btn.dataset.vsTabBound = "1";
      btn.addEventListener("click", () => {
        const form = document.getElementById("vs-findings-filter-form");
        if (!form) return;
        const statusInput = form.querySelector('input[name="status"]');
        const suppressedInput = form.querySelector('input[name="show_suppressed"]');
        const tab = btn.dataset.vsStatusTab || "open";

        if (statusInput) {
          statusInput.value =
            tab === "fixed" ? "VERIFIED_FIXED" : tab === "open" ? "OPEN" : "";
        }
        if (suppressedInput) {
          suppressedInput.value = tab === "suppressed" ? "1" : "";
        }

        const bar = btn.closest("[role='tablist']");
        if (bar) {
          bar.querySelectorAll("[data-vs-status-tab]").forEach((b) => {
            b.setAttribute("aria-selected", String(b === btn));
          });
        }
        if (window.htmx) {
          window.htmx.trigger(form, "submit");
        }
      });
    });
  }

  function initRescanButtons(root) {
    querySelfAndAll(root, "[data-vs-rescan-url]").forEach((btn) => {
      if (btn.dataset.vsRescanBound === "1") return;
      btn.dataset.vsRescanBound = "1";
      btn.addEventListener("click", async () => {
        if (btn.disabled) return;
        const url = btn.dataset.vsRescanUrl;
        const scanType = btn.dataset.vsRescanType || "URL";
        if (!url) return;
        btn.disabled = true;
        try {
          const resp = await fetch(url, {
            method: "POST",
            credentials: "same-origin",
            headers: csrfHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ scan_type: scanType }),
          });
          const data = await resp.json().catch(() => ({}));
          if (resp.ok && data.id) {
            window.location.href = `/scans/${data.id}/`;
            return;
          }
          showToast(data.detail || data.error || "Could not start new scan.");
        } catch (_err) {
          showToast("Network error starting scan.");
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  function initPrintButtons(root) {
    querySelfAndAll(root, "[data-vs-print]").forEach((btn) => {
      if (btn.dataset.vsPrintBound === "1") return;
      btn.dataset.vsPrintBound = "1";
      btn.addEventListener("click", () => window.print());
    });
  }

  function dismissFlash(el) {
    if (!el || el.dataset.vsDismissed === "1") return;
    el.dataset.vsDismissed = "1";
    if (prefersReducedMotion()) {
      el.remove();
      return;
    }
    el.style.opacity = "0";
    el.style.transform = "translate3d(12px, 0, 0)";
    window.setTimeout(() => el.remove(), 260);
  }

  function initFlashMessages(root) {
    querySelfAndAll(root, "[data-vs-flash]").forEach((el) => {
      if (el.dataset.vsFlashBound === "1") return;
      el.dataset.vsFlashBound = "1";
      const closeBtn = el.querySelector("[data-vs-flash-close]");
      if (closeBtn) {
        closeBtn.addEventListener("click", () => dismissFlash(el));
      }
      const level = (el.dataset.flashLevel || "info").toLowerCase();
      const delayMs = level.includes("error") || level.includes("warning") ? 7000 : 3500;
      window.setTimeout(() => dismissFlash(el), delayMs);
    });
  }

  function initVibeShieldWidgets(rootEl) {
    const scope = rootEl && rootEl.nodeType === 1 ? rootEl : document.body;
    if (!scope) return;
    initScoreGauges(scope);
    initSeverityDistributionBars(scope);
    initSeverityCharts(scope);
    initHistoryCharts(scope);
    initDiffs(scope);
    initCodeHighlighting(scope);
    initCopyButtons(scope);
    initDiffToggles(scope);
    initChatTriggers(scope);
    initStatusTabs(scope);
    initRescanButtons(scope);
    initPrintButtons(scope);
    initFlashMessages(scope);
    initIcons(scope);
  }

  // Auto-attach Django CSRF token to every htmx mutation
  document.addEventListener("htmx:configRequest", (event) => {
    const token = getCsrfToken();
    if (token) {
      event.detail.headers["X-CSRFToken"] = token;
    }
  });

  // Register htmx.onLoad (fires on initial load AND every htmx swap including root element)
  if (typeof window.htmx !== "undefined" && typeof window.htmx.onLoad === "function") {
    window.htmx.onLoad((content) => {
      initVibeShieldWidgets(content);
    });
  } else {
    document.addEventListener("DOMContentLoaded", () => {
      initVibeShieldWidgets(document.body);
    });
  }

  // Register CSP-safe Alpine components
  document.addEventListener("alpine:init", () => {
    window.Alpine.data("findingCard", () => ({
      expanded: false,
      toggle() {
        this.expanded = !this.expanded;
        if (this.expanded) {
          this.$nextTick(() => initVibeShieldWidgets(this.$el));
        }
      },
    }));
  });

  window.VibeShield = {
    getCsrfToken,
    csrfHeaders,
    showToast,
    copyText,
    prefersReducedMotion,
    initWidgets: initVibeShieldWidgets,
    renderDiffElement,
  };
})();
