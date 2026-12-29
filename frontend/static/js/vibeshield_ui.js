/**
 * VibeShield AI — Idempotent UI Initializer & Security Helpers (Stage 1)
 *
 * Rules:
 *  - Uses htmx.onLoad() so swapped fragments AND their root element initialize cleanly.
 *  - Strictly idempotent via data-vs-init guards.
 *  - Always destroys prior Chart.js instances before recreating on a canvas.
 *  - Auto-attaches X-CSRFToken to every htmx and fetch mutation.
 *  - Copy toast uses neutral Indigo/Slate palette (NO Emerald).
 */
(function () {
  "use strict";

  const chartRegistry = new WeakMap();
  let toastTimer = null;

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
    }, 2200);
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
        const original = triggerBtn.dataset.origLabel || triggerBtn.textContent.trim();
        triggerBtn.dataset.origLabel = original;
        triggerBtn.dataset.copied = "true";
        const span = triggerBtn.querySelector("[data-copy-label]");
        if (span) span.textContent = "Copied!";
        window.setTimeout(() => {
          triggerBtn.dataset.copied = "false";
          if (span) span.textContent = original;
        }, 1800);
      }
      showToast("Copied to clipboard");
    } catch (_err) {
      showToast("Unable to copy automatically — please select and copy manually.");
    }
  }

  function scoreColor(score) {
    if (score >= 80) return "#10B981"; // Healthy (Emerald strictly reserved)
    if (score >= 50) return "#EAB308"; // Amber
    return "#EF4444"; // Red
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

  function animateNumber(el, targetValue, durationMs) {
    if (!el) return;
    const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced) {
      el.textContent = String(targetValue);
      el.style.color = scoreColor(targetValue);
      return;
    }
    const start = performance.now();
    const from = 0;
    function step(now) {
      const progress = Math.min(1, (now - start) / durationMs);
      const eased = 1 - Math.pow(1 - progress, 3);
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
      destroyChartIfExists(canvas);

      const chart = new window.Chart(canvas, {
        type: "doughnut",
        data: {
          datasets: [
            {
              data: [score, 100 - score],
              backgroundColor: [scoreColor(score), "#1F2937"],
              borderWidth: 0,
              borderRadius: 6,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: true,
          rotation: -90,
          circumference: 180,
          cutout: "78%",
          animation: { duration: 750 },
          plugins: { legend: { display: false }, tooltip: { enabled: false } },
        },
      });
      chartRegistry.set(canvas, chart);

      const numId = canvas.dataset.scoreTarget;
      if (numId) {
        animateNumber(document.getElementById(numId), score, 750);
      }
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
              backgroundColor: ["#EF4444", "#F97316", "#EAB308", "#38BDF8", "#64748B"],
              borderRadius: 6,
              maxBarThickness: 34,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            x: {
              grid: { display: false },
              ticks: { color: "#94A3B8", font: { family: "Inter, sans-serif", size: 11 } },
            },
            y: {
              beginAtZero: true,
              ticks: { color: "#94A3B8", precision: 0, font: { family: "JetBrains Mono, monospace", size: 11 } },
              grid: { color: "#1F2937" },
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
      destroyChartIfExists(canvas);
      const chart = new window.Chart(canvas, {
        type: "line",
        data: {
          labels: points.map((p) => p.label),
          datasets: [
            {
              label: "Readiness Score",
              data: points.map((p) => p.score),
              borderColor: "#6366F1",
              backgroundColor: "rgba(99, 102, 241, 0.14)",
              tension: 0.35,
              fill: true,
              pointRadius: 3.5,
              pointBackgroundColor: "#F8FAFC",
              pointBorderColor: "#6366F1",
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            x: {
              grid: { display: false },
              ticks: { color: "#94A3B8", font: { size: 11 } },
            },
            y: {
              min: 0,
              max: 100,
              ticks: { color: "#94A3B8", font: { family: "JetBrains Mono, monospace", size: 11 } },
              grid: { color: "#1F2937" },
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
            b.setAttribute("aria-pressed", String(b === btn));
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

  function dismissFlash(el) {
    if (!el || el.dataset.vsDismissed === "1") return;
    el.dataset.vsDismissed = "1";
    const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced) {
      el.remove();
      return;
    }
    el.style.opacity = "0";
    el.style.transform = "translate3d(16px, 0, 0)";
    window.setTimeout(() => el.remove(), 320);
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
    initSeverityCharts(scope);
    initHistoryCharts(scope);
    initDiffs(scope);
    initCodeHighlighting(scope);
    initCopyButtons(scope);
    initDiffToggles(scope);
    initChatTriggers(scope);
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

  // Register CSP-safe Alpine components when @alpinejs/csp is loaded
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
    initWidgets: initVibeShieldWidgets,
    renderDiffElement,
  };
})();
