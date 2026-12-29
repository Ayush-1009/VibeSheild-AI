/**
 * VibeShield AI — Hero Signature Security Inspection Sequence (Animation B)
 *
 * Timeline (one-shot, stops cleanly after 5500ms, never loops endlessly):
 *   0-500ms:    Code panel settles in
 *   500-2500ms: Thin horizontal amber inspection line sweeps top -> bottom (transform translate3d only)
 *   1500-2500ms: Vulnerable line receives soft red highlight
 *   2200-3000ms: Critical severity marker and explanation appear
 *   3500-4500ms: Suggested env-var fix diff line appears beneath affected code
 *   4500-5500ms: Final inspection state settles
 *
 * Also supports Replay, Show fix / Hide fix manual toggle, and View example scan modal.
 * Under prefers-reduced-motion: displays final state immediately with zero sweep.
 */
(function () {
  "use strict";

  function reducedMotion() {
    return Boolean(
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
  }

  function initInspectionDemo() {
    const panel = document.getElementById("vs-inspect-demo");
    if (!panel || panel.dataset.vsInit === "1") return;
    panel.dataset.vsInit = "1";

    const codeArea = document.getElementById("vs-inspect-code");
    const scanline = document.getElementById("vs-inspect-scanline");
    const vulnLine = document.getElementById("vs-inspect-vuln-line");
    const findingBox = document.getElementById("vs-inspect-finding");
    const fixLine = document.getElementById("vs-inspect-fix-line");
    const fixToggleBtn = document.getElementById("vs-inspect-fix-toggle");
    const fixToggleLabel = document.getElementById("vs-inspect-fix-label");
    const replayBtn = document.getElementById("vs-inspect-replay");
    const statusLabel = document.getElementById("vs-inspect-status");

    let timers = [];
    let rafId = null;
    let fixVisible = false;

    function clearSequence() {
      timers.forEach((id) => window.clearTimeout(id));
      timers = [];
      if (rafId !== null) {
        window.cancelAnimationFrame(rafId);
        rafId = null;
      }
    }

    function setFixVisibility(show) {
      fixVisible = show;
      if (fixLine) {
        fixLine.hidden = !show;
        fixLine.dataset.shown = String(show);
      }
      if (fixToggleLabel) {
        fixToggleLabel.textContent = show ? "Hide fix" : "Show fix";
      }
      if (fixToggleBtn) {
        fixToggleBtn.setAttribute("aria-expanded", String(show));
      }
    }

    function applyFinalState() {
      clearSequence();
      if (scanline) {
        scanline.style.opacity = "0";
        scanline.style.transform = "translate3d(0, 0, 0)";
      }
      if (vulnLine) vulnLine.dataset.flagged = "true";
      if (findingBox) findingBox.dataset.shown = "true";
      setFixVisibility(true);
      if (statusLabel) statusLabel.textContent = "1 critical finding · example";
    }

    function runScanlineSweep(durationMs) {
      if (!scanline || !codeArea) return;
      const height = Math.max(110, codeArea.scrollHeight - 4);
      const start = performance.now();
      scanline.style.opacity = "1";

      function tick(now) {
        const t = Math.min(1, (now - start) / durationMs);
        // Smooth cubic-bezier(0.22, 1, 0.36, 1)-inspired easing
        const eased = 1 - Math.pow(1 - t, 2.2);
        const y = Math.round(eased * height);
        scanline.style.transform = `translate3d(0, ${y}px, 0)`;
        if (t < 1) {
          rafId = window.requestAnimationFrame(tick);
        } else {
          scanline.style.opacity = "0";
          rafId = null;
        }
      }
      rafId = window.requestAnimationFrame(tick);
    }

    function playSequence() {
      if (reducedMotion()) {
        applyFinalState();
        return;
      }
      clearSequence();

      if (vulnLine) vulnLine.dataset.flagged = "false";
      if (findingBox) findingBox.dataset.shown = "false";
      setFixVisibility(false);
      if (scanline) {
        scanline.style.opacity = "0";
        scanline.style.transform = "translate3d(0, 0, 0)";
      }
      if (statusLabel) statusLabel.textContent = "Example ready";

      // 500-2500ms: horizontal amber inspection line sweeps top -> bottom
      timers.push(window.setTimeout(() => {
        if (statusLabel) statusLabel.textContent = "Inspecting config.ts…";
        runScanlineSweep(2000);
      }, 500));

      // 1500ms: vulnerable line receives soft red highlight
      timers.push(window.setTimeout(() => {
        if (vulnLine) vulnLine.dataset.flagged = "true";
      }, 1500));

      // 2200ms: critical severity marker + finding explanation appear
      timers.push(window.setTimeout(() => {
        if (findingBox) findingBox.dataset.shown = "true";
        if (statusLabel) statusLabel.textContent = "1 critical finding · example";
      }, 2200));

      // 3500ms: suggested env-var fix appears beneath vulnerable code
      timers.push(window.setTimeout(() => {
        setFixVisibility(true);
      }, 3500));

      // 4500-5500ms: sequence settled cleanly
      timers.push(window.setTimeout(() => {
        if (scanline) scanline.style.opacity = "0";
      }, 4600));
    }

    if (fixToggleBtn) {
      fixToggleBtn.addEventListener("click", () => {
        clearSequence();
        if (scanline) scanline.style.opacity = "0";
        if (vulnLine) vulnLine.dataset.flagged = "true";
        if (findingBox) findingBox.dataset.shown = "true";
        setFixVisibility(!fixVisible);
      });
    }

    if (replayBtn) {
      replayBtn.addEventListener("click", () => {
        playSequence();
      });
    }

    playSequence();
  }

  function initExamplePreviewModal() {
    const modal = document.getElementById("vs-example-scan-modal");
    const card = document.getElementById("vs-example-scan-card");
    const openBtns = document.querySelectorAll("[data-vs-open-example]");
    const closeBtns = document.querySelectorAll("[data-vs-close-example]");
    if (!modal || modal.dataset.vsInit === "1") return;
    modal.dataset.vsInit = "1";

    let lastTrigger = null;

    function openModal(trigger) {
      lastTrigger = trigger || document.activeElement;
      modal.classList.remove("hidden");
      const firstClose = modal.querySelector("[data-vs-close-example]");
      if (firstClose) firstClose.focus();
      if (window.VibeShield) window.VibeShield.initWidgets(modal);
    }

    function closeModal() {
      if (modal.classList.contains("hidden")) return;
      modal.classList.add("hidden");
      if (lastTrigger && typeof lastTrigger.focus === "function") {
        lastTrigger.focus();
      }
    }

    openBtns.forEach((btn) => {
      btn.addEventListener("click", () => openModal(btn));
    });
    closeBtns.forEach((btn) => {
      btn.addEventListener("click", closeModal);
    });
    modal.addEventListener("click", (event) => {
      if (card && !card.contains(event.target)) closeModal();
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !modal.classList.contains("hidden")) {
        closeModal();
      }
    });
  }

  function boot() {
    initInspectionDemo();
    initExamplePreviewModal();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
