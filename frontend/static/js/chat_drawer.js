/**
 * VibeShield AI — Top-Level Slide-Over AI Helper Chatbot Drawer (Stage 2)
 *
 * Security & Lifecycle Guarantees:
 *  - Mounted OUTSIDE all htmx polling/filtering/re-verify swap containers.
 *  - Streams via fetch() POST with Django X-CSRFToken (NOT EventSource).
 *  - Sanitizes the FULL accumulated Markdown text on every stream update using
 *    DOMPurify with USE_PROFILES: { html: true } and FORBID_TAGS: ['img','form','style'].
 *  - Uses direct DOM updates for messages (zero @alpinejs/csp x-for reactivity issues).
 */
(function () {
  "use strict";

  const FORBID_TAGS = ["img", "form", "style"];

  function renderSafeMarkdown(rawText) {
    const text = String(rawText || "");
    let html = "";
    if (window.marked && typeof window.marked.parse === "function") {
      html = window.marked.parse(text, { breaks: true, gfm: true });
    } else {
      const esc = document.createElement("div");
      esc.textContent = text;
      html = esc.innerHTML.replace(/\n/g, "<br>");
    }

    if (window.DOMPurify && typeof window.DOMPurify.sanitize === "function") {
      return window.DOMPurify.sanitize(html, {
        USE_PROFILES: { html: true },
        FORBID_TAGS,
      });
    }
    const fallback = document.createElement("div");
    fallback.textContent = text;
    return fallback.innerHTML;
  }

  function createMessageNode(role, initialText) {
    const wrapper = document.createElement("div");
    wrapper.className = "space-y-1.5 vs-msg-item";

    const label = document.createElement("div");
    label.className = "font-mono text-[10px] font-medium uppercase tracking-wider text-ink-muted";
    label.textContent = role === "user" ? "You" : "VibeShield AI";

    const bubble = document.createElement("div");
    bubble.className =
      role === "user"
        ? "rounded-[8px] px-4 py-3 text-sm leading-relaxed border bg-surface-elevated border-border-hairline text-ink"
        : "rounded-[8px] px-4 py-3 text-sm leading-relaxed border bg-canvas border-border-hairline border-l-2 border-l-brand text-ink vs-markdown";

    const body = document.createElement("div");
    body.innerHTML = renderSafeMarkdown(initialText || "");
    bubble.appendChild(body);

    const refs = document.createElement("p");
    refs.className = "hidden text-[10px] font-mono text-ink-muted truncate";

    wrapper.appendChild(label);
    wrapper.appendChild(bubble);
    wrapper.appendChild(refs);
    return { wrapper, body, refs };
  }

  const state = {
    findingId: "",
    scanId: "",
    streaming: false,
    abortController: null,
  };

  function el(id) {
    return document.getElementById(id);
  }

  function setError(msg) {
    const box = el("vs-chat-error");
    if (!box) return;
    if (msg) {
      box.textContent = msg;
      box.classList.remove("hidden");
    } else {
      box.textContent = "";
      box.classList.add("hidden");
    }
  }

  function setStreamingUi(isStreaming) {
    state.streaming = isStreaming;
    const typing = el("vs-chat-typing");
    const stopBtn = el("vs-chat-stop");
    const sendBtn = el("vs-chat-send");
    if (typing) typing.classList.toggle("hidden", !isStreaming);
    if (stopBtn) stopBtn.classList.toggle("hidden", !isStreaming);
    if (sendBtn) sendBtn.disabled = isStreaming;
  }

  function scrollToBottom() {
    const scroller = el("vs-chat-scroll");
    if (scroller) scroller.scrollTop = scroller.scrollHeight;
  }

  function updateEmptyVisibility() {
    const empty = el("vs-chat-empty");
    const list = el("vs-chat-messages");
    if (!empty || !list) return;
    empty.classList.toggle("hidden", list.children.length > 0);
  }

  async function loadHistory(findingId) {
    if (!findingId) return;
    const requestedId = String(findingId);
    try {
      const resp = await fetch(`/api/v1/findings/${encodeURIComponent(requestedId)}/chat/history/`, {
        method: "GET",
        credentials: "same-origin",
        headers: { Accept: "application/json" },
      });
      if (!resp.ok || state.findingId !== requestedId) return;
      const data = await resp.json();
      const list = el("vs-chat-messages");
      if (!list || state.findingId !== requestedId || list.children.length > 0) return;

      (data.messages || []).forEach((m) => {
        const node = createMessageNode(m.role, m.content || "");
        const refFiles = (m.owasp_refs || []).map((r) => r.source_file).filter(Boolean);
        if (refFiles.length > 0) {
          node.refs.textContent = "Refs: " + refFiles.join(" · ");
          node.refs.classList.remove("hidden");
        }
        list.appendChild(node.wrapper);
      });
      updateEmptyVisibility();
      scrollToBottom();
    } catch (_err) {
      // Non-fatal
    }
  }

  async function sendMessage(presetText) {
    const input = el("vs-chat-input");
    const list = el("vs-chat-messages");
    const modelBadge = el("vs-chat-model-badge");
    if (!list) return;

    const text = String(presetText !== undefined ? presetText : (input ? input.value : "")).trim();
    if (!text || state.streaming) return;
    if (!state.findingId && !state.scanId) {
      setError("Open a scan page first to ask the AI Repair Helper.");
      return;
    }

    setError("");
    if (input && presetText === undefined) input.value = "";

    const userNode = createMessageNode("user", text);
    list.appendChild(userNode.wrapper);

    const botNode = createMessageNode("assistant", "");
    list.appendChild(botNode.wrapper);
    updateEmptyVisibility();
    scrollToBottom();

    const endpoint = state.findingId
      ? `/api/v1/findings/${encodeURIComponent(state.findingId)}/chat/stream/`
      : `/api/v1/scans/${encodeURIComponent(state.scanId)}/chat/stream/`;

    setStreamingUi(true);
    state.abortController = new AbortController();
    let accumulated = "";

    try {
      const headers = window.VibeShield
        ? window.VibeShield.csrfHeaders({ "Content-Type": "application/json" })
        : { "Content-Type": "application/json" };

      const resp = await fetch(endpoint, {
        method: "POST",
        credentials: "same-origin",
        headers,
        body: JSON.stringify({ message: text }),
        signal: state.abortController.signal,
      });

      if (!resp.ok) {
        let detail = `Chat request failed (HTTP ${resp.status}).`;
        try {
          const errJson = await resp.json();
          if (errJson.detail) detail = errJson.detail;
        } catch (_e) {
          // ignore
        }
        botNode.wrapper.remove();
        updateEmptyVisibility();
        setError(detail);
        return;
      }

      if (!resp.body || typeof resp.body.getReader !== "function") {
        accumulated = await resp.text();
        botNode.body.innerHTML = renderSafeMarkdown(accumulated);
        scrollToBottom();
        return;
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let buffer = "";

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });

        const lines = buffer.split("\n");
        buffer = lines.pop() || "";

        for (const rawLine of lines) {
          const line = rawLine.trim();
          if (!line.startsWith("data:")) continue;
          const payload = line.slice(5).trim();
          if (payload === "[DONE]") continue;

          try {
            const evt = JSON.parse(payload);
            if (evt.type === "meta" && Array.isArray(evt.owasp_refs)) {
              const refFiles = evt.owasp_refs.map((r) => r.source_file).filter(Boolean);
              if (refFiles.length > 0) {
                botNode.refs.textContent = "OWASP refs: " + refFiles.join(" · ");
                botNode.refs.classList.remove("hidden");
              }
            } else if (evt.type === "model" && evt.model && modelBadge) {
              modelBadge.textContent = evt.model;
              modelBadge.classList.remove("hidden");
            } else if (evt.type === "token" && typeof evt.text === "string") {
              accumulated += evt.text;
              botNode.body.innerHTML = renderSafeMarkdown(accumulated);
              scrollToBottom();
            } else if (evt.type === "error" && evt.detail) {
              setError(evt.detail);
            }
          } catch (_jsonErr) {
            // ignore malformed chunk
          }
        }
      }

      if (!accumulated.trim()) {
        botNode.wrapper.remove();
        updateEmptyVisibility();
        setError("No reply received from the AI service. Please try again.");
        return;
      }

      if (window.hljs) {
        botNode.body.querySelectorAll("pre code").forEach((block) => {
          window.hljs.highlightElement(block);
        });
      }
      scrollToBottom();
    } catch (err) {
      if (err && err.name !== "AbortError") {
        setError("Connection lost while streaming reply. Please try again.");
      }
    } finally {
      state.abortController = null;
      setStreamingUi(false);
    }
  }

  function bindDrawerControls() {
    const form = el("vs-chat-form");
    const input = el("vs-chat-input");
    const stopBtn = el("vs-chat-stop");

    if (form && !form.dataset.vsBound) {
      form.dataset.vsBound = "1";
      form.addEventListener("submit", (e) => {
        e.preventDefault();
        sendMessage();
      });
    }
    if (input && !input.dataset.vsBound) {
      input.dataset.vsBound = "1";
      input.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && !e.shiftKey) {
          e.preventDefault();
          sendMessage();
        }
      });
    }
    if (stopBtn && !stopBtn.dataset.vsBound) {
      stopBtn.dataset.vsBound = "1";
      stopBtn.addEventListener("click", () => {
        if (state.abortController) {
          state.abortController.abort();
          state.abortController = null;
        }
        setStreamingUi(false);
      });
    }
    document.querySelectorAll("[data-vs-starter]").forEach((btn) => {
      if (btn.dataset.vsBound) return;
      btn.dataset.vsBound = "1";
      btn.addEventListener("click", () => {
        sendMessage(btn.dataset.vsStarter || "");
      });
    });
  }

  document.addEventListener("alpine:init", () => {
    window.Alpine.data("chatDrawer", () => ({
      open: false,
      init() {
        bindDrawerControls();
        window.addEventListener("vs:open-chat", (event) => {
          const d = event.detail || {};
          const nextFindingId = String(d.findingId || "");
          const nextScanId = String(d.scanId || "");
          const changed =
            (nextFindingId && nextFindingId !== state.findingId) ||
            (!nextFindingId && nextScanId && (nextScanId !== state.scanId || state.findingId));

          this.lastTrigger = document.activeElement;
          this.open = true;
          setError("");
          bindDrawerControls();

          if (changed || (!state.findingId && !state.scanId)) {
            if (state.abortController) {
              state.abortController.abort();
              state.abortController = null;
            }
            setStreamingUi(false);
            state.findingId = nextFindingId;
            state.scanId = nextScanId;
            const titleEl = el("vs-chat-finding-title");
            const pathEl = el("vs-chat-finding-path");
            const modelBadge = el("vs-chat-model-badge");
            const list = el("vs-chat-messages");
            if (titleEl) titleEl.textContent = d.findingTitle || "Pre-Launch Security Q&A";
            if (pathEl) pathEl.textContent = d.findingPath || "";
            if (modelBadge) modelBadge.classList.add("hidden");
            if (list) list.innerHTML = "";
            updateEmptyVisibility();
            if (state.findingId) loadHistory(state.findingId);
          }

          this.$nextTick(() => {
            if (window.VibeShield) window.VibeShield.initWidgets(this.$el);
            const inp = el("vs-chat-input");
            if (inp) inp.focus();
          });
        });
      },
      lastTrigger: null,
      close() {
        if (!this.open) return;
        this.open = false;
        if (this.lastTrigger && typeof this.lastTrigger.focus === "function") {
          this.lastTrigger.focus();
        }
      },
    }));
  });
})();
