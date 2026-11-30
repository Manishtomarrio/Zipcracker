/* ZipCrack dashboard — vanilla JS, no build step. */
(function () {
  "use strict";

  const state = {
    archive: null,
    source: "builtin",
    scans: new Map(),
    pollTimer: null,
    known: new Set(),
  };

  const $ = (id) => document.getElementById(id);

  // ------------------------------------------------------------------ helpers
  function fmtBytes(bytes) {
    if (!bytes && bytes !== 0) return "—";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let value = bytes;
    let i = 0;
    while (value >= 1024 && i < units.length - 1) {
      value /= 1024;
      i += 1;
    }
    return `${value >= 100 || i === 0 ? Math.round(value) : value.toFixed(1)} ${units[i]}`;
  }

  function fmtNumber(n) {
    if (n === null || n === undefined) return "—";
    return Number(n).toLocaleString("en-US");
  }

  function fmtDuration(seconds) {
    if (seconds === null || seconds === undefined) return "—";
    const s = Math.max(0, Math.round(seconds));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    if (h) return `${h}h ${String(m).padStart(2, "0")}m`;
    if (m) return `${m}m ${String(sec).padStart(2, "0")}s`;
    return `${sec}s`;
  }

  async function api(path, options) {
    const response = await fetch(path, options);
    let payload = null;
    try {
      payload = await response.json();
    } catch (err) {
      payload = { error: `HTTP ${response.status}` };
    }
    if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
    return payload;
  }

  // ------------------------------------------------------------------ upload
  function setArchive(file) {
    state.archive = file;
    const dropzone = $("dropzone");
    const empty = $("dz-empty");
    const info = $("dz-file");
    if (file) {
      dropzone.classList.add("filled");
      empty.hidden = true;
      info.hidden = false;
      $("dz-name").textContent = file.name;
      $("dz-size").textContent = fmtBytes(file.size);
    } else {
      dropzone.classList.remove("filled");
      empty.hidden = false;
      info.hidden = true;
      $("archive-input").value = "";
    }
  }

  function setupDropzone() {
    const dropzone = $("dropzone");
    const input = $("archive-input");

    dropzone.addEventListener("click", (event) => {
      if (event.target.closest("#dz-clear")) return;
      input.click();
    });
    dropzone.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        input.click();
      }
    });
    input.addEventListener("change", () => setArchive(input.files[0] || null));

    ["dragenter", "dragover"].forEach((type) =>
      dropzone.addEventListener(type, (event) => {
        event.preventDefault();
        dropzone.classList.add("drag");
      })
    );
    ["dragleave", "drop"].forEach((type) =>
      dropzone.addEventListener(type, (event) => {
        event.preventDefault();
        dropzone.classList.remove("drag");
      })
    );
    dropzone.addEventListener("drop", (event) => {
      const file = event.dataTransfer.files[0];
      if (file) setArchive(file);
    });

    $("dz-clear").addEventListener("click", (event) => {
      event.stopPropagation();
      setArchive(null);
    });
  }

  function setupSourceSegment() {
    const segment = $("source-segment");
    segment.addEventListener("click", (event) => {
      const button = event.target.closest(".seg");
      if (!button) return;
      state.source = button.dataset.source;
      segment.querySelectorAll(".seg").forEach((item) => item.classList.toggle("active", item === button));
      $("field-builtin").hidden = state.source !== "builtin";
      $("field-upload").hidden = state.source !== "upload";
      $("field-numeric").hidden = state.source !== "numeric";
    });
  }

  // ------------------------------------------------------------------ scans
  async function loadCapabilities() {
    try {
      const data = await api("/api/health");
      const caps = data.capabilities || {};
      $("badge-cpu").textContent = `${caps.cpu_count || 1} cores`;
      $("badge-cpu").className = "badge badge-ok";
      const aes = caps.aes_backend || "none";
      $("badge-aes").textContent = aes === "none" ? "aes unavailable" : `aes ${aes}`;
      $("badge-aes").className = aes === "none" ? "badge badge-warn" : "badge badge-ok";
      $("badge-version").textContent = `v${caps.version || "?"}`;
      $("workers-input").value = Math.min(8, caps.cpu_count || 1);
    } catch (err) {
      /* the server may still be starting */
    }
  }

  async function loadWordlists() {
    try {
      const data = await api("/api/wordlists");
      const select = $("builtin-select");
      select.innerHTML = "";
      (data.wordlists || []).forEach((item) => {
        const option = document.createElement("option");
        option.value = item.id;
        option.textContent = `${item.id} — ${item.words.toLocaleString("en-US")} candidates`;
        select.appendChild(option);
      });
      updateBuiltinHint();
      select.addEventListener("change", updateBuiltinHint);
    } catch (err) {
      /* ignore */
    }
  }

  function updateBuiltinHint() {
    const id = $("builtin-select").value;
    fetch("/api/wordlists")
      .then((r) => r.json())
      .then((data) => {
        const item = (data.wordlists || []).find((w) => w.id === id);
        if (item) $("builtin-hint").textContent = item.description;
      })
      .catch(() => {});
  }

  function renderScans(scans) {
    const container = $("scans");
    container.innerHTML = "";
    $("scan-counter").textContent = scans.length;
    $("scans-empty").hidden = scans.length > 0;

    scans.forEach((scan) => {
      const card = document.createElement("div");
      card.className = "card";

      const status = scan.status || "queued";
      const top = document.createElement("div");
      top.className = "card-top";
      top.innerHTML = `
        <span class="pill pill-${status}">${status}</span>
        <span class="card-name"></span>
        <span class="card-sub">${scan.archive?.encryption || ""} · ${fmtBytes(scan.archive?.size)}</span>`;
      top.querySelector(".card-name").textContent = scan.label || scan.archive?.name || "archive";
      card.appendChild(top);

      const progress = document.createElement("div");
      progress.className = "progress";
      const fill = document.createElement("div");
      fill.className = "progress-fill" + (status === "found" ? " found" : "");
      fill.style.width = `${status === "found" ? 100 : scan.progress || 0}%`;
      progress.appendChild(fill);
      card.appendChild(progress);

      const stats = document.createElement("div");
      stats.className = "stats";
      stats.innerHTML = `
        <div class="stat"><span class="stat-label">Tried</span><span class="stat-value">${fmtNumber(scan.attempts)}</span></div>
        <div class="stat"><span class="stat-label">Rate</span><span class="stat-value">${fmtNumber(scan.rate)}/s</span></div>
        <div class="stat"><span class="stat-label">Elapsed</span><span class="stat-value">${fmtDuration(scan.elapsed)}</span></div>
        <div class="stat"><span class="stat-label">ETA</span><span class="stat-value">${scan.eta ? fmtDuration(scan.eta) : "—"}</span></div>
        <div class="stat"><span class="stat-label">Candidates</span><span class="stat-value">${fmtNumber(scan.total)}</span></div>`;
      card.appendChild(stats);

      if (scan.found_password) {
        const found = document.createElement("div");
        found.className = "found-box";
        found.innerHTML = `
          <span class="label">Password recovered</span>
          <span class="found-pw"></span>
          <span class="spacer"></span>`;
        found.querySelector(".found-pw").textContent = scan.found_password;
        const copy = document.createElement("button");
        copy.className = "btn btn-ghost btn-sm";
        copy.textContent = "Copy";
        copy.addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(scan.found_password);
            copy.textContent = "Copied ✓";
            setTimeout(() => (copy.textContent = "Copy"), 1600);
          } catch (err) {
            copy.textContent = "Ctrl+C";
          }
        });
        const download = document.createElement("a");
        download.className = "btn btn-ghost btn-sm";
        download.href = `/api/scans/${scan.id}/download`;
        download.textContent = "Download decrypted";
        found.appendChild(copy);
        found.appendChild(download);
        card.appendChild(found);
      } else if (scan.error) {
        const error = document.createElement("div");
        error.className = "card-error";
        error.textContent = scan.error;
        card.appendChild(error);
      } else if (status === "running" || status === "queued") {
        const current = document.createElement("div");
        current.className = "current";
        current.innerHTML = `<b>testing</b><span></span>`;
        current.querySelector("span").textContent = scan.current_candidate || "…";
        card.appendChild(current);
      }

      if (scan.entries && scan.entries.length) {
        const details = document.createElement("details");
        details.className = "entries";
        const label = scan.entries.length === 1 ? "entry" : "entries";
        details.innerHTML = `<summary>${scan.entries.length} ${label}</summary><ul></ul>`;
        const list = details.querySelector("ul");
        scan.entries.forEach((entry) => {
          const item = document.createElement("li");
          item.textContent = `${entry.name} · ${fmtBytes(entry.size)}`;
          if (entry.encrypted) {
            const enc = document.createElement("span");
            enc.className = "enc";
            enc.textContent = entry.encryption;
            item.appendChild(enc);
          }
          list.appendChild(item);
        });
        card.appendChild(details);
      }

      const actions = document.createElement("div");
      actions.className = "card-actions";
      if (status === "running" || status === "queued") {
        const stop = document.createElement("button");
        stop.className = "btn btn-danger btn-sm";
        stop.textContent = "Stop";
        stop.addEventListener("click", async () => {
          stop.disabled = true;
          try {
            await api(`/api/scans/${scan.id}/stop`, { method: "POST" });
          } catch (err) {
            /* ignore */
          }
          refresh();
        });
        actions.appendChild(stop);
      }
      card.appendChild(actions);

      container.appendChild(card);
    });
  }

  async function refresh() {
    try {
      const data = await api("/api/scans");
      const scans = data.scans || [];
      // Pull the entry list once per scan so the card can show what is inside.
      await Promise.all(
        scans.map(async (scan) => {
          if (state.known.has(scan.id) && scan.status !== "running") return;
          try {
            const entries = await api(`/api/scans/${scan.id}/entries`);
            scan.entries = entries.entries || [];
            if (entries.entries && entries.entries.length) state.known.add(scan.id);
          } catch (err) {
            /* ignore */
          }
        })
      );
      renderScans(scans);
      const running = scans.some((scan) => scan.status === "running" || scan.status === "queued");
      if (running && !state.pollTimer) {
        state.pollTimer = setInterval(refresh, 900);
      } else if (!running && state.pollTimer) {
        clearInterval(state.pollTimer);
        state.pollTimer = null;
      }
    } catch (err) {
      /* ignore transient errors */
    }
  }

  // ------------------------------------------------------------------ submit
  function setupForm() {
    const form = $("scan-form");
    const button = $("start-btn");
    const errorBox = $("form-error");

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      errorBox.hidden = true;

      if (!state.archive) {
        errorBox.textContent = "Select a .zip archive first.";
        errorBox.hidden = false;
        return;
      }

      const body = new FormData();
      body.append("archive", state.archive);
      body.append("source", state.source);
      body.append("variants", $("variants-select").value);
      body.append("workers", $("workers-input").value || "1");

      if (state.source === "builtin") {
        body.append("builtin", $("builtin-select").value);
      } else if (state.source === "upload") {
        const file = $("wordlist-input").files[0];
        if (!file) {
          errorBox.textContent = "Choose a word list file.";
          errorBox.hidden = false;
          return;
        }
        body.append("wordlist", file);
      } else {
        body.append("numeric_start", $("numeric-start").value || "0");
        body.append("numeric_end", $("numeric-end").value || "9999");
      }

      button.disabled = true;
      button.querySelector(".spinner").hidden = false;
      button.querySelector(".btn-label").textContent = "Uploading…";

      try {
        await api("/api/scans", { method: "POST", body });
        setArchive(null);
        errorBox.hidden = true;
        await refresh();
      } catch (err) {
        errorBox.textContent = err.message || "Could not start the scan.";
        errorBox.hidden = false;
      } finally {
        button.disabled = false;
        button.querySelector(".spinner").hidden = true;
        button.querySelector(".btn-label").textContent = "Start scan";
      }
    });
  }

  // ------------------------------------------------------------------ boot
  function boot() {
    setupDropzone();
    setupSourceSegment();
    setupForm();
    loadCapabilities();
    loadWordlists();
    // The list container keeps its animation across polls; the cards inside
    // are re-created on every update and must not animate on their own.
    $("scans").classList.add("enter");
    refresh();
    $("refresh-btn").addEventListener("click", refresh);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
