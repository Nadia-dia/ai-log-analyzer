(function () {
  "use strict";

  // — State —
  let currentSessionId = null;
  let currentPage = 1;
  let totalRows = 0;
  const PER_PAGE = 50;
  let chart = null;

  // — DOM —
  const dropZone = document.getElementById("drop-zone");
  const fileInput = document.getElementById("file-input");
  const dropLabel = document.getElementById("drop-label");
  const fileName = document.getElementById("file-name");
  const contamSlider = document.getElementById("contamination");
  const contamDisplay = document.getElementById("cont-display");
  const analyzeBtn = document.getElementById("analyze-btn");
  const errorMsg = document.getElementById("error-msg");
  const loading = document.getElementById("loading");
  const dashboard = document.getElementById("dashboard");
  const prevBtn = document.getElementById("prev-btn");
  const nextBtn = document.getElementById("next-btn");
  const pageInfo = document.getElementById("page-info");
  const pdfBtn = document.getElementById("pdf-btn");

  // — Auto-load session from URL param —
  const urlSession = new URLSearchParams(window.location.search).get("session");
  const parsedSession = parseInt(urlSession, 10);
  if (Number.isFinite(parsedSession) && parsedSession > 0) {
    currentSessionId = parsedSession;
    currentPage = 1;
    Promise.allSettled([loadStats(), loadTimeline(), loadEvents(1)]).then(
      (results) => {
        if (results.some((r) => r.status === "fulfilled")) {
          dashboard.classList.remove("hidden");
        }
      },
    );
  }

  // — File selection —
  dropZone.addEventListener("click", () => fileInput.click());
  dropZone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") fileInput.click();
  });

  fileInput.addEventListener("change", () => {
    if (fileInput.files.length > 0) selectFile(fileInput.files[0]);
  });

  dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("drag-over");
  });
  dropZone.addEventListener("dragleave", () =>
    dropZone.classList.remove("drag-over"),
  );
  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("drag-over");
    if (e.dataTransfer.files.length > 0) selectFile(e.dataTransfer.files[0]);
  });

  function selectFile(file) {
    fileInput._selectedFile = file;
    dropLabel.classList.add("hidden");
    fileName.textContent = file.name;
    fileName.classList.remove("hidden");
    dropZone.classList.add("has-file");
    analyzeBtn.disabled = false;
    hideError();
  }

  // — Contamination slider —
  contamSlider.addEventListener("input", () => {
    contamDisplay.textContent = contamSlider.value + "%";
  });

  // — Analyze —
  analyzeBtn.addEventListener("click", analyze);

  async function analyze() {
    const file = fileInput._selectedFile || fileInput.files[0];
    if (!file) return;

    hideError();
    pdfBtn.classList.add("hidden");
    showLoading(true);
    analyzeBtn.disabled = true;

    const form = new FormData();
    form.append("file", file);
    form.append(
      "contamination",
      (parseFloat(contamSlider.value) / 100).toFixed(2),
    );

    try {
      const uploadRes = await fetch("/upload", { method: "POST", body: form });
      const uploadData = await uploadRes.json();
      if (!uploadRes.ok) {
        showError(uploadData.error || "Upload failed");
        return;
      }
      currentSessionId = uploadData.session_id;
      currentPage = 1;
      const results = await Promise.allSettled([
        loadStats(),
        loadTimeline(),
        loadEvents(1),
      ]);
      const failed = results.filter((r) => r.status === "rejected");
      if (failed.length === results.length) {
        showError("Failed to load results. Please try again.");
        return;
      }
      dashboard.classList.remove("hidden");
      if (failed.length > 0) {
        showError("Some data failed to load. Results may be incomplete.");
      }
    } catch (err) {
      showError("Network error: " + err.message);
    } finally {
      showLoading(false);
      analyzeBtn.disabled = false;
    }
  }

  // — Stats —
  async function loadStats() {
    const res = await fetch("/stats/" + currentSessionId);
    const data = await res.json();
    document.getElementById("stat-total").textContent =
      data.total_events.toLocaleString();
    document.getElementById("stat-anomalies").textContent =
      data.anomaly_count.toLocaleString();
    document.getElementById("stat-rate").textContent = data.anomaly_rate + "%";
    document.getElementById("stat-ip").textContent = data.top_suspect_ip || "—";
    pdfBtn.href = "/export/" + currentSessionId;
    pdfBtn.classList.remove("hidden");
  }

  // — Timeline chart —
  async function loadTimeline() {
    const res = await fetch("/results/" + currentSessionId);
    const data = await res.json();
    const tl = data.timeline;

    const labels = tl.map((p) =>
      p.timestamp ? p.timestamp.slice(11, 19) : "",
    );
    const scores = tl.map((p) => p.score);
    const pointColors = tl.map((p) => (p.is_anomaly ? "#f87171" : "#3b82f6"));

    if (chart) chart.destroy();
    const ctx = document.getElementById("timeline-chart").getContext("2d");
    chart = new Chart(ctx, {
      type: "line",
      data: {
        labels,
        datasets: [
          {
            label: "Anomaly Score",
            data: scores,
            borderColor: "#3b82f6",
            backgroundColor: "transparent",
            pointBackgroundColor: pointColors,
            pointRadius: 4,
            tension: 0.3,
          },
        ],
      },
      options: {
        animation: false,
        scales: {
          x: {
            ticks: { color: "#64748b", maxTicksLimit: 12 },
            grid: { color: "#1e293b" },
          },
          y: {
            min: 0,
            max: 1,
            ticks: { color: "#64748b" },
            grid: { color: "#1e293b" },
          },
        },
        plugins: { legend: { display: false } },
      },
    });
  }

  // — Events table —
  async function loadEvents(page) {
    const res = await fetch(
      `/events/${currentSessionId}?page=${page}&per_page=${PER_PAGE}`,
    );
    const data = await res.json();
    totalRows = data.total;
    currentPage = data.page;
    renderTable(data.events);
    renderPagination();
  }

  function renderTable(events) {
    const tbody = document.getElementById("events-body");
    tbody.innerHTML = "";
    events.forEach((e) => {
      const tr = document.createElement("tr");
      const score = e.anomaly_score;
      if (score > 0.8) tr.className = "score-red";
      else if (score > 0.6) tr.className = "score-orange";
      else if (score > 0.4) tr.className = "score-yellow";

      const cells = [
        e.timestamp ? e.timestamp.slice(0, 19) : "—",
        e.source_ip || "—",
        e.username || "—",
        e.message || "—",
        score.toFixed(3),
      ];
      cells.forEach((text) => {
        const td = document.createElement("td");
        td.textContent = text;
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
  }

  function renderPagination() {
    const totalPages = Math.ceil(totalRows / PER_PAGE);
    pageInfo.textContent = `Page ${currentPage} of ${totalPages} (${totalRows} windows)`;
    prevBtn.disabled = currentPage <= 1;
    nextBtn.disabled = currentPage >= totalPages;
  }

  prevBtn.addEventListener("click", () => {
    if (currentPage > 1) loadEvents(currentPage - 1);
  });
  nextBtn.addEventListener("click", () => {
    if (currentPage < Math.ceil(totalRows / PER_PAGE))
      loadEvents(currentPage + 1);
  });

  // — Helpers —
  function showLoading(on) {
    loading.classList.toggle("hidden", !on);
  }
  function showError(msg) {
    errorMsg.textContent = msg;
    errorMsg.classList.remove("hidden");
  }
  function hideError() {
    errorMsg.classList.add("hidden");
  }
})();
