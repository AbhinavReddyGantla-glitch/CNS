/**
 * =============================================================================
 *  CampusShield - College Cryptography and Network Security (CNS) Project
 *  Interactive Frontend Controller & Multi-Layered Simulation Engine
 * =============================================================================
 */

// Application Global State
const appState = {
  currentTab: 'dashboard',
  stats: {},
  events: [],
  quarantine: [],
  currentScanResult: null,
  
  // Lab Network Worm Simulation State
  networkSim: {
    nodes: [],
    links: [],
    round: 0,
    isRunning: false,
    timer: null,
    speed: 800,
    patientZeroId: 0,
    firewallRate: 0,    // 0 to 90%
    patchRate: 0,       // 0 to 80%
    idsAutoIsolate: false,
    history: {
      rounds: [0],
      infected: [0],
      healthy: [30],
      isolated: [0],
      patched: [0]
    },
    particles: []       // Animated packet particles traveling across links
  }
};

// ---------------------------------------------------------------------------
// INITIALIZATION ON DOM READY
// ---------------------------------------------------------------------------
document.addEventListener('DOMContentLoaded', () => {
  initClock();
  initTabNavigation();
  initDashboard();
  initFileScanner();
  initIntegrityMonitor();
  initNetworkSimulator();
  initIntruderSimulator();
  initResetButton();

  // Initial data load
  fetchDashboardData();
  fetchQuarantineList();
  fetchBaseline();
});

// Live Clock for Top Bar
function initClock() {
  const clockEl = document.getElementById('liveTimeBadge');
  const update = () => {
    const now = new Date();
    clockEl.textContent = now.toLocaleTimeString();
  };
  update();
  setInterval(update, 1000);
}

// Toast Notification Helper
function showToast(message, type = 'info') {
  const container = document.getElementById('toastContainer');
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.innerHTML = `<span>${type === 'danger' ? '⚠️' : type === 'warning' ? '⚡' : '✅'}</span> <span>${message}</span>`;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateY(10px)';
    setTimeout(() => toast.remove(), 300);
  }, 3500);
}

// ---------------------------------------------------------------------------
// TAB NAVIGATION
// ---------------------------------------------------------------------------
function initTabNavigation() {
  const navButtons = document.querySelectorAll('.nav-item');
  const tabPanes = document.querySelectorAll('.tab-pane');
  const titleEl = document.getElementById('tabHeaderTitle');
  const subtitleEl = document.getElementById('tabHeaderSubtitle');

  const tabMeta = {
    dashboard: {
      title: "Security Operations Dashboard",
      subtitle: "Real-time status of college computer laboratory multi-layered defences"
    },
    scanner: {
      title: "Antivirus File Inspection Module",
      subtitle: "Multi-layered detection: SHA-256 Signatures and Heuristic Behavioral Analysis"
    },
    integrity: {
      title: "File Integrity Monitoring (FIM)",
      subtitle: "Tripwire-style cryptographic baseline comparison to expose unauthorized tampering"
    },
    network: {
      title: "Lab Network Worm Simulator",
      subtitle: "Visualizing self-replicating malware epidemic across 30 LAN computers & defences"
    },
    intruder: {
      title: "Intruder & Intrusion Detection (IDS)",
      subtitle: "Testing Masquerader, Misfeasor, and Clandestine user attacks against rule sets"
    },
    learn: {
      title: "CNS Concept Map & Viva Preparation",
      subtitle: "Official Unit 5 syllabus alignment, Virus Life Cycle, and defence matrix"
    }
  };

  navButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      const targetTab = btn.getAttribute('data-tab');
      navButtons.forEach(b => b.classList.remove('active'));
      tabPanes.forEach(p => p.classList.remove('active'));

      btn.classList.add('active');
      const activePane = document.getElementById(`tab-${targetTab}`);
      if (activePane) activePane.classList.add('active');

      appState.currentTab = targetTab;
      if (tabMeta[targetTab]) {
        titleEl.textContent = tabMeta[targetTab].title;
        subtitleEl.textContent = tabMeta[targetTab].subtitle;
      }

      // If switching to Network tab, ensure canvas and chart resize properly
      if (targetTab === 'network') {
        drawNetworkGraph();
      }
    });
  });
}

// ---------------------------------------------------------------------------
// 1. DASHBOARD CONTROLLER
// ---------------------------------------------------------------------------
function initDashboard() {
  const filterSelect = document.getElementById('logFilterSelect');
  filterSelect.addEventListener('change', renderEventLog);

  const clearBtn = document.getElementById('clearLogBtn');
  clearBtn.addEventListener('click', async () => {
    try {
      const res = await fetch('/api/events/clear', { method: 'POST' });
      const data = await res.json();
      if (data.success) {
        appState.events = data.events;
        renderEventLog();
        showToast("Security event log cleared", "info");
      }
    } catch (err) {
      console.error(err);
    }
  });
}

async function fetchDashboardData() {
  try {
    const res = await fetch('/api/stats');
    const data = await res.json();
    if (data.success) {
      appState.stats = data.stats;
      appState.events = data.events;
      updateDashboardStatsUI();
      renderEventLog();
    }
  } catch (err) {
    console.error("Failed to load dashboard data:", err);
  }
}

function updateDashboardStatsUI() {
  const s = appState.stats;
  if (!s) return;
  document.getElementById('statFilesScanned').textContent = s.files_scanned || 0;
  document.getElementById('statThreatsFound').textContent = s.threats_found || 0;
  document.getElementById('statQuarantined').textContent = s.quarantined_files || 0;
  document.getElementById('statBlocked').textContent = s.blocked_connections || 0;
  document.getElementById('statIdsAlerts').textContent = s.ids_alerts || 0;
}

function renderEventLog() {
  const tbody = document.getElementById('eventLogTbody');
  const filter = document.getElementById('logFilterSelect').value;
  const countBadge = document.getElementById('logCountBadge');
  tbody.innerHTML = '';

  const filtered = appState.events.filter(ev => {
    if (filter === 'ALL') return true;
    return ev.severity === filter;
  });

  countBadge.textContent = `${filtered.length} Events`;

  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="4" style="text-align: center; color: #94a3b8; padding: 20px;">No events recorded matching filter.</td></tr>`;
    return;
  }

  filtered.forEach(ev => {
    const row = document.createElement('tr');
    row.className = 'event-row';

    const catClass = `cat-${ev.category.toLowerCase()}`;
    const sevClass = `sev-${ev.severity.toLowerCase()}`;

    row.innerHTML = `
      <td class="event-time">${ev.timestamp}</td>
      <td><span class="event-cat ${catClass}">${ev.category}</span></td>
      <td><span class="event-badge ${sevClass}">${ev.severity}</span></td>
      <td><strong>${ev.message}</strong></td>
    `;
    tbody.appendChild(row);
  });
}

// ---------------------------------------------------------------------------
// 2. FILE SCANNER & ANTIVIRUS CONTROLLER
// ---------------------------------------------------------------------------
function initFileScanner() {
  const dropzone = document.getElementById('fileDropzone');
  const fileInput = document.getElementById('fileInput');
  const filenameInput = document.getElementById('scanFilenameInput');
  const contentInput = document.getElementById('scanContentInput');
  const runScanBtn = document.getElementById('runScanBtn');
  const loadDemoBtn = document.getElementById('loadDemoMalwareBtn');
  const modifyByteBtn = document.getElementById('modifyByteBtn');
  const quarantineBtn = document.getElementById('quarantineScannedFileBtn');
  const copyHashBtn = document.getElementById('copyHashBtn');

  // File drag & drop
  fileInput.addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (file) {
      filenameInput.value = file.name;
      const reader = new FileReader();
      reader.onload = (event) => {
        contentInput.value = event.target.result;
        showToast(`Loaded "${file.name}" for scanning`, "info");
      };
      reader.readAsText(file);
    }
  });

  // Run AV Scan
  runScanBtn.addEventListener('click', async () => {
    const filename = filenameInput.value.trim() || 'sample.txt';
    const content = contentInput.value;

    try {
      const res = await fetch('/api/scan/file', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filename, content })
      });
      const data = await res.json();
      if (data.success) {
        displayScanResult(data.scan_result);
        fetchDashboardData();
        showToast(`Scan complete: ${data.scan_result.verdict}`, data.scan_result.verdict === 'Clean' ? 'info' : 'danger');
      }
    } catch (err) {
      console.error(err);
      showToast("Error running scan", "danger");
    }
  });

  // Load Demo Malware Sample
  loadDemoBtn.addEventListener('click', async () => {
    try {
      const res = await fetch('/api/scan/demo-sample');
      const data = await res.json();
      if (data.success) {
        filenameInput.value = data.filename;
        contentInput.value = data.content;
        showToast("Demo malware payload loaded into scanner", "warning");

        // Automatically trigger scan to show Layer 1 signature hit
        runScanBtn.click();
      }
    } catch (err) {
      console.error(err);
    }
  });

  // Modify 1 Byte (Avalanche Effect Demo)
  modifyByteBtn.addEventListener('click', async () => {
    const filename = filenameInput.value.trim() || 'LabWorm_Payload.docx.exe';
    const content = contentInput.value;

    try {
      const res = await fetch('/api/scan/modify-byte', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filename, content })
      });
      const data = await res.json();
      if (data.success) {
        contentInput.value = data.modified_content;
        displayScanResult(data.scan_result, data.pedagogical_lesson);
        fetchDashboardData();
        showToast("1 Byte modified: Avalanche effect demonstrated!", "warning");
      }
    } catch (err) {
      console.error(err);
    }
  });

  // Quarantine scanned file button
  quarantineBtn.addEventListener('click', async () => {
    const r = appState.currentScanResult;
    if (!r) return;

    try {
      const res = await fetch('/api/quarantine', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          filename: r.filename,
          sha256: r.sha256,
          risk_score: r.risk_score,
          threat_name: r.matched_signature || 'Heuristic.Malware.Detected',
          reason: r.reasons[0] || 'High risk indicators'
        })
      });
      const data = await res.json();
      if (data.success) {
        showToast(data.message, "success");
        quarantineBtn.style.display = 'none';
        fetchQuarantineList();
        fetchDashboardData();
      } else {
        showToast(data.message, "warning");
      }
    } catch (err) {
      console.error(err);
    }
  });

  // Copy hash button
  copyHashBtn.addEventListener('click', () => {
    const hashText = document.getElementById('resultHash').textContent;
    if (hashText && hashText !== '--') {
      navigator.clipboard.writeText(hashText);
      showToast("SHA-256 copied to clipboard!", "info");
    }
  });
}

function displayScanResult(result, eduLesson = null) {
  appState.currentScanResult = result;
  document.getElementById('scanResultPlaceholder').style.display = 'none';
  document.getElementById('scanResultContent').style.display = 'block';

  // Verdict Badge
  const verdictBadge = document.getElementById('verdictBadge');
  verdictBadge.textContent = result.verdict;
  verdictBadge.className = 'badge-verdict ' + (
    result.verdict === 'Clean' ? 'clean' :
    result.verdict === 'Suspicious' ? 'suspicious' : 'critical'
  );

  // Hash & Metrics
  document.getElementById('resultHash').textContent = result.sha256;
  document.getElementById('resultRiskScore').textContent = `${result.risk_score}%`;
  document.getElementById('resultEntropy').textContent = `${result.entropy} / 8.0`;
  document.getElementById('resultSize').textContent = `${result.file_size} B`;

  // Risk Progress Bar
  const riskBar = document.getElementById('resultRiskBar');
  riskBar.style.width = `${result.risk_score}%`;

  // Layer 1 Box
  const layer1Dot = document.getElementById('layer1Dot');
  const layer1Desc = document.getElementById('layer1Desc');
  if (result.matched_signature) {
    layer1Dot.className = 'layer-dot hit';
    layer1Desc.innerHTML = `<span style="color:#ef4444; font-weight:700;">SIGNATURE HIT:</span> Matched database signature <em>${result.matched_signature}</em>.`;
  } else {
    layer1Dot.className = 'layer-dot clean';
    layer1Desc.textContent = "Signature Check: No exact hash match found in known-malware database.";
  }

  // Layer 2 Box
  const layer2Dot = document.getElementById('layer2Dot');
  const layer2Desc = document.getElementById('layer2Desc');
  if (result.risk_score > 30) {
    layer2Dot.className = 'layer-dot hit';
    layer2Desc.innerHTML = `<span style="color:#f59e0b; font-weight:700;">HEURISTICS FLAGGED:</span> Suspicious indicators detected (Extensions, strings, or entropy).`;
  } else {
    layer2Dot.className = 'layer-dot clean';
    layer2Desc.textContent = "Heuristics Check: File structure and entropy conform to safe norms.";
  }

  // Reasons List
  const reasonsList = document.getElementById('reasonsList');
  reasonsList.innerHTML = '';
  result.reasons.forEach(r => {
    const li = document.createElement('li');
    li.textContent = r;
    reasonsList.appendChild(li);
  });

  // Educational Viva Note
  const eduBox = document.getElementById('avEduBox');
  const eduText = document.getElementById('avEduText');
  if (eduLesson) {
    eduBox.style.display = 'block';
    eduText.textContent = eduLesson;
  } else if (result.matched_signature) {
    eduBox.style.display = 'block';
    eduText.textContent = "Known signatures provide instant 100% confidence detection for cataloged threats, but cannot detect zero-day or modified variants.";
  } else if (result.risk_score > 30) {
    eduBox.style.display = 'block';
    eduText.textContent = "Heuristics bridge the gap by inspecting behavioral indicators, social engineering tricks (.pdf.exe), and Shannon entropy to catch novel malware.";
  } else {
    eduBox.style.display = 'none';
  }

  // Quarantine button
  const quarantineBtn = document.getElementById('quarantineScannedFileBtn');
  if (result.verdict === 'Infected' || result.verdict === 'Suspicious') {
    quarantineBtn.style.display = 'inline-flex';
  } else {
    quarantineBtn.style.display = 'none';
  }
}

async function fetchQuarantineList() {
  try {
    const res = await fetch('/api/quarantine');
    const data = await res.json();
    if (data.success) {
      appState.quarantine = data.quarantine;
      renderQuarantineTable();
    }
  } catch (err) {
    console.error(err);
  }
}

function renderQuarantineTable() {
  const tbody = document.getElementById('quarantineTbody');
  const countBadge = document.getElementById('quarantineCountBadge');
  tbody.innerHTML = '';
  countBadge.textContent = `${appState.quarantine.length} Files`;

  if (appState.quarantine.length === 0) {
    tbody.innerHTML = `<tr><td colspan="4" style="text-align:center; color:#94a3b8; padding:20px;">Quarantine vault is empty. All threats resolved.</td></tr>`;
    return;
  }

  appState.quarantine.forEach(item => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><strong>${item.filename}</strong><br><small style="color:#64748b; font-family:monospace;">${item.sha256.substring(0, 16)}...</small></td>
      <td><span class="threat-badge virus">${item.threat_name}</span><br><small style="color:#64748b;">${item.reason}</small></td>
      <td><span style="font-family:monospace;">${item.quarantined_at}</span></td>
      <td>
        <button class="btn-sm btn-ghost" onclick="handleQuarantineAction(${item.id}, 'restore')">Restore</button>
        <button class="btn-sm btn-danger" style="margin-left:4px;" onclick="handleQuarantineAction(${item.id}, 'delete')">Purge</button>
      </td>
    `;
    tbody.appendChild(tr);
  });
}

window.handleQuarantineAction = async function(id, action) {
  try {
    const res = await fetch('/api/quarantine/action', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id, action })
    });
    const data = await res.json();
    if (data.success) {
      showToast(data.message, action === 'restore' ? 'warning' : 'danger');
      appState.quarantine = data.quarantine;
      renderQuarantineTable();
      fetchDashboardData();
    }
  } catch (err) {
    console.error(err);
  }
};

// ---------------------------------------------------------------------------
// 3. INTEGRITY MONITOR (FIM) CONTROLLER
// ---------------------------------------------------------------------------
function initIntegrityMonitor() {
  const takeBaselineBtn = document.getElementById('takeBaselineBtn');
  const checkIntegrityBtn = document.getElementById('checkIntegrityBtn');
  const simulateTamperBtn = document.getElementById('simulateTamperBtn');
  const restoreDemoBtn = document.getElementById('restoreDemoFilesBtn');

  takeBaselineBtn.addEventListener('click', async () => {
    try {
      const res = await fetch('/api/integrity/baseline', { method: 'POST' });
      const data = await res.json();
      if (data.success) {
        document.getElementById('baselineTimeLabel').textContent = data.timestamp;
        document.getElementById('integritySummaryBadge').className = 'badge-status green';
        document.getElementById('integritySummaryBadge').textContent = 'Baseline Active';
        document.getElementById('fimAlertBox').style.display = 'none';
        showToast(`Recorded cryptographic baseline for ${data.count} files!`, "success");
        renderBaselineFiles(data.files);
        fetchDashboardData();
      }
    } catch (err) {
      console.error(err);
    }
  });

  checkIntegrityBtn.addEventListener('click', async () => {
    await performIntegrityCheck();
  });

  simulateTamperBtn.addEventListener('click', async () => {
    try {
      const res = await fetch('/api/integrity/simulate-tamper', { method: 'POST' });
      const data = await res.json();
      if (data.success) {
        showToast("Virus simulation: Modified marks & injected backdoor!", "danger");
        // Automatically run check so user sees the red violation immediately
        await performIntegrityCheck();
        fetchDashboardData();
      }
    } catch (err) {
      console.error(err);
    }
  });

  restoreDemoBtn.addEventListener('click', async () => {
    try {
      const res = await fetch('/api/integrity/restore', { method: 'POST' });
      const data = await res.json();
      if (data.success) {
        showToast(data.message, "success");
        await fetchBaseline();
        fetchDashboardData();
      }
    } catch (err) {
      console.error(err);
    }
  });
}

async function fetchBaseline() {
  try {
    const res = await fetch('/api/integrity/check');
    const data = await res.json();
    if (data.success) {
      document.getElementById('baselineTimeLabel').textContent = data.baseline_timestamp;
      renderIntegrityTable(data);
    }
  } catch (err) {
    console.error(err);
  }
}

async function performIntegrityCheck() {
  try {
    const res = await fetch('/api/integrity/check');
    const data = await res.json();
    if (!data.success) {
      showToast(data.message, "warning");
      return;
    }

    renderIntegrityTable(data);
    const badge = document.getElementById('integritySummaryBadge');
    const alertBox = document.getElementById('fimAlertBox');
    const alertMsg = document.getElementById('fimAlertMessage');

    if (data.tampered_count > 0) {
      badge.className = 'badge-status modified';
      badge.textContent = `VIOLATIONS: ${data.tampered_count} Detected`;
      alertBox.style.display = 'block';
      alertMsg.innerHTML = `<strong>Tripwire Alert:</strong> Discrepancies detected against stored baseline hashes.<br>` +
        `Modified: ${data.modified.length} | Added: ${data.added.length} | Deleted: ${data.deleted.length}.<br>` +
        `<em>Notice how changing marks in 'grades_sheet_cs301.csv' completely invalidated its cryptographic signature!</em>`;
      showToast(`FIM Alert: ${data.tampered_count} integrity violation(s) detected!`, "danger");
    } else {
      badge.className = 'badge-status green';
      badge.textContent = 'All Files Intact';
      alertBox.style.display = 'none';
      showToast("Integrity check passed. All hashes match baseline.", "success");
    }
    fetchDashboardData();
  } catch (err) {
    console.error(err);
  }
}

function renderBaselineFiles(files) {
  const tbody = document.getElementById('fimTbody');
  tbody.innerHTML = '';
  files.forEach(f => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><strong>${f.filename}</strong></td>
      <td><span class="status-badge unchanged">BASELINE RECORDED</span></td>
      <td class="hash-cell">${f.sha256}</td>
      <td class="hash-cell">${f.sha256}</td>
    `;
    tbody.appendChild(tr);
  });
}

function renderIntegrityTable(data) {
  const tbody = document.getElementById('fimTbody');
  tbody.innerHTML = '';

  // 1. Modified
  data.modified.forEach(m => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><strong style="color:#ef4444;">${m.filename}</strong></td>
      <td><span class="status-badge modified">MODIFIED (TAMPERED)</span></td>
      <td class="hash-cell">${m.baseline_hash}</td>
      <td class="hash-cell" style="color:#ef4444; font-weight:700;">${m.current_hash}</td>
    `;
    tbody.appendChild(tr);
  });

  // 2. Added
  data.added.forEach(a => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><strong style="color:#f59e0b;">${a.filename}</strong></td>
      <td><span class="status-badge added">ADDED (UNAUTHORIZED FILE)</span></td>
      <td class="hash-cell" style="color:#94a3b8;">[No Baseline Record]</td>
      <td class="hash-cell" style="color:#f59e0b; font-weight:700;">${a.current_hash}</td>
    `;
    tbody.appendChild(tr);
  });

  // 3. Deleted
  data.deleted.forEach(d => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><strong style="color:#64748b; text-decoration:line-through;">${d.filename}</strong></td>
      <td><span class="status-badge deleted">DELETED</span></td>
      <td class="hash-cell">${d.baseline_hash}</td>
      <td class="hash-cell" style="color:#94a3b8;">[File Removed]</td>
    `;
    tbody.appendChild(tr);
  });

  // 4. Unchanged
  data.unchanged.forEach(u => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><strong>${u.filename}</strong></td>
      <td><span class="status-badge unchanged">VERIFIED MATCH</span></td>
      <td class="hash-cell">${u.hash}</td>
      <td class="hash-cell">${u.hash}</td>
    `;
    tbody.appendChild(tr);
  });
}

// ---------------------------------------------------------------------------
// 4. LAB NETWORK SIMULATOR (WORM PROPAGATION)
// ---------------------------------------------------------------------------
let chartInstance = null;

function initNetworkSimulator() {
  const canvas = document.getElementById('networkCanvas');
  const startBtn = document.getElementById('startInfectionBtn');
  const stepBtn = document.getElementById('stepInfectionBtn');
  const resetBtn = document.getElementById('resetWormSimBtn');
  const speedSelect = document.getElementById('simSpeedSelect');
  const firewallSlider = document.getElementById('firewallSlider');
  const patchSlider = document.getElementById('patchSlider');
  const idsToggle = document.getElementById('idsIsolateToggle');
  const presetBtns = document.querySelectorAll('.btn-preset');

  // Sliders
  firewallSlider.addEventListener('input', (e) => {
    appState.networkSim.firewallRate = parseInt(e.target.value);
    document.getElementById('firewallRateVal').textContent = `${e.target.value}%`;
  });

  patchSlider.addEventListener('input', (e) => {
    appState.networkSim.patchRate = parseInt(e.target.value);
    document.getElementById('patchRateVal').textContent = `${e.target.value}%`;
    applyPatchingRate();
    drawNetworkGraph();
    updateChart();
  });

  idsToggle.addEventListener('change', (e) => {
    appState.networkSim.idsAutoIsolate = e.target.checked;
  });

  speedSelect.addEventListener('change', (e) => {
    appState.networkSim.speed = parseInt(e.target.value);
    if (appState.networkSim.isRunning) {
      clearInterval(appState.networkSim.timer);
      appState.networkSim.timer = setInterval(stepSimulationRound, appState.networkSim.speed);
    }
  });

  // Presets
  presetBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      presetBtns.forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      const preset = btn.getAttribute('data-preset');
      applyNetworkPreset(preset);
    });
  });

  // Action buttons
  startBtn.addEventListener('click', toggleInfectionSim);
  stepBtn.addEventListener('click', () => {
    stepSimulationRound();
  });
  resetBtn.addEventListener('click', resetNetworkSim);

  // Setup 30 PCs and topology
  setupNetworkGraph();
  initChart();
  startAnimationLoop();
}

function applyNetworkPreset(preset) {
  const fwSlider = document.getElementById('firewallSlider');
  const ptSlider = document.getElementById('patchSlider');
  const idsToggle = document.getElementById('idsIsolateToggle');

  if (preset === 'none') {
    fwSlider.value = 0;
    ptSlider.value = 0;
    idsToggle.checked = false;
  } else if (preset === 'firewall') {
    fwSlider.value = 50;
    ptSlider.value = 40;
    idsToggle.checked = false;
  } else if (preset === 'ids') {
    fwSlider.value = 0;
    ptSlider.value = 0;
    idsToggle.checked = true;
  } else if (preset === 'all') {
    fwSlider.value = 60;
    ptSlider.value = 30;
    idsToggle.checked = true;
  }

  // Trigger events
  fwSlider.dispatchEvent(new Event('input'));
  ptSlider.dispatchEvent(new Event('input'));
  idsToggle.dispatchEvent(new Event('change'));

  resetNetworkSim();
  showToast(`Loaded Preset: ${preset.toUpperCase()}`, "info");
}

function setupNetworkGraph() {
  const nodes = [];
  const links = [];

  // Central Lab Core Switch at top center
  const switchNode = {
    id: 0,
    label: "Core Switch",
    isSwitch: true,
    x: 410,
    y: 60,
    status: 'switch'
  };
  nodes.push(switchNode);

  // 30 Lab PCs arranged in 3 rows of 10 PCs
  // Row 1 (y: 160), Row 2 (y: 260), Row 3 (y: 350)
  let pcIndex = 1;
  const rowY = [160, 260, 350];

  for (let r = 0; r < 3; r++) {
    for (let c = 0; c < 10; c++) {
      const x = 70 + c * 75;
      const y = rowY[r];
      const pc = {
        id: pcIndex,
        label: `PC-${pcIndex < 10 ? '0' + pcIndex : pcIndex}`,
        ip: `192.168.10.${pcIndex}`,
        x: x,
        y: y,
        isSwitch: false,
        status: 'healthy', // healthy, infected, patched, isolated
        infectionRound: null,
        probesAttempted: 0
      };
      nodes.push(pc);

      // Link to core switch
      links.push({ source: 0, target: pcIndex });

      // Link to adjacent peer PC in row (LAN daisy-chain / local broadcast)
      if (c > 0) {
        links.push({ source: pcIndex - 1, target: pcIndex });
      }

      pcIndex++;
    }
  }

  appState.networkSim.nodes = nodes;
  appState.networkSim.links = links;
  applyPatchingRate();
}

function applyPatchingRate() {
  const rate = appState.networkSim.patchRate / 100.0;
  const nodes = appState.networkSim.nodes;
  
  nodes.forEach(node => {
    if (node.isSwitch) return;
    // Keep patient zero intact if already infected
    if (node.id === appState.networkSim.patientZeroId && appState.networkSim.round > 0) return;

    // Deterministic pseudo-random distribution based on node id
    const isPatched = ((node.id * 7 + 3) % 100) < (rate * 100);
    if (isPatched) {
      node.status = 'patched';
    } else if (node.status === 'patched') {
      node.status = 'healthy';
    }
  });
}

function toggleInfectionSim() {
  const btn = document.getElementById('startInfectionBtn');
  if (appState.networkSim.isRunning) {
    // Pause
    appState.networkSim.isRunning = false;
    clearInterval(appState.networkSim.timer);
    btn.innerHTML = `<span class="btn-icon">☣️</span> Resume Infection`;
    btn.className = 'btn btn-danger';
  } else {
    // If not started yet, pick patient zero (e.g. PC-01)
    if (appState.networkSim.round === 0) {
      infectPatientZero();
    }
    appState.networkSim.isRunning = true;
    btn.innerHTML = `<span class="btn-icon">⏸️</span> Pause Infection`;
    btn.className = 'btn btn-warning';
    appState.networkSim.timer = setInterval(stepSimulationRound, appState.networkSim.speed);
  }
}

function infectPatientZero() {
  const nodes = appState.networkSim.nodes;
  // Patient Zero is PC 1 (or first non-patched node)
  let pz = nodes.find(n => !n.isSwitch && n.status !== 'patched');
  if (!pz) pz = nodes[1];

  pz.status = 'infected';
  pz.infectionRound = 0;
  appState.networkSim.patientZeroId = pz.id;
  appState.networkSim.round = 1;
  document.getElementById('simRoundLabel').textContent = '1';

  showToast(`Worm outbreak initiated! Patient Zero: ${pz.label} (${pz.ip})`, "danger");

  // Log to dashboard
  recordNetworkEvent("WORM", "critical", `Patient Zero identified: ${pz.label} (${pz.ip}) executed malicious worm payload.`);
  updateSimulationStats();
}

function stepSimulationRound() {
  const sim = appState.networkSim;
  const nodes = sim.nodes;
  let newInfections = 0;
  let newIsolations = 0;
  let blockedProbes = 0;

  // Find all currently infected nodes
  const infectedNodes = nodes.filter(n => !n.isSwitch && n.status === 'infected');

  if (infectedNodes.length === 0) {
    // Outbreak stopped or all isolated
    if (sim.isRunning) {
      toggleInfectionSim();
      showToast("Worm spread halted: All infected nodes isolated or no targets remaining!", "info");
    }
    return;
  }

  // Each infected node attempts to probe 2-3 target nodes
  infectedNodes.forEach(infected => {
    infected.probesAttempted++;

    // IDS Auto-isolation check
    if (sim.idsAutoIsolate && infected.probesAttempted >= 2) {
      infected.status = 'isolated';
      newIsolations++;
      // Spawn particle effect
      return;
    }

    // Try to infect 2 targets on LAN
    for (let attempt = 0; attempt < 2; attempt++) {
      // Pick random target PC
      const targetId = Math.floor(Math.random() * 30) + 1;
      const target = nodes.find(n => n.id === targetId);
      if (!target || target.isSwitch) continue;

      // Create animated packet particle on link
      sim.particles.push({
        fromX: infected.x,
        fromY: infected.y,
        toX: target.x,
        toY: target.y,
        progress: 0,
        color: '#ef4444'
      });

      // 1. Check Firewall Defence (blocks % of connections)
      const fwRoll = Math.random() * 100;
      if (fwRoll < sim.firewallRate) {
        blockedProbes++;
        continue; // Blocked by firewall!
      }

      // 2. Check Target Node Status
      if (target.status === 'healthy') {
        target.status = 'infected';
        target.infectionRound = sim.round + 1;
        newInfections++;
      }
      // If target is patched or isolated, worm probe fails!
    }
  });

  sim.round++;
  document.getElementById('simRoundLabel').textContent = sim.round;

  // Log notable round events
  if (blockedProbes > 0 || newInfections > 0 || newIsolations > 0) {
    const msg = `Round ${sim.round}: ${newInfections} new infections, ${blockedProbes} probes blocked by firewall, ${newIsolations} PCs isolated by IDS.`;
    recordNetworkEvent("FIREWALL", blockedProbes > 0 ? "warning" : "info", msg, blockedProbes);
  }

  updateSimulationStats();

  // If all nodes infected or quarantined, stop
  const remainingHealthy = nodes.filter(n => !n.isSwitch && n.status === 'healthy').length;
  if (remainingHealthy === 0) {
    if (sim.isRunning) toggleInfectionSim();
    showToast("Epidemic simulation concluded.", "info");
  }
}

function updateSimulationStats() {
  const nodes = appState.networkSim.nodes.filter(n => !n.isSwitch);
  const infectedCount = nodes.filter(n => n.status === 'infected').length;
  const healthyCount = nodes.filter(n => n.status === 'healthy').length;
  const isolatedCount = nodes.filter(n => n.status === 'isolated').length;
  const patchedCount = nodes.filter(n => n.status === 'patched').length;

  const h = appState.networkSim.history;
  h.rounds.push(appState.networkSim.round);
  h.infected.push(infectedCount);
  h.healthy.push(healthyCount);
  h.isolated.push(isolatedCount);
  h.patched.push(patchedCount);

  updateChart();
}

function resetNetworkSim() {
  if (appState.networkSim.isRunning) {
    toggleInfectionSim();
  }
  const sim = appState.networkSim;
  sim.round = 0;
  sim.particles = [];
  document.getElementById('simRoundLabel').textContent = '0';
  document.getElementById('startInfectionBtn').innerHTML = `<span class="btn-icon">☣️</span> Start Infection`;
  document.getElementById('startInfectionBtn').className = 'btn btn-danger';

  // Reset nodes
  sim.nodes.forEach(n => {
    if (n.isSwitch) return;
    n.status = 'healthy';
    n.probesAttempted = 0;
    n.infectionRound = null;
  });

  applyPatchingRate();

  // Reset history
  const patched = sim.nodes.filter(n => n.status === 'patched').length;
  sim.history = {
    rounds: [0],
    infected: [0],
    healthy: [30 - patched],
    isolated: [0],
    patched: [patched]
  };

  updateChart();
  drawNetworkGraph();
  showToast("Network simulator reset to initial state", "info");
}

async function recordNetworkEvent(cat, sev, message, blockedCount = 0) {
  try {
    await fetch('/api/network/log-event', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        category: cat,
        severity: sev,
        message: message,
        blocked_increment: blockedCount
      })
    });
    fetchDashboardData();
  } catch (err) {
    console.error(err);
  }
}

// ---------------------------------------------------------------------------
// CANVAS RENDERING ENGINE
// ---------------------------------------------------------------------------
function startAnimationLoop() {
  function render() {
    drawNetworkGraph();
    updateParticles();
    requestAnimationFrame(render);
  }
  requestAnimationFrame(render);
}

function updateParticles() {
  const particles = appState.networkSim.particles;
  for (let i = particles.length - 1; i >= 0; i--) {
    const p = particles[i];
    p.progress += 0.04;
    if (p.progress >= 1.0) {
      particles.splice(i, 1);
    }
  }
}

function drawNetworkGraph() {
  const canvas = document.getElementById('networkCanvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const sim = appState.networkSim;

  ctx.clearRect(0, 0, canvas.width, canvas.height);

  // 1. Draw Links
  sim.links.forEach(link => {
    const src = sim.nodes[link.source];
    const dst = sim.nodes[link.target];
    if (!src || !dst) return;

    ctx.beginPath();
    ctx.moveTo(src.x, src.y);
    ctx.lineTo(dst.x, dst.y);

    if (src.status === 'isolated' || dst.status === 'isolated') {
      // Severed Link (Dashed Grey)
      ctx.setLineDash([4, 4]);
      ctx.strokeStyle = 'rgba(100, 116, 139, 0.25)';
      ctx.lineWidth = 1;
    } else if (src.status === 'infected' || dst.status === 'infected') {
      // Active Threat Link (Red tint)
      ctx.setLineDash([]);
      ctx.strokeStyle = 'rgba(239, 68, 68, 0.45)';
      ctx.lineWidth = 1.5;
    } else {
      // Normal LAN Link (Subtle Cyan/Blue)
      ctx.setLineDash([]);
      ctx.strokeStyle = 'rgba(56, 189, 248, 0.2)';
      ctx.lineWidth = 1;
    }
    ctx.stroke();
    ctx.setLineDash([]);
  });

  // 2. Draw Packet Particles
  sim.particles.forEach(p => {
    const curX = p.fromX + (p.toX - p.fromX) * p.progress;
    const curY = p.fromY + (p.toY - p.fromY) * p.progress;

    ctx.beginPath();
    ctx.arc(curX, curY, 3.5, 0, Math.PI * 2);
    ctx.fillStyle = p.color;
    ctx.shadowColor = p.color;
    ctx.shadowBlur = 8;
    ctx.fill();
    ctx.shadowBlur = 0;
  });

  // 3. Draw Nodes
  const now = Date.now();
  sim.nodes.forEach(node => {
    if (node.isSwitch) {
      // Core Switch (Rectangle)
      ctx.fillStyle = '#0d9488';
      ctx.shadowColor = '#0d9488';
      ctx.shadowBlur = 10;
      ctx.fillRect(node.x - 45, node.y - 18, 90, 36);
      ctx.shadowBlur = 0;

      ctx.strokeStyle = '#99f6e4';
      ctx.lineWidth = 2;
      ctx.strokeRect(node.x - 45, node.y - 18, 90, 36);

      ctx.fillStyle = '#ffffff';
      ctx.font = 'bold 11px Plus Jakarta Sans';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText("CORE SWITCH", node.x, node.y);
      return;
    }

    // Workstation Nodes
    let fillColor = '#10b981'; // Healthy
    let strokeColor = '#34d399';
    let radius = 10;

    if (node.status === 'infected') {
      fillColor = '#ef4444';
      strokeColor = '#fca5a5';
      radius = 11;

      // Pulsing threat aura
      const pulse = Math.sin(now / 150 + node.id) * 3;
      ctx.beginPath();
      ctx.arc(node.x, node.y, radius + 5 + pulse, 0, Math.PI * 2);
      ctx.fillStyle = 'rgba(239, 68, 68, 0.25)';
      ctx.fill();
    } else if (node.status === 'patched') {
      fillColor = '#3b82f6';
      strokeColor = '#93c5fd';
      radius = 10;
    } else if (node.status === 'isolated') {
      fillColor = '#64748b';
      strokeColor = '#94a3b8';
      radius = 9;
    }

    // Circle Body
    ctx.beginPath();
    ctx.arc(node.x, node.y, radius, 0, Math.PI * 2);
    ctx.fillStyle = fillColor;
    ctx.shadowColor = fillColor;
    ctx.shadowBlur = node.status === 'infected' ? 12 : 4;
    ctx.fill();
    ctx.shadowBlur = 0;

    ctx.lineWidth = 2;
    ctx.strokeStyle = strokeColor;
    ctx.stroke();

    // Node Label
    ctx.fillStyle = '#cbd5e1';
    ctx.font = '10px JetBrains Mono';
    ctx.textAlign = 'center';
    ctx.fillText(node.label, node.x, node.y + 18);
  });
}

// ---------------------------------------------------------------------------
// CHART.JS LINE GRAPH CONTROLLER
// ---------------------------------------------------------------------------
function initChart() {
  const ctx = document.getElementById('wormTrendChart').getContext('2d');
  const h = appState.networkSim.history;

  chartInstance = new Chart(ctx, {
    type: 'line',
    data: {
      labels: h.rounds,
      datasets: [
        {
          label: 'Infected PCs',
          data: h.infected,
          borderColor: '#ef4444',
          backgroundColor: 'rgba(239, 68, 68, 0.1)',
          tension: 0.3,
          fill: true
        },
        {
          label: 'Healthy PCs',
          data: h.healthy,
          borderColor: '#10b981',
          backgroundColor: 'transparent',
          tension: 0.3
        },
        {
          label: 'Isolated by IDS',
          data: h.isolated,
          borderColor: '#64748b',
          backgroundColor: 'transparent',
          borderDash: [5, 5],
          tension: 0.3
        },
        {
          label: 'Patched (Immune)',
          data: h.patched,
          borderColor: '#3b82f6',
          backgroundColor: 'transparent',
          tension: 0.3
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        y: {
          beginAtZero: true,
          max: 30,
          ticks: { stepSize: 5 }
        },
        x: {
          title: { display: true, text: 'Simulation Round' }
        }
      },
      plugins: {
        legend: {
          position: 'top',
          labels: { boxWidth: 12, font: { family: 'Plus Jakarta Sans', size: 11 } }
        }
      }
    }
  });
}

function updateChart() {
  if (!chartInstance) return;
  const h = appState.networkSim.history;
  chartInstance.data.labels = h.rounds;
  chartInstance.data.datasets[0].data = h.infected;
  chartInstance.data.datasets[1].data = h.healthy;
  chartInstance.data.datasets[2].data = h.isolated;
  chartInstance.data.datasets[3].data = h.patched;
  chartInstance.update();
}

// ---------------------------------------------------------------------------
// 5. INTRUDER & IDS SIMULATOR CONTROLLER
// ---------------------------------------------------------------------------
function initIntruderSimulator() {
  const scenarioSelect = document.getElementById('idsScenarioSelect');
  const userSelect = document.getElementById('idsUsernameInput');
  const attemptsInput = document.getElementById('idsAttemptsInput');
  const timeInput = document.getElementById('idsTimeInput');
  const resourceSelect = document.getElementById('idsResourceSelect');
  const runBtn = document.getElementById('runIdsTestBtn');

  const decBtn = document.getElementById('decAttemptsBtn');
  const incBtn = document.getElementById('incAttemptsBtn');

  decBtn.addEventListener('click', () => {
    let val = parseInt(attemptsInput.value) || 0;
    if (val > 0) attemptsInput.value = val - 1;
  });

  incBtn.addEventListener('click', () => {
    let val = parseInt(attemptsInput.value) || 0;
    attemptsInput.value = val + 1;
  });

  // Scenario Buttons at top
  document.getElementById('loadMasqueraderScenario').addEventListener('click', () => {
    scenarioSelect.value = 'masquerader';
    userSelect.value = 'admin_cns';
    attemptsInput.value = '5';
    timeInput.value = '14:30';
    resourceSelect.value = '/home/student/cns_notes.txt';
    runBtn.click();
    showToast("Loaded Masquerader Scenario (Brute Force)", "warning");
  });

  document.getElementById('loadMisfeasorScenario').addEventListener('click', () => {
    scenarioSelect.value = 'misfeasor';
    userSelect.value = 'student_21cs03';
    attemptsInput.value = '0';
    timeInput.value = '11:15';
    resourceSelect.value = '/var/db/student_grades.dat';
    runBtn.click();
    showToast("Loaded Misfeasor Scenario (Gradebook Access)", "warning");
  });

  document.getElementById('loadClandestineScenario').addEventListener('click', () => {
    scenarioSelect.value = 'clandestine';
    userSelect.value = 'night_backup';
    attemptsInput.value = '1';
    timeInput.value = '03:30';
    resourceSelect.value = '/etc/shadow';
    runBtn.click();
    showToast("Loaded Clandestine Scenario (3:30 AM Access)", "warning");
  });

  // Run IDS Inspection
  runBtn.addEventListener('click', async () => {
    const payload = {
      type: scenarioSelect.value,
      username: userSelect.value.trim(),
      failed_attempts: parseInt(attemptsInput.value) || 0,
      access_time: timeInput.value,
      target_file: resourceSelect.value
    };

    try {
      const res = await fetch('/api/ids/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (data.success) {
        displayIdsResults(data, payload);
        fetchDashboardData();
        showToast(`IDS Evaluation: ${data.risk_level} Risk`, data.risk_level === 'Critical' ? 'danger' : 'info');
      }
    } catch (err) {
      console.error(err);
    }
  });

  // Run initial evaluation on load
  runBtn.click();
}

function displayIdsResults(result, input) {
  const badge = document.getElementById('idsVerdictBadge');
  const actionBanner = document.getElementById('idsActionBanner');
  const actionLabel = document.getElementById('idsActionLabel');

  badge.textContent = `${result.risk_level} Risk`;
  badge.className = 'badge-verdict ' + (
    result.risk_level === 'Low' ? 'clean' :
    result.risk_level === 'Medium' ? 'suspicious' : 'critical'
  );

  actionLabel.textContent = `Action Taken: ${result.action_taken}`;
  actionBanner.style.backgroundColor = result.risk_level === 'Low' ? '#f0fdf4' : result.risk_level === 'Medium' ? '#fef3c7' : '#fee2e2';
  actionBanner.style.borderLeftColor = result.risk_level === 'Low' ? '#22c55e' : result.risk_level === 'Medium' ? '#f59e0b' : '#ef4444';
  actionBanner.style.color = result.risk_level === 'Low' ? '#15803d' : result.risk_level === 'Medium' ? '#b45309' : '#991b1b';

  // Rule 1: Failed Logins
  const r1 = document.getElementById('rule1Item');
  const r1Icon = document.getElementById('rule1Icon');
  const r1Desc = document.getElementById('rule1Desc');
  if (input.failed_attempts >= 5) {
    r1.className = 'rule-eval-item triggered';
    r1Icon.textContent = '❌';
    r1Desc.innerHTML = `<span style="color:#ef4444; font-weight:700;">TRIGGERED:</span> ${input.failed_attempts} failed attempts exceeded lockout threshold (>= 5).`;
  } else if (input.failed_attempts >= 3) {
    r1.className = 'rule-eval-item triggered';
    r1Icon.textContent = '⚠️';
    r1Desc.innerHTML = `<span style="color:#f59e0b; font-weight:700;">WARNING:</span> ${input.failed_attempts} failed attempts triggered CAPTCHA threshold.`;
  } else {
    r1.className = 'rule-eval-item passed';
    r1Icon.textContent = '✅';
    r1Desc.textContent = `Passed: ${input.failed_attempts} failed attempt(s) within normal limits.`;
  }

  // Rule 2: Time Window
  const r2 = document.getElementById('rule2Item');
  const r2Icon = document.getElementById('rule2Icon');
  const r2Desc = document.getElementById('rule2Desc');
  const hour = parseInt(input.access_time.split(':')[0]);
  if (hour >= 23 || hour < 5) {
    r2.className = 'rule-eval-item triggered';
    r2Icon.textContent = '❌';
    r2Desc.innerHTML = `<span style="color:#ef4444; font-weight:700;">ANOMALY TRIGGERED:</span> Access at ${input.access_time} is outside academic operating window (07:00-21:00).`;
  } else {
    r2.className = 'rule-eval-item passed';
    r2Icon.textContent = '✅';
    r2Desc.textContent = `Passed: Access time (${input.access_time}) is within legitimate college operating hours.`;
  }

  // Rule 3: Sensitive Resource Access
  const r3 = document.getElementById('rule3Item');
  const r3Icon = document.getElementById('rule3Icon');
  const r3Desc = document.getElementById('rule3Desc');
  if (input.target_file.includes('grades') || input.target_file.includes('shadow') || input.target_file.includes('firewall')) {
    r3.className = 'rule-eval-item triggered';
    r3Icon.textContent = '❌';
    r3Desc.innerHTML = `<span style="color:#ef4444; font-weight:700;">POLICY VIOLATION:</span> Unauthorized access attempt on privileged system database '${input.target_file}'.`;
  } else {
    r3.className = 'rule-eval-item passed';
    r3Icon.textContent = '✅';
    r3Desc.textContent = `Passed: Requested file '${input.target_file}' is in user's permitted directory.`;
  }
}

// ---------------------------------------------------------------------------
// 6. GLOBAL RESET DEMO BUTTON
// ---------------------------------------------------------------------------
function initResetButton() {
  const resetBtn = document.getElementById('resetDemoBtn');
  resetBtn.addEventListener('click', async () => {
    if (!confirm("Reset CampusShield to clean initial demo state? This will restore sample files, event logs, and baseline hashes.")) {
      return;
    }

    try {
      const res = await fetch('/api/reset', { method: 'POST' });
      const data = await res.json();
      if (data.success) {
        showToast(data.message, "success");
        appState.stats = data.stats;
        appState.events = data.events;
        appState.quarantine = data.quarantine;

        updateDashboardStatsUI();
        renderEventLog();
        renderQuarantineTable();
        fetchBaseline();
        resetNetworkSim();

        // Switch to dashboard
        document.querySelector('.nav-item[data-tab="dashboard"]').click();
      }
    } catch (err) {
      console.error(err);
    }
  });
}
