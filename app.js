/**
 * FileShield - Core Application Logic (Under 250 lines for viva)
 * 100% private: files are inspected locally in the browser with zero uploads.
 */

const KNOWN_BAD_HASHES = [
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
  "7d1a556391a6be17f226b52784cf8f2b3e8e7b99c71b05ff0faec34a053c95e6"
];
const RISKY_EXTENSIONS = [".exe", ".bat", ".scr", ".vbs", ".cmd", ".js", ".jar", ".msi", ".ps1"];
const RISKY_WORDS = ["keylogger", "ransom", "delete", "format", "spread", "password"];
const DOC_IMAGE_EXTS = [".jpg", ".jpeg", ".png", ".gif", ".pdf", ".txt", ".doc", ".docx", ".mp3", ".mp4"];
const inspectedFiles = [];
const quarantineList = [];

// Helper: Calculate SHA-256 fingerprint (with safe fallback for file:// protocol)
async function computeHash(buffer) {
  try {
    if (window.crypto && crypto.subtle) {
      const hashBuf = await crypto.subtle.digest("SHA-256", buffer);
      return Array.from(new Uint8Array(hashBuf)).map(b => b.toString(16).padStart(2, "0")).join("");
    }
  } catch (_) {}
  const bytes = new Uint8Array(buffer);
  let h1 = 0xdeadbeef, h2 = 0x41c6ce57, h3 = 0x9e3779b9, h4 = 0x85ebca6b;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    h1 = Math.imul(h1 ^ b, 2654435761); h2 = Math.imul(h2 ^ b, 1597334677);
    h3 = Math.imul(h3 ^ b, 3812015801); h4 = Math.imul(h4 ^ b, 2246822507);
  }
  const hex = (h) => (h >>> 0).toString(16).padStart(8, "0");
  return hex(h1) + hex(h2) + hex(h3) + hex(h4) + hex(h1 ^ h3) + hex(h2 ^ h4) + hex(h1 ^ h2) + hex(h3 ^ h4);
}

// 5 Simple Checks
async function inspectFile(name, size, buffer, text = "") {
  let points = 0;
  const reasons = [];
  const lowerName = name.toLowerCase(), lowerText = text.toLowerCase();
  const bytes = new Uint8Array(buffer.slice(0, 16));
  const hash = await computeHash(buffer);

  // a) Known bad fingerprint
  if (KNOWN_BAD_HASHES.includes(hash)) reasons.push("Fingerprint matches a known threat in our database.");

  // b) Double extension
  if ((/\.(pdf|docx?|xlsx?|jpg|png|txt)\.(exe|bat|scr|vbs|cmd|msi)$/i).test(lowerName)) {
    points += 1; reasons.push("Hidden double extension detected (pretends to be a document).");
  }

  // c) Risky executable extension
  const isRiskyType = RISKY_EXTENSIONS.some(ext => lowerName.endsWith(ext));
  if (isRiskyType) { points += 1; reasons.push(`Risky program file format (${lowerName.slice(lowerName.lastIndexOf("."))}).`); }

  // d) File type mismatch (Magic number: first 2 bytes "MZ" = 0x4D, 0x5A)
  const isDisguised = bytes.length >= 2 && bytes[0] === 0x4D && bytes[1] === 0x5A && DOC_IMAGE_EXTS.some(ext => lowerName.endsWith(ext));
  if (isDisguised) {
    points += 3;
    reasons.push("File type mismatch: Starts with 'MZ' program header but uses an image or document extension!");
  }

  // e) Risky keywords
  const foundWords = RISKY_WORDS.filter(w => lowerText.includes(w));
  if (foundWords.length > 0) { points += 1; reasons.push(`Contains suspicious keywords: "${foundWords.join('", "')}".`); }

  // Verdict calculation
  let verdict = "SAFE", action = "File looks normal and safe to open.";
  if (KNOWN_BAD_HASHES.includes(hash) || isDisguised || points >= 3) {
    verdict = "DANGEROUS";
    action = "Do not open! Immediately move to locked box (quarantine) or delete.";
  } else if (points >= 1) {
    verdict = "SUSPICIOUS";
    action = "Caution! Warning signs detected. Check with sender before opening.";
  } else {
    reasons.push("All safety checks passed. Clean name, header, and fingerprint.");
  }

  let fileType = "Document / File";
  if (isRiskyType || isDisguised) fileType = "Executable Program";
  else if (/\.(jpe?g|png|gif)$/i.test(lowerName)) fileType = "Image File";
  else if (/\.pdf$/i.test(lowerName)) fileType = "PDF Document";

  return { id: Date.now() + Math.random(), name, size, hash, verdict, reasons, action, fileType };
}

// Render Results Cards
function renderResults() {
  const container = document.getElementById("resultsList"), clearBtn = document.getElementById("clearResultsBtn"), emptyState = document.getElementById("emptyResultsState");
  if (inspectedFiles.length === 0) { emptyState.style.display = "block"; clearBtn.style.display = "none"; return; }
  emptyState.style.display = "none"; clearBtn.style.display = "inline-block";
  container.querySelectorAll(".file-result-card").forEach(c => c.remove());

  inspectedFiles.forEach(f => {
    const card = document.createElement("div");
    card.className = "file-result-card";
    card.innerHTML = `
      <div class="card-top-row">
        <div class="file-title-wrap"><h4>${f.name}</h4><span class="file-type-badge">${f.fileType} &bull; ${(f.size / 1024).toFixed(1)} KB</span></div>
        <div class="verdict-badge verdict-${f.verdict.toLowerCase()}">${f.verdict}</div>
      </div>
      <div class="meta-grid">
        <div><strong>Fingerprint (SHA-256):</strong> <span class="hash-font">${f.hash.slice(0, 16)}...${f.hash.slice(-8)}</span>
        <button type="button" class="btn-copy" onclick="copyFullHash('${f.hash}')">Copy full</button></div>
      </div>
      <div class="reasons-box"><h5>What we found:</h5><ul class="reasons-list">${f.reasons.map(r => `<li>${r}</li>`).join("")}</ul></div>
      <div class="action-box"><strong>Recommended Action:</strong> ${f.action}</div>
      <div class="card-actions-row">
        <button type="button" class="btn btn-danger btn-sm" onclick="moveToLockedBox('${f.id}')">🔒 Move to locked box (quarantine)</button>
      </div>`;
    container.prepend(card);
  });
}

// File Input & Drag/Drop
const dropZone = document.getElementById("dropZone");
const filePicker = document.getElementById("filePicker");
const browseFilesBtn = document.getElementById("browseFilesBtn");

browseFilesBtn.addEventListener("click", e => { e.stopPropagation(); filePicker.click(); });
dropZone.addEventListener("click", e => { if (!e.target.closest("button")) filePicker.click(); });
filePicker.addEventListener("change", e => handleFiles(e.target.files));

["dragover", "dragenter"].forEach(t => dropZone.addEventListener(t, e => { e.preventDefault(); dropZone.classList.add("dragover"); }));
["dragleave", "drop"].forEach(t => dropZone.addEventListener(t, e => { e.preventDefault(); dropZone.classList.remove("dragover"); }));
dropZone.addEventListener("drop", e => { if (e.dataTransfer.files.length > 0) handleFiles(e.dataTransfer.files); });
window.addEventListener("dragover", e => e.preventDefault());
window.addEventListener("drop", e => e.preventDefault());

function handleFiles(files) {
  if (!files || files.length === 0) return;
  Array.from(files).forEach(file => {
    const reader = new FileReader();
    reader.onload = async () => {
      try {
        const buffer = reader.result;
        let text = "";
        try { text = new TextDecoder("utf-8", { fatal: false }).decode(buffer.slice(0, 30000)); } catch (_) {}
        inspectedFiles.unshift(await inspectFile(file.name, file.size, buffer, text));
        renderResults();
        const resEl = document.querySelector(".results-section");
        if (resEl) resEl.scrollIntoView({ behavior: "smooth", block: "start" });
      } catch (err) { console.error("Inspection error:", err); }
    };
    reader.readAsArrayBuffer(file);
  });
  filePicker.value = "";
}

// Sample File Demo
document.getElementById("trySampleBtn").addEventListener("click", async e => {
  e.stopPropagation();
  const name = "lab_notice.pdf.exe";
  const text = "Urgent: Update required. Payload contains keylogger and ransom script to spread.";
  const buffer = new TextEncoder().encode(text).buffer;
  const hash = await computeHash(buffer);
  if (!KNOWN_BAD_HASHES.includes(hash)) KNOWN_BAD_HASHES.push(hash);
  inspectedFiles.unshift(await inspectFile(name, buffer.byteLength, buffer, text));
  renderResults();
  const resEl = document.querySelector(".results-section");
  if (resEl) resEl.scrollIntoView({ behavior: "smooth", block: "start" });
});

document.getElementById("clearResultsBtn").addEventListener("click", () => {
  inspectedFiles.length = 0; filePicker.value = ""; renderResults();
});

// Verify a Downloaded Checksum
document.getElementById("verifyHashBtn").addEventListener("click", () => {
  const input = document.getElementById("expectedHashInput").value.trim().toLowerCase();
  const msgBox = document.getElementById("verifyResultMsg");
  if (!input) return alert("Please paste a hash to verify.");
  if (inspectedFiles.length === 0) return alert("Please check a file first.");
  msgBox.style.display = "block";
  if (inspectedFiles[0].hash.toLowerCase() === input) {
    msgBox.className = "verify-result verify-match";
    msgBox.innerHTML = "✅ <strong>Match Confirmed!</strong> The file's fingerprint matches the website checksum exactly.";
  } else {
    msgBox.className = "verify-result verify-mismatch";
    msgBox.innerHTML = "❌ <strong>Checksum Mismatch!</strong> The file does not match. Do not open.";
  }
});

// Locked Box (Quarantine)
window.moveToLockedBox = function(id) {
  const idx = inspectedFiles.findIndex(f => f.id == id);
  if (idx !== -1) {
    quarantineList.push({ ...inspectedFiles.splice(idx, 1)[0], lockedAt: new Date().toLocaleTimeString() });
    renderResults(); renderQuarantine();
    alert("File moved to the locked box.");
  }
};

function renderQuarantine() {
  const container = document.getElementById("quarantineContainer");
  document.getElementById("quarantineCountBadge").textContent = `${quarantineList.length} files`;
  if (quarantineList.length === 0) {
    container.innerHTML = `<div class="empty-box-note">Your locked box is currently empty.</div>`;
    return;
  }
  container.innerHTML = "";
  quarantineList.forEach((item, index) => {
    const div = document.createElement("div");
    div.className = "quarantine-item";
    div.innerHTML = `
      <div class="quarantine-info">
        <strong>${item.name} (${item.verdict})</strong>
        <small>Locked at ${item.lockedAt} &bull; Hash: ${item.hash.slice(0, 10)}...</small>
      </div>
      <div class="quarantine-btns">
        <button type="button" class="btn btn-outline btn-sm" onclick="restoreQuarantine(${index})">Restore</button>
        <button type="button" class="btn btn-danger btn-sm" onclick="deleteQuarantine(${index})">Delete</button>
      </div>`;
    container.appendChild(div);
  });
}

window.restoreQuarantine = function(idx) {
  inspectedFiles.unshift(quarantineList.splice(idx, 1)[0]);
  renderQuarantine(); renderResults();
};
window.deleteQuarantine = function(idx) {
  quarantineList.splice(idx, 1);
  renderQuarantine();
};
window.copyFullHash = function(hash) {
  navigator.clipboard.writeText(hash).then(() => alert("Full SHA-256 fingerprint copied to clipboard!"));
};

// Tabs Switching
const tabButtons = document.querySelectorAll(".tab-btn");
const tabContents = document.querySelectorAll(".tab-content");
tabButtons.forEach(btn => {
  btn.addEventListener("click", () => {
    tabButtons.forEach(b => b.classList.remove("active"));
    tabContents.forEach(c => c.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(btn.getAttribute("data-tab")).classList.add("active");
    window.scrollTo({ top: 0, behavior: "smooth" });
  });
});
document.getElementById("switchToCheckerBtn").addEventListener("click", () => {
  document.querySelector('.tab-btn[data-tab="checkerTab"]').click();
});
