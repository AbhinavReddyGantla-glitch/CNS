"""
=============================================================================
 CampusShield - College Cryptography and Network Security (CNS) Project
 Multi-Layered Cyber Defence & Threat Simulation Platform
 Syllabus Focus: Unit 5 - Intruders, Viruses, Worms, Attacks & Defences
=============================================================================
 SAFETY NOTICE:
 This software is strictly an educational simulation and teaching tool.
 It contains NO malware, exploit code, or malicious binaries.
 All operations are performed locally on simulated harmless text assets.
 Uploaded files are solely inspected via cryptographic hashing and heuristics,
 and are NEVER executed.
=============================================================================
"""

import os
import time
import math
import hashlib
import datetime
from collections import Counter
from flask import Flask, request, jsonify, render_template

# Initialize Flask Application
app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # Max 16MB upload limit

# ---------------------------------------------------------------------------
# GLOBAL STORAGE & STATE MANAGEMENT (In-memory with seed defaults)
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEMO_FOLDER = os.path.join(BASE_DIR, 'demo_folder')

# Ensure demo folder exists
os.makedirs(DEMO_FOLDER, exist_ok=True)

# Default Clean Files for Integrity Monitoring Demonstration
DEFAULT_DEMO_FILES = {
    "grades_sheet_cs301.csv": (
        "RollNo,StudentName,CourseCode,InternalMarks,Attendance\n"
        "21CS01,Aarav Sharma,CS301,48,94%\n"
        "21CS02,Priya Patel,CS301,45,91%\n"
        "21CS03,Rohan Verma,CS301,39,85%\n"
        "21CS04,Ananya Iyer,CS301,47,96%\n"
    ),
    "lab_server_config.conf": (
        "# College CNS Lab Server Configuration\n"
        "SERVER_NAME=cns-lab-gateway\n"
        "SSH_PORT=22\n"
        "FIREWALL_ACTIVE=true\n"
        "ALLOW_SUBNET=192.168.10.0/24\n"
        "DEFAULT_POLICY=DROP\n"
    ),
    "system_access_policy.txt": (
        "CAMPUS ACCEPTABLE USE POLICY\n"
        "1. Unauthorized password sniffing or scanning is strictly prohibited.\n"
        "2. Lab computers must not be left logged in unattended.\n"
        "3. System files and hashes are periodically checked by CampusShield.\n"
    ),
    "cns_curriculum_notes.txt": (
        "Unit 5: System Security Topics\n"
        "- Intruders (Masquerader, Misfeasor, Clandestine user)\n"
        "- Malicious Software (Viruses, Worms, Trojans)\n"
        "- Firewalls and Intrusion Detection Systems (IDS)\n"
    )
}

# Known Malware Signature Database (Hash-based Layer 1 defence)
# Real AV engines maintain millions of hashes; we maintain simulated signatures for demo.
KNOWN_SIGNATURES = {
    # Pre-registered simulated malware hashes
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
        "name": "Sim.Suspicious.EmptyPayload",
        "description": "Zero-byte file often used by staged downloaders.",
        "severity": "Warning"
    },
    "7d1a556391a6be17f226b52784cf8f2b3e8e7b99c71b05ff0faec34a053c95e6": {
        "name": "Worm.Blaster.LabSim",
        "description": "Simulated RPC buffer overflow network worm signature.",
        "severity": "Critical"
    },
    "3f7a1f592233267d3e69ff621e285a2cfcf6be66ec485d96a79857d42cfbb49a": {
        "name": "Trojan.KeyLogger.Demo",
        "description": "Signature matches known keyboard hook sniffer payload.",
        "severity": "Critical"
    }
}

# Harmless Demo Malware Payload (Standard string used for reproducible demonstration)
DEMO_MALWARE_PAYLOAD = (
    "CAMPUSSHIELD_MALWARE_SIGNATURE_DEMO_V1\n"
    "Target: CNS College Lab LAN\n"
    "Simulated Action: Harvest lab credentials and spread keylogger to subnet.\n"
    "Heuristics Trigger: powershell -enc delete spread ransom format c: bitcoin"
)
DEMO_MALWARE_HASH = hashlib.sha256(DEMO_MALWARE_PAYLOAD.encode('utf-8')).hexdigest()

# Register the standard demo sample into known signatures
KNOWN_SIGNATURES[DEMO_MALWARE_HASH] = {
    "name": "Sim.Worm.LabSpreader.V1",
    "description": "Harmless registered test signature representing a network worm.",
    "severity": "Critical"
}

# Live Global State
state = {
    "stats": {
        "files_scanned": 14,
        "threats_found": 3,
        "quarantined_files": 2,
        "blocked_connections": 18,
        "ids_alerts": 5
    },
    "event_log": [],
    "quarantine_list": [],
    "baseline_hashes": {},
    "baseline_timestamp": None
}

def log_event(category, severity, message, details=None):
    """
    Appends a security event to the live event log with a timestamp.
    Severity levels: 'info', 'warning', 'critical'
    """
    event = {
        "id": len(state["event_log"]) + 1,
        "timestamp": datetime.datetime.now().strftime("%H:%M:%S"),
        "category": category,
        "severity": severity,
        "message": message,
        "details": details or {}
    }
    state["event_log"].insert(0, event)
    # Keep last 50 events in memory
    if len(state["event_log"]) > 50:
        state["event_log"].pop()
    return event

def seed_initial_state():
    """Initializes realistic baseline events and demo files."""
    # Write default demo files to disk
    for fname, content in DEFAULT_DEMO_FILES.items():
        fpath = os.path.join(DEMO_FOLDER, fname)
        with open(fpath, "w", encoding="utf-8") as f:
            f.write(content)

    # Compute initial baseline hashes
    state["baseline_hashes"] = {}
    for fname in DEFAULT_DEMO_FILES.keys():
        fpath = os.path.join(DEMO_FOLDER, fname)
        with open(fpath, "rb") as f:
            state["baseline_hashes"][fname] = hashlib.sha256(f.read()).hexdigest()
    state["baseline_timestamp"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Seed initial quarantine list
    state["quarantine_list"] = [
        {
            "id": 1,
            "filename": "assignment_submission.pdf.exe",
            "sha256": "3f7a1f592233267d3e69ff621e285a2cfcf6be66ec485d96a79857d42cfbb49a",
            "quarantined_at": "17:42:10",
            "risk_score": 95,
            "threat_name": "Trojan.KeyLogger.Demo",
            "reason": "Double extension (.pdf.exe) + Known signature match"
        },
        {
            "id": 2,
            "filename": "free_cns_solution_manual.scr",
            "sha256": "a90f19c4d9e223b5c1634b12c8a74e50882194f2756d11a43ef5a3c00490b4de",
            "quarantined_at": "18:05:22",
            "risk_score": 85,
            "threat_name": "Heuristic.SuspiciousKeywords",
            "reason": "Contained high-risk commands ('powershell -enc', 'ransom')"
        }
    ]

    # Seed realistic live event logs
    state["event_log"] = [
        {
            "id": 1,
            "timestamp": "18:12:04",
            "category": "FIREWALL",
            "severity": "warning",
            "message": "Blocked unauthorized port scan from 192.168.10.15 (Port 445 SMB probe).",
            "details": {"source": "192.168.10.15", "rule": "Drop RPC/SMB Broadcast"}
        },
        {
            "id": 2,
            "timestamp": "18:10:15",
            "category": "IDS",
            "severity": "critical",
            "message": "Masquerader alert: 5 consecutive failed logins for user 'admin_cns'. Account locked.",
            "details": {"user": "admin_cns", "action": "Locked for 15 minutes"}
        },
        {
            "id": 3,
            "timestamp": "18:05:22",
            "category": "ANTIVIRUS",
            "severity": "critical",
            "message": "Quarantined 'free_cns_solution_manual.scr' (Risk Score 85/100).",
            "details": {"layer": "Heuristic Engine", "score": 85}
        },
        {
            "id": 4,
            "timestamp": "17:55:00",
            "category": "FIM",
            "severity": "info",
            "message": "System integrity baseline initialized for 4 monitored files.",
            "details": {"file_count": 4}
        },
        {
            "id": 5,
            "timestamp": "17:42:10",
            "category": "ANTIVIRUS",
            "severity": "critical",
            "message": "Detected known signature 'Trojan.KeyLogger.Demo' in assignment_submission.pdf.exe.",
            "details": {"signature": "3f7a1f592233267d3e69ff621e285a2cfcf6be66ec485d96a79857d42cfbb49a"}
        }
    ]

# Initialize seed on module load
seed_initial_state()


# ---------------------------------------------------------------------------
# CRYPTOGRAPHIC & HEURISTIC SECURITY ANALYSIS FUNCTIONS
# ---------------------------------------------------------------------------

def calculate_shannon_entropy(data: bytes) -> float:
    """
    Computes Shannon Entropy of a byte stream.
    Formula: H(X) = - SUM( P(x) * log2(P(x)) )
    Theoretical maximum for 256 byte values is 8.0.
    In security analysis:
    - Normal plain text / code has entropy ~ 3.5 to 4.8.
    - Encrypted, compressed, or packed malware payloads have entropy > 6.8 to 7.8.
    """
    if not data:
        return 0.0
    length = len(data)
    byte_counts = Counter(data)
    entropy = 0.0
    for count in byte_counts.values():
        p_x = count / length
        entropy -= p_x * math.log2(p_x)
    return round(entropy, 3)

def scan_file_content(filename: str, file_bytes: bytes):
    """
    Multi-layered Antivirus Engine:
    - Layer 1: SHA-256 Cryptographic Signature Detection
    - Layer 2: Heuristic Analysis (Double extensions, suspicious strings, entropy)
    """
    # 1. Compute SHA-256 Hash
    sha256_hash = hashlib.sha256(file_bytes).hexdigest()
    entropy = calculate_shannon_entropy(file_bytes)
    file_size = len(file_bytes)

    reasons = []
    risk_score = 0
    matched_signature = None

    # LAYER 1: Signature-Based Detection
    if sha256_hash in KNOWN_SIGNATURES:
        sig_info = KNOWN_SIGNATURES[sha256_hash]
        matched_signature = sig_info["name"]
        risk_score = 100
        reasons.append(f"Layer 1 HIT: Exact cryptographic SHA-256 match in malware database ({matched_signature})")

    # LAYER 2: Heuristic & Behavioral Analysis
    filename_lower = filename.lower()

    # Heuristic 2A: Double Extensions (e.g. assignment.pdf.exe, notes.docx.vbs)
    executable_exts = ['.exe', '.vbs', '.bat', '.cmd', '.scr', '.ps1', '.pif', '.hta']
    doc_exts = ['.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.jpg', '.png', '.txt']

    has_double_ext = False
    for doc in doc_exts:
        for exe in executable_exts:
            if filename_lower.endswith(doc + exe):
                has_double_ext = True
                risk_score = min(100, risk_score + 45)
                reasons.append(f"Heuristic Flag: Deceptive double extension '{doc}{exe}' detected (Social Engineering camouflage)")
                break
        if has_double_ext:
            break

    # Heuristic 2B: Direct executable in non-binary context
    if any(filename_lower.endswith(ext) for ext in executable_exts) and not has_double_ext:
        risk_score = min(100, risk_score + 25)
        reasons.append("Heuristic Flag: File has an executable/scripting extension (.exe/.vbs/.bat/.scr)")

    # Heuristic 2C: Suspicious Keyword Scanning in Content
    try:
        content_text = file_bytes.decode('utf-8', errors='ignore').lower()
    except Exception:
        content_text = ""

    suspicious_terms = {
        "powershell": 20,
        "format c:": 35,
        "ransom": 30,
        "bitcoin": 20,
        "keylogger": 35,
        "delete": 15,
        "spread": 20,
        "inject": 25,
        "backdoor": 30,
        "cmd.exe": 20,
        "rootkit": 35,
        "payload": 15,
        "netcat": 25,
        "kill switch": 20
    }

    found_terms = []
    for term, weight in suspicious_terms.items():
        if term in content_text:
            found_terms.append(term)
            risk_score = min(100, risk_score + weight)

    if found_terms:
        reasons.append(f"Heuristic Flag: Found {len(found_terms)} malicious indicator keyword(s): {', '.join(found_terms[:5])}")

    # Heuristic 2D: High Shannon Entropy (Obfuscation / Packing / Encryption)
    if entropy > 6.8 and file_size > 64:
        risk_score = min(100, risk_score + 25)
        reasons.append(f"Heuristic Flag: High Shannon Entropy ({entropy} / 8.0) indicates packed, encrypted, or obfuscated payload")
    elif entropy > 5.5 and file_size > 64:
        risk_score = min(100, risk_score + 10)
        reasons.append(f"Heuristic Info: Moderate Shannon Entropy ({entropy} / 8.0)")
    else:
        reasons.append(f"Heuristic Info: Normal text entropy level ({entropy} / 8.0)")

    # Determine Overall Verdict
    if matched_signature or risk_score >= 70:
        verdict = "Infected"
        severity = "critical"
    elif risk_score >= 30:
        verdict = "Suspicious"
        severity = "warning"
    else:
        verdict = "Clean"
        severity = "info"
        if not reasons:
            reasons.append("No signature match and zero heuristic threat indicators found.")

    return {
        "filename": filename,
        "sha256": sha256_hash,
        "file_size": file_size,
        "entropy": entropy,
        "risk_score": risk_score,
        "verdict": verdict,
        "severity": severity,
        "matched_signature": matched_signature,
        "reasons": reasons
    }


# ---------------------------------------------------------------------------
# FLASK ROUTE HANDLERS
# ---------------------------------------------------------------------------

@app.route('/')
def index():
    """Renders the single-page application dashboard."""
    return render_template('index.html')


@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Returns current live dashboard statistics and recent security event logs."""
    return jsonify({
        "success": True,
        "stats": state["stats"],
        "events": state["event_log"]
    })


@app.route('/api/events/clear', methods=['POST'])
def clear_events():
    """Clears the live event log."""
    state["event_log"] = []
    log_event("SYSTEM", "info", "Security event log buffer was cleared by admin.")
    return jsonify({"success": True, "events": state["event_log"]})


@app.route('/api/reset', methods=['POST'])
def reset_demo():
    """Restores full initial seed state, files, logs, and counters for viva presentation."""
    state["stats"] = {
        "files_scanned": 14,
        "threats_found": 3,
        "quarantined_files": 2,
        "blocked_connections": 18,
        "ids_alerts": 5
    }
    seed_initial_state()
    log_event("SYSTEM", "info", "CampusShield demonstration state successfully reset to default baseline.")
    return jsonify({
        "success": True,
        "message": "CampusShield restored to clean initial demo state.",
        "stats": state["stats"],
        "events": state["event_log"],
        "quarantine": state["quarantine_list"]
    })


# ---------------------------------------------------------------------------
# FILE SCANNER & ANTIVIRUS ENDPOINTS
# ---------------------------------------------------------------------------

@app.route('/api/scan/file', methods=['POST'])
def scan_file():
    """
    Accepts uploaded file (or text content) and performs 2-layer AV scan.
    """
    if 'file' in request.files:
        uploaded_file = request.files['file']
        filename = uploaded_file.filename or "unknown.dat"
        file_bytes = uploaded_file.read()
    else:
        # Check for JSON payload with raw text
        data = request.get_json(silent=True) or {}
        filename = data.get('filename', 'sample.txt')
        text_content = data.get('content', '')
        file_bytes = text_content.encode('utf-8')

    results = scan_file_content(filename, file_bytes)

    # Update global stats
    state["stats"]["files_scanned"] += 1
    if results["verdict"] in ["Infected", "Suspicious"]:
        state["stats"]["threats_found"] += 1

    # Log security event
    log_event(
        "ANTIVIRUS",
        results["severity"],
        f"Scanned '{filename}' -> Verdict: {results['verdict']} (Risk: {results['risk_score']}%)",
        {"sha256": results["sha256"], "verdict": results["verdict"]}
    )

    return jsonify({"success": True, "scan_result": results})


@app.route('/api/scan/demo-sample', methods=['GET', 'POST'])
def get_demo_malware():
    """
    Returns the pre-registered harmless demo malware payload and registers its hash.
    Used for 1-click live viva demonstration of Layer 1 signature detection.
    """
    return jsonify({
        "success": True,
        "filename": "LabWorm_Payload.docx.exe",
        "content": DEMO_MALWARE_PAYLOAD,
        "sha256": DEMO_MALWARE_HASH,
        "registered_signature": "Sim.Worm.LabSpreader.V1"
    })


@app.route('/api/scan/modify-byte', methods=['POST'])
def modify_demo_malware_byte():
    """
    A core cryptographic concept in CNS is the AVALANCHE EFFECT:
    Changing just 1 single byte in the input produces a completely unpredictable
    and distinct SHA-256 output.
    This endpoint appends 1 byte to the demo malware.
    Result:
    - Layer 1 Signature match FAILS (0% match in DB)
    - Layer 2 Heuristic engine STILL catches it because suspicious strings/double ext remain!
    """
    data = request.get_json(silent=True) or {}
    original_content = data.get('content', DEMO_MALWARE_PAYLOAD)
    original_filename = data.get('filename', 'LabWorm_Payload.docx.exe')

    # Append 1 harmless comment byte/space
    modified_content = original_content + " "
    file_bytes = modified_content.encode('utf-8')

    results = scan_file_content(original_filename, file_bytes)
    state["stats"]["files_scanned"] += 1
    if results["verdict"] in ["Infected", "Suspicious"]:
        state["stats"]["threats_found"] += 1

    log_event(
        "ANTIVIRUS",
        results["severity"],
        f"Modified-Byte Scan on '{original_filename}': Signature failed (Avalanche effect), Heuristic caught it!",
        {"sha256": results["sha256"]}
    )

    return jsonify({
        "success": True,
        "modified_content": modified_content,
        "scan_result": results,
        "pedagogical_lesson": (
            "Avalanche Effect demonstrated: A 1-byte change completely altered the SHA-256 hash, "
            "bypassing pure signature detection. However, the Layer 2 Heuristic scanner successfully caught the threat!"
        )
    })


# ---------------------------------------------------------------------------
# QUARANTINE MANAGEMENT ENDPOINTS
# ---------------------------------------------------------------------------

@app.route('/api/quarantine', methods=['GET', 'POST'])
def manage_quarantine():
    """
    GET: Returns list of quarantined files.
    POST: Moves a scanned file into the quarantine repository.
    """
    if request.method == 'GET':
        return jsonify({"success": True, "quarantine": state["quarantine_list"]})

    data = request.get_json() or {}
    filename = data.get("filename", "unknown_threat.exe")
    sha256 = data.get("sha256", "0" * 64)
    risk_score = data.get("risk_score", 90)
    reason = data.get("reason", "Malicious heuristic indicators")
    threat_name = data.get("threat_name", "Heuristic.Threat.Detected")

    # Check if already quarantined
    for item in state["quarantine_list"]:
        if item["sha256"] == sha256:
            return jsonify({"success": False, "message": "File is already in quarantine."})

    entry = {
        "id": len(state["quarantine_list"]) + 1,
        "filename": filename,
        "sha256": sha256,
        "quarantined_at": datetime.datetime.now().strftime("%H:%M:%S"),
        "risk_score": risk_score,
        "threat_name": threat_name,
        "reason": reason
    }
    state["quarantine_list"].insert(0, entry)
    state["stats"]["quarantined_files"] = len(state["quarantine_list"])

    log_event("QUARANTINE", "warning", f"File '{filename}' safely isolated to quarantine.", {"sha256": sha256})

    return jsonify({"success": True, "message": f"'{filename}' moved to quarantine.", "quarantine": state["quarantine_list"]})


@app.route('/api/quarantine/action', methods=['POST'])
def quarantine_action():
    """
    Performs 'restore' or 'delete' action on a quarantined item.
    """
    data = request.get_json() or {}
    item_id = data.get("id")
    action = data.get("action")  # 'restore' or 'delete'

    target = None
    for item in state["quarantine_list"]:
        if item["id"] == item_id:
            target = item
            break

    if not target:
        return jsonify({"success": False, "message": "Quarantined item not found."}), 404

    state["quarantine_list"] = [i for i in state["quarantine_list"] if i["id"] != item_id]
    state["stats"]["quarantined_files"] = len(state["quarantine_list"])

    if action == "restore":
        log_event("QUARANTINE", "info", f"Restored file '{target['filename']}' from quarantine by user override.")
        msg = f"File '{target['filename']}' restored."
    else:
        log_event("QUARANTINE", "info", f"Permanently purged malicious file '{target['filename']}' from quarantine.")
        msg = f"File '{target['filename']}' deleted."

    return jsonify({"success": True, "message": msg, "quarantine": state["quarantine_list"]})


# ---------------------------------------------------------------------------
# INTEGRITY MONITORING (FIM) ENDPOINTS
# ---------------------------------------------------------------------------

@app.route('/api/integrity/baseline', methods=['POST'])
def take_baseline():
    """
    Takes baseline SHA-256 hashes of all files in the monitored demo directory.
    Stores hashes in state storage.
    """
    state["baseline_hashes"] = {}
    file_list = []
    for fname in os.listdir(DEMO_FOLDER):
        fpath = os.path.join(DEMO_FOLDER, fname)
        if os.path.isfile(fpath):
            with open(fpath, "rb") as f:
                content = f.read()
                file_hash = hashlib.sha256(content).hexdigest()
                state["baseline_hashes"][fname] = file_hash
                file_list.append({"filename": fname, "sha256": file_hash, "size": len(content)})

    state["baseline_timestamp"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_event("FIM", "info", f"New cryptographic baseline recorded for {len(file_list)} files.")

    return jsonify({
        "success": True,
        "timestamp": state["baseline_timestamp"],
        "files": file_list,
        "count": len(file_list)
    })


@app.route('/api/integrity/check', methods=['GET'])
def check_integrity():
    """
    Compares current files and hashes in the monitored folder against the stored baseline.
    Detects:
    - Modified files (Hash mismatch)
    - Added files (Unauthorized new files / trojans)
    - Deleted files (Removed system assets)
    """
    if not state["baseline_hashes"]:
        return jsonify({"success": False, "message": "No baseline recorded. Click 'Take Baseline' first."})

    current_files = {}
    for fname in os.listdir(DEMO_FOLDER):
        fpath = os.path.join(DEMO_FOLDER, fname)
        if os.path.isfile(fpath):
            with open(fpath, "rb") as f:
                current_files[fname] = hashlib.sha256(f.read()).hexdigest()

    baseline = state["baseline_hashes"]
    modified = []
    added = []
    deleted = []
    unchanged = []

    # Check for modified & unchanged files
    for fname, base_hash in baseline.items():
        if fname in current_files:
            if current_files[fname] == base_hash:
                unchanged.append({
                    "filename": fname,
                    "status": "UNCHANGED",
                    "hash": base_hash
                })
            else:
                modified.append({
                    "filename": fname,
                    "status": "MODIFIED",
                    "baseline_hash": base_hash,
                    "current_hash": current_files[fname]
                })
        else:
            deleted.append({
                "filename": fname,
                "status": "DELETED",
                "baseline_hash": base_hash
            })

    # Check for added files
    for fname, curr_hash in current_files.items():
        if fname not in baseline:
            added.append({
                "filename": fname,
                "status": "ADDED",
                "current_hash": curr_hash
            })

    total_tampered = len(modified) + len(added) + len(deleted)
    if total_tampered > 0:
        log_event(
            "FIM",
            "critical",
            f"Integrity Violation Detected! {len(modified)} modified, {len(added)} added, {len(deleted)} deleted.",
            {"tampered_count": total_tampered}
        )
    else:
        log_event("FIM", "info", "Integrity check passed. All files match cryptographic baseline.")

    return jsonify({
        "success": True,
        "baseline_timestamp": state["baseline_timestamp"],
        "total_files": len(current_files),
        "tampered_count": total_tampered,
        "modified": modified,
        "added": added,
        "deleted": deleted,
        "unchanged": unchanged
    })


@app.route('/api/integrity/simulate-tamper', methods=['POST'])
def simulate_file_tamper():
    """
    Simulates a virus or unauthorized intruder modifying a sensitive file
    and dropping an unauthorized file in the monitored directory.
    """
    target_file = os.path.join(DEMO_FOLDER, "grades_sheet_cs301.csv")
    if os.path.exists(target_file):
        with open(target_file, "r", encoding="utf-8") as f:
            lines = f.readlines()
        # Tamper: change student Rohan Verma's marks from 39 to 50 (Grade inflation attack)
        tampered_lines = []
        for line in lines:
            if "21CS03,Rohan Verma" in line:
                tampered_lines.append("21CS03,Rohan Verma,CS301,50,85% [TAMPERED_BY_VIRUS]\n")
            else:
                tampered_lines.append(line)
        with open(target_file, "w", encoding="utf-8") as f:
            f.writelines(tampered_lines)

    # Drop an unauthorized backdoor script
    backdoor_file = os.path.join(DEMO_FOLDER, "trojan_backdoor.sh")
    with open(backdoor_file, "w", encoding="utf-8") as f:
        f.write("#!/bin/bash\n# Simulated unauthorized backdoor script planted by malware\nnc -lvp 4444 -e /bin/sh &\n")

    log_event("ATTACK", "critical", "Simulated Attack: Altered student marks in 'grades_sheet_cs301.csv' and created 'trojan_backdoor.sh'!")

    return jsonify({
        "success": True,
        "message": "Virus attack simulated: 'grades_sheet_cs301.csv' was modified and 'trojan_backdoor.sh' was injected. Now click 'Check Integrity' to see SHA-256 detection!"
    })


@app.route('/api/integrity/restore', methods=['POST'])
def restore_demo_files():
    """Restores the original pristine contents of the monitored demo folder."""
    # Remove all current files
    for fname in os.listdir(DEMO_FOLDER):
        fpath = os.path.join(DEMO_FOLDER, fname)
        if os.path.isfile(fpath):
            try:
                os.remove(fpath)
            except Exception:
                pass

    # Re-write default clean files
    for fname, content in DEFAULT_DEMO_FILES.items():
        fpath = os.path.join(DEMO_FOLDER, fname)
        with open(fpath, "w", encoding="utf-8") as f:
            f.write(content)

    # Re-baseline
    state["baseline_hashes"] = {}
    for fname in DEFAULT_DEMO_FILES.keys():
        fpath = os.path.join(DEMO_FOLDER, fname)
        with open(fpath, "rb") as f:
            state["baseline_hashes"][fname] = hashlib.sha256(f.read()).hexdigest()
    state["baseline_timestamp"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    log_event("FIM", "info", "Monitored demo files restored to clean pristine state.")
    return jsonify({"success": True, "message": "Demo files restored and baseline re-established."})


# ---------------------------------------------------------------------------
# INTRUDER / INTRUSION DETECTION SYSTEM (IDS) ENDPOINTS
# ---------------------------------------------------------------------------

@app.route('/api/ids/simulate', methods=['POST'])
def simulate_ids_event():
    """
    Simulates and evaluates intruder behavior against IDS rules.
    Covers the 3 standard CNS Intruder Classifications:
    1. Masquerader (Brute force credential guesser)
    2. Misfeasor (Legitimate user exceeding privileges / reading restricted data)
    3. Clandestine User (Attacker evading audit or operating at odd midnight hours)
    """
    data = request.get_json() or {}
    intruder_type = data.get("type", "custom")
    username = data.get("username", "student_user")
    failed_attempts = int(data.get("failed_attempts", 0))
    access_time = data.get("access_time", "14:30")  # HH:MM format
    target_file = data.get("target_file", "/home/student/cns_notes.txt")
    source_ip = data.get("source_ip", "192.168.10.24")

    alerts = []
    risk_level = "Low"
    action_taken = "Access Granted (Normal Traffic)"
    severity = "info"

    # RULE 1: Threshold-based Failed Login Rule (Masquerader Detection)
    # RFC / CNS guideline: > 3 failed logins triggers alert; >= 5 locks account
    if failed_attempts >= 5:
        alerts.append({
            "rule": "RULE-101: Brute Force Threshold Exceeded",
            "desc": f"Detected {failed_attempts} sequential failed login attempts from {source_ip} on account '{username}'.",
            "category": "Masquerader Attack",
            "severity": "critical"
        })
        action_taken = f"Account '{username}' LOCKED for 30 minutes; IP {source_ip} blocked at firewall"
        risk_level = "Critical"
        severity = "critical"
    elif failed_attempts >= 3:
        alerts.append({
            "rule": "RULE-102: Repeated Authentication Failure",
            "desc": f"Detected {failed_attempts} failed login attempts on account '{username}'. Warning issued.",
            "category": "Masquerader Attack",
            "severity": "warning"
        })
        action_taken = "CAPTCHA challenge presented; user flagged for audit monitoring"
        risk_level = "Medium"
        severity = "warning"

    # RULE 2: Anomaly-based Time-of-Day Rule (Clandestine User Detection)
    # Normal college lab hours: 07:00 to 21:00. Access between 23:00 and 05:00 is anomalous.
    try:
        hour = int(access_time.split(":")[0])
        if hour >= 23 or hour < 5:
            alerts.append({
                "rule": "RULE-201: Off-Hours Abnormal Activity",
                "desc": f"Session initiated at {access_time} outside permissible lab operation window (07:00-21:00).",
                "category": "Clandestine User Anomaly",
                "severity": "warning" if risk_level != "Critical" else "critical"
            })
            if risk_level != "Critical":
                risk_level = "High"
                severity = "critical"
                action_taken = "Session flagged; Two-Factor Push Authentication triggered"
    except Exception:
        pass

    # RULE 3: Signature/Policy-based Resource Violation Rule (Misfeasor Detection)
    restricted_assets = {
        "/etc/shadow": "Linux Root Shadow Password Hash Store",
        "/var/db/student_grades.dat": "Master University Student Examination Database",
        "/admin/firewall_rules.conf": "Core Lab Perimeter Firewall Rules",
        "/root/faculty_private_key.pem": "Faculty RSA Master Private Signing Key"
    }

    for restricted, description in restricted_assets.items():
        if restricted in target_file:
            alerts.append({
                "rule": "RULE-301: Unauthorized Privilege Escalation Attempt",
                "desc": f"User '{username}' attempted read/write on sensitive asset '{restricted}' ({description}).",
                "category": "Misfeasor (Insider Threat)",
                "severity": "critical"
            })
            action_taken = "Privilege revoked; Access Denied; Incident escalated to CNS Admin"
            risk_level = "Critical"
            severity = "critical"
            break

    # Update global stats
    if alerts:
        state["stats"]["ids_alerts"] += len(alerts)
        if "blocked" in action_taken.lower():
            state["stats"]["blocked_connections"] += 1
        log_event(
            "IDS",
            severity,
            f"IDS Alert ({intruder_type.title()}): {alerts[0]['rule']} by '{username}'. Action: {action_taken}",
            {"alerts": alerts, "action": action_taken}
        )
    else:
        log_event("IDS", "info", f"Normal audit verification for user '{username}'. All IDS checks passed.")

    return jsonify({
        "success": True,
        "intruder_type": intruder_type,
        "risk_level": risk_level,
        "action_taken": action_taken,
        "alerts": alerts,
        "evaluation_count": len(alerts)
    })


# ---------------------------------------------------------------------------
# NETWORK SIMULATOR LOGGING ENDPOINT
# ---------------------------------------------------------------------------

@app.route('/api/network/log-event', methods=['POST'])
def log_network_event():
    """
    Receives simulation events from the client-side Lab Network Simulator
    to record into the global security event log.
    """
    data = request.get_json() or {}
    category = data.get("category", "NETWORK")
    severity = data.get("severity", "info")
    message = data.get("message", "Network simulation step completed.")
    blocked_inc = int(data.get("blocked_increment", 0))

    if blocked_inc > 0:
        state["stats"]["blocked_connections"] += blocked_inc

    log_event(category, severity, message, data.get("details"))
    return jsonify({"success": True})


# ---------------------------------------------------------------------------
# APPLICATION ENTRYPOINT
# ---------------------------------------------------------------------------

if __name__ == '__main__':
    print("=" * 70)
    print(" CampusShield - College Cryptography & Network Security Prototype")
    print(" Teaching & Simulation Tool for Unit 5: System Security")
    print(" Running locally at: http://localhost:5000")
    print("=" * 70)
    app.run(host='127.0.0.1', port=5000, debug=True)
