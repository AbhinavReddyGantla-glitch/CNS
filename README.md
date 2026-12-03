# 🛡️ FileShield - Check a file before you open it

> **College Cryptography and Network Security (CNS) Project**  
> **Topic:** Unit 5: Viruses, Worms, Intruders, Security Attacks and Protection Mechanisms  
> **Team 15:** Anushka Yadav, Gantla Abhinav Reddy, Shaga Sai Charan  

---

## ⚡ How to Open and Run (No Installs Needed!)
This project uses **100% plain HTML, CSS, and JavaScript**. There is **no backend, no server, and no setup required**.

1. Simply **double-click `index.html`** in your file manager.
2. It opens immediately in any modern web browser (Google Chrome, Microsoft Edge, Firefox, or Safari).
3. **100% Private & Offline:** All checks run locally inside your browser using the built-in Web Cryptography API (`crypto.subtle`). Files are **never run, and never uploaded anywhere**.

---

## 🧭 Two Tabs Structure

### Tab 1: File Checker (General Purpose Tool)
Designed as a clean, universal security tool with **no college or campus references** so it feels like a real-world product anyone can use at home, school, or work.
- **Drag & drop or file picker:** Supports inspecting **multiple files at once**, displayed as a list of individual result cards.
- **"Try a sample file":** Instantly inspects a harmless pre-configured test threat.
- **Detailed Result Cards:**
  - File name, file size, detected file type.
  - Shortened SHA-256 fingerprint with a **"Copy full"** button.
  - Big verdict badge: **SAFE** (Green), **SUSPICIOUS** (Amber), or **DANGEROUS** (Red).
  - Plain-English reasons and recommended action.
  - **"Move to locked box (quarantine)"** button.
- **Verify a Downloaded File:** Paste a checksum/hash from an official software download page to check if your file matches the official release.
- **Locked Box (Quarantine):** Keep flagged files safe in a locked list with **Restore** and **Delete** options.
- **Everyday Safety Tips:** Practical security guidance for email attachments, software updates, antivirus, and backups.

---

### Tab 2: About the Project (CNS Viva & Evaluation)
Kept neatly separated for the college examination:
1. **Team 15:** Anushka Yadav, Gantla Abhinav Reddy, Shaga Sai Charan &bull; CNS Unit 5.
2. **Problem Statement:** Unknown file opened in a college lab leading to potential spread.
3. **What Can Go Wrong (Threats):** Cards for Virus, Worm, Trojan, Intruder, and Ransomware/Spyware mapping to the security goals they break (*Integrity, Availability, Confidentiality, Access Control*).
4. **CNS Concepts Used:** Table mapping Threat &rarr; Syllabus Concept &rarr; Protection Mechanism.
5. **How the Solution Works:** 4-step flow: *Choose file* &rarr; *Fingerprint check* &rarr; *Name, type & content checks* &rarr; *Verdict and action*.
6. **Real-Life Example:** Side-by-side comparison (*"Without protection"* vs *"With protection"*) + **WannaCry (2017)** case study.
7. **Viva Demo Guide:** 3 numbered presenter steps.
8. **Conclusion:** 4 key takeaways on layered defence, detection vs prevention, and user awareness.

---

## 🔍 The 5 Simple Detection Checks ([app.js](file:///c:/Users/abhin/OneDrive/Desktop/CNS/app.js) &bull; Under 250 Lines)

| Check | What It Looks For | Result / Points |
|---|---|---|
| **a) Known bad fingerprint** | Compares SHA-256 with known malware hashes | **DANGEROUS** (Instant Red) |
| **b) Double extension** | Deceptive names like `notes.pdf.exe` or `photo.jpg.scr` | **SUSPICIOUS** (+1 pt) |
| **c) Risky file type** | Executable formats (`.exe`, `.bat`, `.scr`, `.vbs`, `.cmd`, `.js`, `.jar`, `.msi`, `.ps1`) | **SUSPICIOUS** (+1 pt) |
| **d) File type mismatch** | Magic number: First 2 bytes are `MZ` (executable header) but the file extension is disguised as an image or document (`.jpg`, `.pdf`, `.docx`) | **DANGEROUS** (+3 pts) |
| **e) Risky keywords** | Scans text content for words like `keylogger`, `ransom`, `delete`, `format`, `spread`, `password` | **SUSPICIOUS** (+1 pt) |

### Verdict Rule:
- **0 points:** `SAFE` (Green)
- **1–2 points:** `SUSPICIOUS` (Amber)
- **3+ points OR Known Bad Hash OR Magic Byte Mismatch:** `DANGEROUS` (Red)

---

## 🧪 Testing the 5 Test Cases

Ready-to-use test files are provided in the `test_files/` folder:

| Test Case | File | Expected Verdict | Why It Triggers |
|---|---|---|---|
| **1. Sample Threat** | Click **"Try a sample file"** button | **DANGEROUS** (Red) | Known bad hash + double extension `.pdf.exe` + keywords. |
| **2. Double Extension** | `test_files/notes.pdf.exe` | **DANGEROUS** / **SUSPICIOUS** | Deceptive double extension (`.pdf.exe`) + risky `.exe` format. |
| **3. Keyword Test** | `test_files/keylogger_test.txt` | **SUSPICIOUS** (Amber) | Contains sensitive keywords (`keylogger`, `password`). |
| **4. Normal File** | `test_files/normal_notes.txt` | **SAFE** (Green) | Clean text, safe `.txt` extension, no bad hash. |
| **5. Renamed Executable** | `test_files/fake_picture.jpg` | **DANGEROUS** (Red) | Magic number check: Starts with `MZ` program header despite `.jpg` extension! |

---

## 📁 Project File Structure
```
CNS/
├── index.html        # Two-tab web application (File Checker + About Project)
├── style.css         # Clean white theme, navy headings, rounded cards (Projector friendly)
├── app.js            # Under 250 lines of clean vanilla JavaScript (5 checks + quarantine)
├── test_files/       # Ready-to-use sample test files
│   ├── notes.pdf.exe
│   ├── keylogger_test.txt
│   ├── normal_notes.txt
│   └── fake_picture.jpg
└── README.md         # Documentation, test guide, and viva walkthrough
```
