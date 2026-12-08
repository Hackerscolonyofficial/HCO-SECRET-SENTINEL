<div align="center">

# 🛡️ HCO SECRET SENTINEL

### 🔎 Passive Secret Scanner • Termux • Linux

**Developed by Azhar — HCO Team**

[![Version](https://img.shields.io/badge/Version-2.0.0-brightgreen?style=for-the-badge)](#)
[![Platform](https://img.shields.io/badge/Platform-Termux%20%7C%20Linux-blue?style=for-the-badge)](#)
[![Python](https://img.shields.io/badge/Python-3.9%2B-yellow?style=for-the-badge)](#)

[▶️ HCO YouTube Channel](https://youtube.com/@hackers_colony_tech?si=gR59rqMsvY_X0v3s)
&nbsp; • &nbsp;
[💬 WhatsApp Support Group](https://chat.whatsapp.com/CQKitDdBC8A3W1UgfwaZ3P?s=cl&p=a&iam=2)

</div>

---

## ⚡ About the Tool

**HCO SECRET SENTINEL** is a passive, pattern-based scanner that helps identify text resembling exposed secrets in local projects, public Git repositories, and a limited number of publicly reachable website pages.

> 🟢 It detects patterns only. It does **not** verify, use, or exploit credentials.

## ✨ Features

- 📁 Scan local project folders.
- 🌐 Clone and scan public GitHub, GitLab, and Bitbucket repositories.
- 🔗 Scan a limited number of public pages on the same website host.
- 🧩 Detect common API-key, token, password-assignment, private-key-header, and database-URL patterns.
- 🎭 Mask matched values in the output.
- 📄 Generate **HTML** and **JSON** reports.
- 🕘 Optional Git-history scan with `--history`.
- 📦 No third-party Python packages required.

## 📋 Requirements

- Python **3.9 or newer**
- Git (needed for repository cloning)
- Internet connection (for remote repositories and websites)

---

# 📱 Installation on Termux

### Step 1 — Update packages

```bash
pkg update -y
```

### Step 2 — Install Python and Git

```bash
pkg install python git -y
```

### Step 3 — Clone the project

```bash
git clone https://github.com/Hackerscolonyofficial/HCO-SECRET-SENTINEL.git
```

### Step 4 — Open the project folder

```bash
cd HCO-SECRET-SENTINEL
```

### Step 5 — Start the tool

```bash
python main.py
```

---

# 🐧 Installation on Linux (Ubuntu / Debian / Kali)

### Step 1 — Update package lists

```bash
sudo apt update
```

### Step 2 — Install Python and Git

```bash
sudo apt install -y python3 git
```

### Step 3 — Clone the project

```bash
git clone https://github.com/Hackerscolonyofficial/HCO-SECRET-SENTINEL.git
```

### Step 4 — Open the project folder

```bash
cd HCO-SECRET-SENTINEL
```

### Step 5 — Start the tool

```bash
python3 main.py
```

---

# 🚀 How to Use

### 1. Start interactive mode

**Termux:**
```bash
python main.py
```

**Linux:**
```bash
python3 main.py
```

### 2. Scan a local project folder

```bash
python main.py /path/to/project
```

### 3. Scan a public GitHub repository

```bash
python main.py https://github.com/OWNER/REPOSITORY
```

### 4. Scan a public website

```bash
python main.py https://example.com
```

### 5. Include added lines from Git history

```bash
python main.py https://github.com/OWNER/REPOSITORY --history
```

### 6. Skip the YouTube countdown

```bash
python main.py --no-promo /path/to/project
```

> 💡 On Linux, use `python3` instead of `python` if your system does not provide the `python` command.

## 📂 Report Location

After a scan, reports are saved in:

```text
hco-reports/
```

Generated report files:

- `report.html` — open this in a browser.
- `report.json` — structured scan results.

## ⚠️ Important Notes & Limitations

- Website scanning is passive and limited to **15 same-host pages per run**.
- Only publicly reachable HTTP(S) text responses are inspected.
- Login-protected pages, form submissions, unrelated external domains, and content that is only rendered in a browser may not be scanned.
- Public repository cloning requires Git and access to that repository. Private-repository authentication is not configured by this tool.
- Findings may include false positives. A match does not prove that a credential is valid, active, or exploitable.
- The tool does not log in, brute-force, exploit targets, validate credentials, or execute downloaded code.

## 🛡️ Responsible Use

Use this tool only on projects, repositories, and websites that you own or have explicit permission to assess. Respect applicable laws and the target owner's rules.

---

## 📞 Support & Contact

**Have any questions, issues, or queries? Reach out to us:**

- 📺 **YouTube:** [HCO YouTube Channel](https://youtube.com/@hackers_colony_tech?si=gR59rqMsvY_X0v3s)
- 💬 **WhatsApp Group:** [Join HCO Support Group](https://chat.whatsapp.com/CQKitDdBC8A3W1UgfwaZ3P?s=cl&p=a&iam=2)

---

<div align="center">

### 💚 HCO TEAM

**Made with dedication by Azhar — HCO Team**

*Learn • Build • Secure*

</div>
