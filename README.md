
# HCO SECRET SENTINEL

**By Azhar — HCO Team**

A passive secret-pattern scanner for Termux and Linux.

## Features
- Local project scanning
- GitHub, GitLab and Bitbucket repository scanning
- Public website scanning
- API key and token pattern detection
- Password-like assignment detection
- Masked findings
- JSON and HTML reports

## Installation

```bash
pkg update -y
pkg install python git -y
git clone https://github.com/Hackerscolonyofficial/HCO-SECRET-SENTINEL.git
cd HCO-SECRET-SENTINEL
```

## Run

```bash
python main.py
```

## Scan a GitHub repository

```bash
python main.py https://github.com/OWNER/REPOSITORY
```

## Scan a public website

```bash
python main.py https://example.com
```

## Scan a local folder

```bash
python main.py /path/to/project
```

## Scan Git history

```bash
python main.py https://github.com/OWNER/REPOSITORY --history
```

## Reports

Reports are saved in `hco-reports/`.

- report.json
- report.html

## Disclaimer

Use only on projects and websites you own or have explicit permission to assess.

This tool performs passive pattern matching. It does not exploit websites or verify whether detected credentials are active.

## Credits

Azhar — HCO Team
