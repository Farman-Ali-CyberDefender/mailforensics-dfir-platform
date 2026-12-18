# MailForensics – DFIR Email Analysis Platform

An open-source **Digital Forensics and Incident Response (DFIR)** web platform built with **Streamlit** for deep forensic analysis of `.eml` email files. It helps security analysts, SOC teams, and researchers extract headers, verify authentication mechanisms (**SPF, DKIM, DMARC**), trace IP routing hops, inspect URLs and attachments, detect phishing anomalies, calculate risk scores, and export forensic reports.

**Institution:** Mehran University of Engineering and Technology (MUET), Jamshoro  
**Submitted To:** Engr. Saqib Hussain

---

## Team Members

| Name | Roll Number |
| :--- | :--- |
| Bilawal Ali | `22BSCYS002` |
| Farman Ali | `22BSCYS017` |
| Abdul Raqeeb | `22BSCYS050` |

**Original Repository Reference:** https://github.com/Bila-Ali/MailForensics-DFIR-Email-Analysis-Platform

---

## Objectives

- Develop a forensic tool for analyzing `.eml` email files
- Detect phishing and malicious email indicators
- Extract and analyze email headers and routing paths
- Identify suspicious URLs and attachments
- Generate threat intelligence reports (JSON / CSV) for investigation

---

## Key Features

- **Email Header Analysis:** Extracts `From`, `To`, `Subject`, `Date`, `Message-ID`, `Reply-To`, `Return-Path`, `Delivered-To`, and parses `Received` routing headers.
- **Authentication Verification:** Evaluates `SPF`, `DKIM`, and `DMARC` headers with clear pass/fail results.
- **IP Hop Tracing:** Extracts IP addresses from routing headers, identifies probable origin and relay servers, and builds a delivery timeline with delays.
- **URL Intelligence:** Extracts URLs from email content, detects insecure `HTTP` links, and flags suspicious or tracking URLs.
- **Attachment Forensics:** Extracts metadata (filename, type, size), computes `MD5` and `SHA-256` hashes, and flags suspicious file types or double extensions.
- **Threat Detection:** Flags `Reply-To` mismatches, `Return-Path` anomalies, potential spoofing/impersonation, homograph attacks, and malformed headers.
- **Risk Scoring (0–100):** Assigns a threat score and classifies severity into **Critical**, **High**, **Medium**, and **Low**.
- **Reporting & Export:** Generates JSON forensic reports and exports IOC data in CSV format.

---

## Technologies Used

- **Language:** Python 3
- **Framework:** Streamlit
- **Libraries:** `email` (standard library), `hashlib`, `email-validator`

---

## Installation & Usage

1. Clone the repository:
   ```bash
   git clone https://github.com/<your-username>/mailforensics-dfir-platform.git
   cd mailforensics-dfir-platform
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Run the application:
   ```bash
   streamlit run app.py
   ```

4. Open your browser at `http://localhost:8501`, upload a `.eml` file, navigate through the analysis tabs, and export reports.

---

## Repository Structure

```text
mailforensics-dfir-platform/
├── README.md
├── .gitignore
├── requirements.txt
├── app.py
├── docs/
│   └── .gitkeep           # Place Project.pdf here
└── outputs/
    └── screenshots/
        └── .gitkeep       # Place dashboard, header, IP, URL, and threat intel screenshots here
```

---

## Limitations & Future Enhancements

- **Current Limitations:** Supports `.eml` files only; no real-time monitoring, external threat intelligence API calls, or attachment sandboxing.
- **Planned Enhancements:** VirusTotal & AbuseIPDB integration, real-time monitoring, ML-based phishing detection, advanced attachment sandboxing, and SIEM integration.
