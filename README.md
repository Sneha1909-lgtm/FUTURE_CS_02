# FUTURE_CS_02 – Phishing Email Detection & Awareness System

## About the Project
This project is developed as part of the Future Interns Cyber Security Internship – Task 2.

The Phishing Email Detection & Awareness System is a Python-based tool that analyzes email sender details, subject lines, message content, and URLs to identify potentially malicious emails.

It classifies emails into three categories:
- Low Risk – Safe
- Medium Risk – Suspicious
- High Risk – Phishing

## Objectives
- Identify suspicious sender domains.
- Detect urgent and misleading email language.
- Analyze suspicious URLs and IP-based links.
- Assign risk scores to emails.
- Improve awareness about phishing attacks.

## Technologies Used
- Python
- Regular Expressions (re)
- URL Parsing (urllib.parse)
- GitHub

## Features
1. Sender domain analysis.
2. Detection of suspicious keywords.
3. URL and IP address inspection.
4. Automated risk scoring.
5. Safe, Suspicious, and Phishing classification.

## Risk Classification

| Score | Risk Level |
|---|---|
| 0–29 | Low Risk |
| 30–59 | Medium Risk |
| 60–100 | High Risk |

## Sample Test Results

| Email Sample | Score | Result |
|---|---:|---|
| Fake Microsoft Security | 85 | High Risk |
| Fake HDFC KYC Alert | 95 | High Risk |
| Fake HR Payroll | 55 | Medium Risk |
| Genuine GitHub Alert | 0 | Low Risk |

## How to Run the Project

1. Install Python 3.
2. Download or clone this repository.
3. Open the project folder in VS Code or a terminal.
4. Run the following command:

```bash
python phishing_detector.py
```

## Awareness and Prevention
- Verify the sender's email address.
- Avoid clicking unknown links.
- Do not share passwords or OTPs through email.
- Be careful with urgent account warnings.
- Report suspicious emails to the appropriate security team.

## Limitations
This project uses rule-based detection. It does not independently verify SPF, DKIM, or DMARC records, scan attachments, or check live domain reputation. Risk scores are heuristic indicators, not probabilities.

## Project Deliverables
- `phishing_detector.py` – Python detection program.
- `Phishing_Awareness_Report.pdf` – Project report.
- `PHISHING DETECTION.png` – Project visual.

## Internship
**Organization:** Future Interns  
**Task:** FUTURE_CS_02 – Phishing Email Detection & Awareness System  
**Author:** Sneha Kumari

## Repository
https://github.com/Sneha1909-lgtm/FUTURE_CS_02
