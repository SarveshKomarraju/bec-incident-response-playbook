# BEC Triage Simulator

A small tool that runs the triage steps from my incident response playbook
(Sections 3.2 and 3.3) against sample Microsoft 365 logs and assigns a
severity level: Low, Medium, High, or Critical.

It answers the playbook's five triage questions automatically:

1. Did the employee enter their password?
2. Are there sign-ins from unrecognized locations, or impossible travel between sign-ins?
3. Did the account send payment-related emails?
4. Were settings changed (inbox rules, forwarding, new MFA methods, connected apps)?
5. Is it a Finance, HR, or Leadership account?

All data is fictional. The log files are simplified versions of real
Microsoft 365 sign-in and audit log formats.

## Files

- `triage.py`: the triage logic (my Python code)
- `test_triage.py`: checks every triage question and the final severity for all four scenarios, plus tricky cases
- `index.html` and `style.css`: the web simulator, which runs `triage.py` in the browser using Pyodide
- `scenarios/`: four fictional incidents, each with `report.json`, `signins.json`, and `audit.json`

## Run the tests

    python test_triage.py
    python triage.py scenarios/D_critical_finance_payment

## Open the web simulator

The page loads files with `fetch()`, so it needs a local web server.
Opening `index.html` directly from the folder will not work.

    python -m http.server

Then open http://localhost:8000 in a browser. The first load takes a few
seconds while Python starts up in the page.

## Scenarios

- A: employee clicked a link, no password entered (expected Low)
- B: password entered, no attacker sign-in (expected Medium)
- C: attacker signed in from abroad and created a hidden forwarding rule (expected High)
- D: Finance account, new MFA method, malicious app, mailbox forwarding, fake bank-detail emails (expected Critical)

## About

Part of *Incident Response Playbook: Phishing and Business Email Compromise*
by Sarvesh Komarraju. Harbor & Pine Accounting is a fictional organization.
