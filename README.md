# Incident Response Playbook: Phishing and Business Email Compromise

An incident response playbook for a phishing attack that leads to a compromised
Microsoft 365 email account at a small accounting firm, plus a triage simulator
that runs the playbook's first steps automatically.

Harbor & Pine Accounting is a fictional organization. All data in this
repository is fictional.

## What's here

| Folder | What it is |
|---|---|
| `playbook/` | The full playbook (PDF), covering detection and triage, analysis, containment, eradication and recovery, communication, and lessons from my research |
| `simulator/` | The BEC Triage Simulator: Python triage logic, tests, four sample incidents, and a web page that runs the Python in the browser |

**Try the simulator:** https://sarveshkomarraju.github.io/bec-incident-response-playbook/simulator/

## Background

The playbook builds on my research paper, *The Email That Stole Millions:
Evaluating Whether Targeted Awareness Training Improves Recognition of
Business Email Compromise*, accepted for publication in the Journal of
Student Science. In that study of 103 participants, average scores on
business email compromise scenarios rose from 9.09 to 14.10 out of 20 after
a short awareness guide, but results varied. That finding shaped the
playbook's "safety net" approach: employees should report anything
suspicious, and the response should not depend on every employee spotting
every threat.

## Review

Sections of the playbook were reviewed by cybersecurity professionals, and
their feedback was added in version 1.1. See the Acknowledgments in the PDF.

## Author

Sarvesh Komarraju

## License

- Playbook (`playbook/`): Creative Commons Attribution 4.0 (CC BY 4.0). You may use and adapt it with credit.
- Code (`simulator/`): MIT License.
