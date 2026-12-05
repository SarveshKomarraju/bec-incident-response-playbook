"""Run: python test_triage.py

Part 1 checks each triage question (Section 3.2) for all 4 scenarios,
so you can see exactly which function is wrong.
Part 2 checks the final severity level (Section 3.3).
Part 3 checks tricky cases real logs have but the 4 scenarios don't.
"""
import os
import traceback

import triage as t

# Run from any folder: always look for scenarios next to this file
HERE = os.path.dirname(os.path.abspath(__file__))

# What each scenario should produce.
# Lists are checked by how many entries they return.
EXPECTED = {
    "A_low_clicked_no_password": {
        "password_entered": False, "unrecognized_signins": 0, "impossible_travel": 0,
        "payment_emails": 0, "changed_settings": 0, "high_risk_account": False,
        "severity": "Low",
    },
    "B_medium_password_entered": {
        "password_entered": True, "unrecognized_signins": 0, "impossible_travel": 0,
        "payment_emails": 0, "changed_settings": 0, "high_risk_account": False,
        "severity": "Medium",
    },
    "C_high_attacker_inside": {
        "password_entered": True, "unrecognized_signins": 2, "impossible_travel": 1,
        "payment_emails": 0, "changed_settings": 1, "high_risk_account": False,
        "severity": "High",
    },
    "D_critical_finance_payment": {
        "password_entered": True, "unrecognized_signins": 2, "impossible_travel": 1,
        "payment_emails": 1, "changed_settings": 3, "high_risk_account": True,
        "severity": "Critical",
    },
}

QUESTIONS = ["password_entered", "unrecognized_signins", "impossible_travel",
             "payment_emails", "changed_settings", "high_risk_account"]

passed = 0
total = 0


def check(label, got, want):
    """Print PASS/FAIL for one check and count it."""
    global passed, total
    total += 1
    if isinstance(want, int) and not isinstance(want, bool):
        got_shown = len(got) if isinstance(got, (list, tuple)) else got
        ok = got_shown == want
        detail = f"expected {want} entries, got {got_shown}"
    else:
        ok = got == want
        detail = f"expected {want}, got {got}"
    if ok:
        passed += 1
        print(f"  PASS  {label}")
    else:
        print(f"  FAIL  {label}  ({detail})")


def run(label, func):
    """Run a check; turn crashes into a readable message instead of stopping."""
    global total
    try:
        func()
    except NotImplementedError:
        total += 1
        print(f"  TODO  {label}  (function not written yet)")
    except Exception as e:
        total += 1
        where = traceback.extract_tb(e.__traceback__)[-1]
        print(f"  ERROR {label}  {type(e).__name__}: {e}  (triage.py line {where.lineno})")


# ---------- Part 1 and 2: the four scenarios ----------

for name, want in EXPECTED.items():
    print(f"\nScenario {name}")
    report, signins, audit = t.load_scenario(os.path.join(HERE, "scenarios", name))

    run("Q1 password entered",
        lambda: check("Q1 password entered", t.password_entered(report), want["password_entered"]))
    run("Q2 unrecognized sign-ins",
        lambda: check("Q2 unrecognized sign-ins", t.unrecognized_signins(report, signins), want["unrecognized_signins"]))
    run("Q2 impossible travel",
        lambda: check("Q2 impossible travel", t.impossible_travel(signins), want["impossible_travel"]))
    run("Q3 payment emails",
        lambda: check("Q3 payment emails", t.suspicious_payment_emails(audit), want["payment_emails"]))
    run("Q4 changed settings",
        lambda: check("Q4 changed settings", t.changed_settings(audit), want["changed_settings"]))
    run("Q5 high-risk account",
        lambda: check("Q5 high-risk account", t.high_risk_account(report), want["high_risk_account"]))
    run("Severity",
        lambda: check("Severity", t.triage(report, signins, audit)["severity"], want["severity"]))


# ---------- Part 3: tricky cases ----------

def signin(time, country, lat, lon, status="Success"):
    return {"createdDateTime": time, "status": status,
            "location": {"countryOrRegion": country, "lat": lat, "lon": lon}}

HOME = {"home_location": {"country": "US"}}
CARY = (35.79, -78.78)
LONDON = (51.51, -0.13)

print("\nTricky cases")

run("Failed sign-in from abroad is ignored", lambda: check(
    "Failed sign-in from abroad is ignored",
    t.unrecognized_signins(HOME, [signin("2026-12-07T08:00:00Z", "GB", *LONDON, status="Failure")]), 0))

run("Sign-ins out of order still get compared correctly", lambda: check(
    "Sign-ins out of order still get compared correctly",
    t.impossible_travel([signin("2026-12-07T08:20:00Z", "GB", *LONDON),
                         signin("2026-12-07T08:00:00Z", "US", *CARY)]), 1))

run("Two places at the exact same second (no crash)", lambda: check(
    "Two places at the exact same second (no crash)",
    t.impossible_travel([signin("2026-12-07T08:00:00Z", "US", *CARY),
                         signin("2026-12-07T08:00:00Z", "GB", *LONDON)]), 1))

run("Normal travel is not flagged", lambda: check(
    "Normal travel is not flagged",
    t.impossible_travel([signin("2026-12-07T08:00:00Z", "US", *CARY),
                         signin("2026-12-07T20:00:00Z", "GB", *LONDON)]), 0))

run("Subject in CAPITALS still counts", lambda: check(
    "Subject in CAPITALS still counts",
    t.suspicious_payment_emails([{"Operation": "Send", "Parameters": {"Subject": "URGENT WIRE TODAY"}}]), 1))

run("Inbox rule mentioning 'payment' is not a sent email", lambda: check(
    "Inbox rule mentioning 'payment' is not a sent email",
    t.suspicious_payment_emails([{"Operation": "New-InboxRule",
                                  "Parameters": {"SubjectContainsWords": "payment"}}]), 0))

run("Harmless inbox rule (mark as read only) is not flagged", lambda: check(
    "Harmless inbox rule (mark as read only) is not flagged",
    t.changed_settings([{"Operation": "New-InboxRule", "Parameters": {"MarkAsRead": True}}]), 0))


# ---------- summary ----------

print(f"\n{passed} of {total} checks passed.")
if passed == total:
    print("All done! Run `python -m http.server` and open http://localhost:8000 to see it in the web simulator.")
