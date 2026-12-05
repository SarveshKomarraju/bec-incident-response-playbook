"""
BEC Triage Simulator: triage logic
Author: Sarvesh Komarraju

Runs the triage steps from Sections 3.2 and 3.3 of the Harbor & Pine
incident response playbook against sample Microsoft 365 log data.

Each scenario folder has three files:
  report.json   what the employee reported (department, password_entered, home_location)
  signins.json  simplified Entra ID sign-in log entries
  audit.json    simplified Microsoft 365 audit log entries

Run `python test_triage.py` to check the logic. The web page calls triage() and displays the result.
"""
import json
import math
from datetime import datetime

HIGH_RISK_DEPARTMENTS = {"Finance", "HR", "Leadership"}
MAX_TRAVEL_KMH = 800          # faster than this between two sign-ins = impossible travel
PAYMENT_WORDS = ["bank", "wire", "payment", "invoice", "remittance", "routing"]


# ---------- helpers (already done) ----------

def load_scenario(folder):
    """Load report.json, signins.json and audit.json from a scenario folder."""
    def read(name):
        with open(f"{folder}/{name}.json") as f:
            return json.load(f)
    return read("report"), read("signins"), read("audit")


def parse_time(stamp):
    """Turn '2026-12-07T08:31:12Z' into a datetime."""
    return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")


def distance_km(lat1, lon1, lat2, lon2):
    """Straight-line distance between two points on Earth, in km."""
    r = 6371
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


# ---------- Section 3.2 triage questions ----------

def password_entered(report):
    """Q1: Did the employee enter their password?  Return True or False.
    The answer is in report["password_entered"]."""
    return report["password_entered"] is True


def unrecognized_signins(report, signins):
    """Q2: Return a list of sign-ins where:
      - status is "Success" (a failed sign-in means the attacker did NOT get in), and
      - location -> countryOrRegion is not the employee's home country
        (report["home_location"]["country"])."""
    home_country = report["home_location"]["country"]
    found = []
    for signin in signins:
        succeeded = signin["status"] == "Success"
        country = signin["location"]["countryOrRegion"]
        if succeeded and country != home_country:
            found.append(signin)
    return found


def impossible_travel(signins):
    """Q2 (bonus check): Return a list of (earlier, later) sign-in pairs where
    the speed needed to travel between them is above MAX_TRAVEL_KMH.
    Hint: sort by createdDateTime, compare each sign-in with the next one,
    use distance_km() and the time difference in hours.
    Watch out: two sign-ins can have the same time (difference of 0 hours).
    Dividing by 0 crashes, so decide what that case should mean."""
    # Put the sign-ins in time order, oldest first
    in_order = sorted(signins, key=lambda s: parse_time(s["createdDateTime"]))

    found = []
    # Compare each sign-in with the one right after it
    for i in range(len(in_order) - 1):
        earlier = in_order[i]
        later = in_order[i + 1]

        km = distance_km(earlier["location"]["lat"], earlier["location"]["lon"],
                         later["location"]["lat"], later["location"]["lon"])
        seconds = (parse_time(later["createdDateTime"]) -
                   parse_time(earlier["createdDateTime"])).total_seconds()
        hours = seconds / 3600

        if km == 0:
            continue                        # same place: nothing to check
        if hours == 0 or km / hours > MAX_TRAVEL_KMH:
            # Two places at the same moment, or faster than a plane
            found.append((earlier, later))
    return found


def suspicious_payment_emails(audit):
    """Q3: Return a list of audit entries where Operation == "Send" and the
    Subject contains any word in PAYMENT_WORDS (ignore upper/lower case)."""
    found = []
    for entry in audit:
        if entry["Operation"] != "Send":
            continue                        # only emails that were actually sent
        subject = entry["Parameters"].get("Subject", "").lower()
        if any(word in subject for word in PAYMENT_WORDS):
            found.append(entry)
    return found


def changed_settings(audit):
    """Q4: Return a list of audit entries that change settings an attacker
    uses to stay hidden or keep access:
      - "New-InboxRule" or "Set-InboxRule" whose Parameters include
        ForwardTo, RedirectTo, DeleteMessage, or MoveToFolder
      - "Set-Mailbox" with ForwardingSmtpAddress
      - "User registered security info"   (new MFA method)
      - "Consent to application"          (app given mailbox access)"""
    risky_rule_settings = ["ForwardTo", "RedirectTo", "DeleteMessage", "MoveToFolder"]
    found = []
    for entry in audit:
        operation = entry["Operation"]
        params = entry.get("Parameters", {})

        if operation in ("New-InboxRule", "Set-InboxRule"):
            # Only rules that forward, hide, or delete mail are suspicious
            if any(setting in params for setting in risky_rule_settings):
                found.append(entry)
        elif operation == "Set-Mailbox":
            if "ForwardingSmtpAddress" in params:
                found.append(entry)
        elif operation in ("User registered security info", "Consent to application"):
            found.append(entry)
    return found


def high_risk_account(report):
    """Q5: Is it a Finance, HR, or Leadership account?  Return True or False.
    Use report["department"] and HIGH_RISK_DEPARTMENTS."""
    return report["department"] in HIGH_RISK_DEPARTMENTS


# ---------- Section 3.3 severity ----------

def assign_severity(answers):
    """Use the answers to pick Low, Medium, High, or Critical, following the
    table in Section 3.3:
      Low      - no password entered, and nothing below applies
      Medium   - password entered, but no sign of the attacker inside
      High     - attacker is inside (unrecognized sign-in or impossible travel)
                 OR settings were changed
      Critical - payment emails were sent
                 OR a high-risk account is compromised (password entered or attacker inside)
    If more than one level matches, the incident gets the HIGHEST one.
    `answers` is the dict built in triage(). Lists count as "yes" when they
    are not empty. Return exactly one of: "Low", "Medium", "High", "Critical"."""
    # Empty list = False, list with something in it = True
    password = bool(answers["password_entered"])
    attacker_inside = bool(answers["unrecognized_signins"] or answers["impossible_travel"])
    settings_changed = bool(answers["changed_settings"])
    payment_emails = bool(answers["payment_emails"])
    high_risk = bool(answers["high_risk_account"])

    # Check from the most serious level down, so the highest match wins
    if payment_emails or (high_risk and (password or attacker_inside)):
        return "Critical"
    if attacker_inside or settings_changed:
        return "High"
    if password:
        return "Medium"
    return "Low"


# ---------- puts it all together (already done) ----------

def triage(report, signins, audit):
    answers = {
        "password_entered": password_entered(report),
        "unrecognized_signins": unrecognized_signins(report, signins),
        "impossible_travel": impossible_travel(signins),
        "payment_emails": suspicious_payment_emails(audit),
        "changed_settings": changed_settings(audit),
        "high_risk_account": high_risk_account(report),
    }
    answers["severity"] = assign_severity(answers)
    return answers


if __name__ == "__main__":
    import os
    import sys
    here = os.path.dirname(os.path.abspath(__file__))
    folder = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "scenarios", "C_high_attacker_inside")
    result = triage(*load_scenario(folder))
    print(json.dumps(result, indent=2, default=str))
