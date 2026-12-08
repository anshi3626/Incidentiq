"""Investigation providers.

A provider turns an evidence pack into a raw report dict. The engine validates
that dict, so a provider cannot bypass the schema or the evidence checks.
"""

from __future__ import annotations

from typing import Protocol

from app.ai.evidence import EvidencePack

RULE_CLASSIFICATION = {
    "brute_force_burst": "Credential attack (possible brute force)",
    "privilege_change_burst": "Privilege escalation (possible)",
    "malware_then_process": "Possible malware execution",
}

# Only rules with a clear ATT&CK mapping are listed. Others are described without a technique ID.
RULE_TECHNIQUES = {
    "brute_force_burst": ("T1110", "Brute Force"),
    "privilege_change_burst": ("T1098", "Account Manipulation"),
}


class InvestigationProvider(Protocol):
    name: str

    def generate(self, pack: EvidencePack) -> dict: ...


class DemoProvider:
    """Offline and deterministic. It restates rule output and never invents evidence."""

    name = "demo"

    def generate(self, pack: EvidencePack) -> dict:
        if not pack.hypotheses:
            return {
                "executive_summary": f"{pack.total_events} events reviewed. No rule-based suspicious pattern was found.",
                "classification": "No suspicious pattern detected by rules",
                "severity": "LOW",
                "root_cause_hypothesis": "Not determined. No rule-based pattern found; analyst review is required.",
                "impact": "No impact identified from the supplied logs.",
                "containment": [],
                "remediation": ["Analyst to review the timeline and gap report manually."],
                "lessons_learned": [],
                "limitations": ["Only a few rule-based patterns are checked."],
            }

        rules = list(dict.fromkeys(h.rule for h in pack.hypotheses))
        primary = rules[0]

        steps = [
            {"description": h.description, "event_ids": [h.event_id], "status": "HYPOTHESIS"}
            for h in pack.hypotheses
            if h.event_id
        ]

        techniques = []
        for rule in rules:
            if rule in RULE_TECHNIQUES:
                technique_id, name = RULE_TECHNIQUES[rule]
                ids = [h.event_id for h in pack.hypotheses if h.rule == rule and h.event_id]
                if ids:
                    techniques.append({"technique_id": technique_id, "name": name, "evidence_event_ids": ids})

        causes = "; ".join(RULE_CLASSIFICATION.get(rule, rule) for rule in rules)
        return {
            "executive_summary": (
                f"{pack.total_events} events reviewed. {len(pack.hypotheses)} rule-based pattern(s) found "
                f"across {len(rules)} rule type(s). {len(pack.verified_iocs)} verified IOC(s) linked to events."
            ),
            "classification": RULE_CLASSIFICATION.get(primary, "Suspicious activity"),
            "severity": "HIGH" if len(rules) >= 2 else "MEDIUM",
            "root_cause_hypothesis": (
                f"Not confirmed. Rule-based patterns suggest: {causes}. "
                "Log evidence alone cannot confirm the root cause."
            ),
            "impact": "Impact cannot be measured from the supplied logs. Accounts and hosts named in the hypotheses may be affected.",
            "attack_progression": steps,
            "mitre_techniques": techniques,
            "containment": [
                "Verify the flagged accounts and hosts with their owners before acting.",
                "Block verified malicious IOCs at the perimeter only after an analyst confirms them.",
            ],
            "remediation": [
                "Enforce account lockout and MFA for the affected accounts.",
                "Review every privilege change and revert any that were not authorised.",
            ],
            "lessons_learned": ["Rule-based hypotheses need analyst validation before they become findings."],
            "limitations": [
                "Demo provider uses fixed rules only and has no contextual reasoning.",
                "The timeline may be incomplete. Gaps are listed separately.",
            ],
        }