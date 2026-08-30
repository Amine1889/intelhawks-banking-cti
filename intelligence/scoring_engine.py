import logging
from dataclasses import dataclass

logger = logging.getLogger(__name__)

ASSET_WEIGHTS = {
    "domain_controller": 100,
    "swift_gateway":     100,
    "core_banking":       95,
    "payment_server":     95,
    "database":           85,
    "authentication":     85,
    "web_server":         70,
    "mail_server":        65,
    "workstation":        40,
    "unknown":            50,
}

TACTIC_WEIGHTS = {
    "exfiltration":           95,
    "impact":                 90,
    "command-and-control":    85,
    "lateral-movement":       80,
    "persistence":            75,
    "privilege-escalation":   75,
    "credential-access":      70,
    "execution":              65,
    "initial-access":         60,
    "defense-evasion":        55,
    "collection":             50,
    "discovery":              40,
    "reconnaissance":         35,
}

@dataclass
class ScoringResult:
    final_score:  float
    severity:     str
    trigger_soar: bool
    components:   dict
    explanation:  str

def compute_score(
    rule_level:         int   = 0,
    ioc_reputation:     float = 0.0,
    asset_type:         str   = "unknown",
    mitre_tactics:      list  = None,
    is_tor_exit:        bool  = False,
    is_banking_malware: bool  = False,
    repeated_offender:  bool  = False,
    off_hours:          bool  = False,
    alert_count:        int   = 1,
    misp_matched:       bool  = False,
) -> ScoringResult:
    """
    Unified scoring engine.
    Rule-based weights + ML IOC reputation component.

    Weights:
      Wazuh severity     0.25
      IOC reputation     0.30  (Random Forest ML model)
      Asset criticality  0.20
      MITRE tactic       0.15
      Context signals    0.10
    """
    if mitre_tactics is None:
        mitre_tactics = []

    severity_score = round((min(rule_level, 15) / 15) * 100, 1)
    ioc_score      = round(min(float(ioc_reputation), 100), 1)
    asset_score    = float(ASSET_WEIGHTS.get(
        asset_type.lower().replace(" ", "_"), 50
    ))
    tactic_score   = float(max(
        (TACTIC_WEIGHTS.get(t.lower().replace("_", "-"), 30)
         for t in mitre_tactics),
        default=30
    ))

    context_bonus   = 0
    context_signals = []
    if is_tor_exit:
        context_bonus += 15
        context_signals.append("Tor exit node (+15)")
    if is_banking_malware:
        context_bonus += 20
        context_signals.append("Banking malware (+20)")
    if misp_matched:
        context_bonus += 15
        context_signals.append("MISP IOC match (+15)")
    if repeated_offender:
        context_bonus += 10
        context_signals.append("Repeated offender (+10)")
    if off_hours:
        context_bonus += 10
        context_signals.append("Off-hours activity (+10)")
    if alert_count > 20:
        context_bonus += 10
        context_signals.append(f"High frequency {alert_count} (+10)")
    context_score = float(min(context_bonus, 40))

    final_score = round(
        severity_score * 0.25 +
        ioc_score      * 0.30 +
        asset_score    * 0.20 +
        tactic_score   * 0.15 +
        context_score  * 0.10,
        1
    )
    final_score = min(final_score, 100.0)

    if   final_score >= 75: severity = "CRITICAL"
    elif final_score >= 50: severity = "HIGH"
    elif final_score >= 25: severity = "MEDIUM"
    else:                   severity = "LOW"

    explanation = (
        f"Score {final_score}/100 ({severity}): "
        f"Wazuh level {rule_level}→{severity_score}pts, "
        f"IOC reputation {ioc_score}pts, "
        f"asset {asset_score}pts, "
        f"tactic {tactic_score}pts"
        + (f", context: {'; '.join(context_signals)}"
           if context_signals else "")
    )

    return ScoringResult(
        final_score  = final_score,
        severity     = severity,
        trigger_soar = final_score >= 75,
        components   = {
            "wazuh_severity":    severity_score,
            "ioc_reputation":    ioc_score,
            "asset_criticality": asset_score,
            "mitre_tactic":      tactic_score,
            "context_bonus":     context_score,
        },
        explanation  = explanation,
    )
