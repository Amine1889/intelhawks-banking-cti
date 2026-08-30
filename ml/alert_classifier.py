import logging

logger = logging.getLogger(__name__)

_RULES: list[dict] = [
    {
        "keywords": ["brute force", "brute-force", "authentication failed",
                     "invalid login", "multiple failed", "login attempt",
                     "password attempt", "failed password"],
        "category":  "brute_force",
        "tactic":    "credential-access",
        "technique": "T1110",
        "confidence": 0.90,
    },
    {
        "keywords": ["sql injection", "sqli", "union select", "or 1=1"],
        "category":  "sql_injection",
        "tactic":    "initial-access",
        "technique": "T1190",
        "confidence": 0.88,
    },
    {
        "keywords": ["xss", "cross-site scripting", "script injection"],
        "category":  "web_attack",
        "tactic":    "initial-access",
        "technique": "T1189",
        "confidence": 0.85,
    },
    {
        "keywords": ["port scan", "port sweep", "nmap", "scanning",
                     "host discovery"],
        "category":  "reconnaissance",
        "tactic":    "reconnaissance",
        "technique": "T1046",
        "confidence": 0.85,
    },
    {
        "keywords": ["malware", "trojan", "ransomware", "virus", "backdoor",
                     "rootkit", "emotet", "trickbot", "qakbot", "banker"],
        "category":  "malware",
        "tactic":    "execution",
        "technique": "T1204",
        "confidence": 0.92,
    },
    {
        "keywords": ["lateral movement", "pass-the-hash", "pass the hash",
                     "pth", "mimikatz", "credential dump", "lsass"],
        "category":  "lateral_movement",
        "tactic":    "lateral-movement",
        "technique": "T1550",
        "confidence": 0.88,
    },
    {
        "keywords": ["exfiltration", "data transfer", "large upload",
                     "outbound traffic", "dns tunneling", "covert channel"],
        "category":  "data_exfiltration",
        "tactic":    "exfiltration",
        "technique": "T1048",
        "confidence": 0.87,
    },
    {
        "keywords": ["command and control", "c2", "c&c", "beacon",
                     "reverse shell", "remote access", "rat ", "remote shell"],
        "category":  "command_and_control",
        "tactic":    "command-and-control",
        "technique": "T1071",
        "confidence": 0.88,
    },
    {
        "keywords": ["privilege escalation", "sudo", "setuid", "privilege",
                     "elevation", "admin access", "root access"],
        "category":  "privilege_escalation",
        "tactic":    "privilege-escalation",
        "technique": "T1548",
        "confidence": 0.85,
    },
    {
        "keywords": ["persistence", "cron job", "startup", "registry run",
                     "autorun", "scheduled task", "service install"],
        "category":  "persistence",
        "tactic":    "persistence",
        "technique": "T1053",
        "confidence": 0.83,
    },
    {
        "keywords": ["web shell", "webshell", "php shell", "jsp shell"],
        "category":  "web_shell",
        "tactic":    "persistence",
        "technique": "T1505",
        "confidence": 0.90,
    },
    {
        "keywords": ["dos", "denial of service", "flood", "ddos", "syn flood"],
        "category":  "denial_of_service",
        "tactic":    "impact",
        "technique": "T1498",
        "confidence": 0.87,
    },
]

_FALLBACK_RESULT = {
    "category":   "unknown",
    "tactic":     "",
    "technique":  "",
    "confidence": 0.0,
    "all_scores": {},
    "method":     "rule_based",
}


class AlertClassifier:
    """
    Keyword-based alert classifier.
    Maps Wazuh rule descriptions to MITRE tactics and techniques.
    Rule-based intelligent system — no training required.
    """
    MODEL_NAME = "rule_based_keyword_v1"

    def __init__(self):
        self.loaded = False

    def load(self) -> None:
        self.loaded = True
        logger.info("AlertClassifier loaded — %s", self.MODEL_NAME)

    def classify(self, text: str) -> dict:
        if not text:
            return dict(_FALLBACK_RESULT)

        lower = text.lower()
        scores: dict[str, float] = {}
        best: dict | None = None

        for rule in _RULES:
            hit_count = sum(
                1 for kw in rule["keywords"] if kw in lower
            )
            if hit_count:
                score = rule["confidence"] * (
                    hit_count / len(rule["keywords"])
                )
                scores[rule["category"]] = round(score, 3)
                if best is None or score > scores.get(
                    best["category"], 0
                ):
                    best = rule

        if best is None:
            return dict(_FALLBACK_RESULT)

        return {
            "category":   best["category"],
            "tactic":     best["tactic"],
            "technique":  best["technique"],
            "confidence": best["confidence"],
            "all_scores": scores,
            "method":     "rule_based",
        }


alert_classifier = AlertClassifier()