"""
Unified IOC Feature Vector
==========================
Single dataclass covering IPs, URLs, and file hashes.
Unused fields default to 0.0 — XGBoost handles the sparsity naturally.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import numpy as np


@dataclass
class UnifiedIOCFeatures:
    # ------------------------------------------------------------------
    # IOC type one-hot (set exactly one)
    # ------------------------------------------------------------------
    ioc_type_ip:   float = 0.0
    ioc_type_url:  float = 0.0
    ioc_type_hash: float = 0.0

    # ------------------------------------------------------------------
    # Shared — VirusTotal works for all IOC types
    # ------------------------------------------------------------------
    vt_malicious_count:   float = 0.0
    vt_detection_ratio:   float = 0.0
    otx_pulse_count:      float = 0.0
    otx_malware_families: float = 0.0

    # ------------------------------------------------------------------
    # IP features
    # ------------------------------------------------------------------
    abuseipdb_confidence:             float = 0.0
    abuseipdb_report_count:           float = 0.0
    abuseipdb_days_since_last_report: float = 365.0
    greynoise_classification:         float = 0.0   # 0=benign 1=suspicious 2=malicious
    greynoise_riot:                   float = 0.0   # 1 = known-benign service
    is_tor_exit_node:                 float = 0.0
    is_known_vpn:                     float = 0.0
    is_datacenter_ip:                 float = 0.0
    asn_abuse_rate:                   float = 0.0
    country_threat_index:             float = 0.0
    blocklist_de_found:               float = 0.0
    cinsscore_found:                  float = 0.0
    report_velocity:                  float = 0.0   # computed: reports / days

    # ------------------------------------------------------------------
    # URL features
    # ------------------------------------------------------------------
    url_has_ip_in_host:      float = 0.0
    url_path_depth:          float = 0.0
    url_suspicious_keywords: float = 0.0
    url_is_https:            float = 0.0
    url_domain_length:       float = 0.0
    url_tld_risk:            float = 0.0
    urlhaus_found:           float = 0.0
    urlhaus_threat_type:     float = 0.0   # 0=unknown 1=phishing 2=malware

    # ------------------------------------------------------------------
    # Hash features
    # ------------------------------------------------------------------
    file_type_risk:          float = 0.0
    malwarebazaar_found:     float = 0.0
    malwarebazaar_tag_count: float = 0.0
    is_banking_malware:      float = 0.0
    vt_first_seen_days_ago:  float = 0.0

    # ------------------------------------------------------------------
    # Interaction features (computed — not from any single API)
    # ------------------------------------------------------------------
    tor_and_high_abuse:      float = 0.0
    unknown_to_abuse_but_vt: float = 0.0
    multi_feed_confirmed:    float = 0.0
    young_url_high_vt:       float = 0.0

    # ------------------------------------------------------------------

    def compute_interactions(self) -> None:
        self.tor_and_high_abuse = float(
            self.is_tor_exit_node == 1 and self.abuseipdb_confidence > 50
        )
        self.unknown_to_abuse_but_vt = float(
            self.abuseipdb_confidence == 0
            and (self.vt_malicious_count > 3 or self.otx_pulse_count > 2)
        )
        self.multi_feed_confirmed = float(sum([
            self.abuseipdb_confidence > 50,
            self.greynoise_classification == 2,
            self.vt_malicious_count > 3,
            self.urlhaus_found == 1,
            self.malwarebazaar_found == 1,
            self.blocklist_de_found == 1,
        ]) >= 3)
        self.young_url_high_vt = float(
            self.url_domain_length > 0 and self.vt_malicious_count > 3
        )
        if self.abuseipdb_days_since_last_report > 0:
            self.report_velocity = (
                self.abuseipdb_report_count
                / self.abuseipdb_days_since_last_report
            )

    def to_array(self) -> np.ndarray:
        return np.array([
            self.ioc_type_ip, self.ioc_type_url, self.ioc_type_hash,
            self.vt_malicious_count, self.vt_detection_ratio,
            self.otx_pulse_count, self.otx_malware_families,
            self.abuseipdb_confidence, self.abuseipdb_report_count,
            self.abuseipdb_days_since_last_report,
            self.greynoise_classification, self.greynoise_riot,
            self.is_tor_exit_node, self.is_known_vpn,
            self.is_datacenter_ip, self.asn_abuse_rate,
            self.country_threat_index, self.blocklist_de_found,
            self.cinsscore_found, self.report_velocity,
            self.url_has_ip_in_host, self.url_path_depth,
            self.url_suspicious_keywords, self.url_is_https,
            self.url_domain_length, self.url_tld_risk,
            self.urlhaus_found, self.urlhaus_threat_type,
            self.file_type_risk, self.malwarebazaar_found,
            self.malwarebazaar_tag_count, self.is_banking_malware,
            self.vt_first_seen_days_ago,
            self.tor_and_high_abuse, self.unknown_to_abuse_but_vt,
            self.multi_feed_confirmed, self.young_url_high_vt,
        ], dtype=float)

    @classmethod
    def feature_names(cls) -> list[str]:
        return [
            "ioc_type_ip", "ioc_type_url", "ioc_type_hash",
            "vt_malicious_count", "vt_detection_ratio",
            "otx_pulse_count", "otx_malware_families",
            "abuseipdb_confidence", "abuseipdb_report_count",
            "abuseipdb_days_since_last_report",
            "greynoise_classification", "greynoise_riot",
            "is_tor_exit_node", "is_known_vpn",
            "is_datacenter_ip", "asn_abuse_rate",
            "country_threat_index", "blocklist_de_found",
            "cinsscore_found", "report_velocity",
            "url_has_ip_in_host", "url_path_depth",
            "url_suspicious_keywords", "url_is_https",
            "url_domain_length", "url_tld_risk",
            "urlhaus_found", "urlhaus_threat_type",
            "file_type_risk", "malwarebazaar_found",
            "malwarebazaar_tag_count", "is_banking_malware",
            "vt_first_seen_days_ago",
            "tor_and_high_abuse", "unknown_to_abuse_but_vt",
            "multi_feed_confirmed", "young_url_high_vt",
        ]
