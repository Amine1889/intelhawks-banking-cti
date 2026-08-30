import httpx, os, json, hashlib, logging
from datetime import datetime, timezone
from typing import Optional

logger    = logging.getLogger(__name__)
GROQ_URL  = "https://api.groq.com/openai/v1/chat/completions"
GROQ_KEY  = os.getenv("GROQ_API_KEY", "")
GROQ_MODEL = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")


def _build_prompt(incident: dict) -> str:
    misp   = incident.get("misp", {})
    actors = misp.get("threat_actors", [])
    camps  = misp.get("campaigns", [])
    feeds  = incident.get("blacklist_hits", [])
    score  = incident.get("threat_score", 0)
    return f"""You are a senior SOC analyst for a banking sector security operations center in the MENA region.
Analyze this enriched security incident and produce a tiered response for L1/L2/L3 SOC tiers.
Respond ONLY with valid JSON — no other text before or after.

INCIDENT:
- Type: {incident.get('event_type','N/A')}
- Source IP: {incident.get('source_ip','N/A')}
- Country: {incident.get('country','N/A')} ASN: {incident.get('asn','N/A')}
- Target: {incident.get('destination_ip','N/A')}:{incident.get('port','N/A')}
- Threat Score: {score}/100 ({incident.get('severity','N/A')})
- IOC Reputation: {incident.get('ioc_reputation',0)}/100
- MITRE: {', '.join(incident.get('mitre_techniques',[]))}
- Tactics: {', '.join(incident.get('mitre_tactics',[]))}
- Alert count: {incident.get('alert_count',1)}
- Malware family: {incident.get('malware_family','unknown')}
- MISP matched: {misp.get('matched',False)}
- MISP threat actors: {', '.join(actors) if actors else 'none'}
- MISP campaigns: {', '.join(camps) if camps else 'none'}
- Blacklisted by: {', '.join(feeds) if feeds else 'none'}
- Score breakdown: {incident.get('score_explanation','')}

Respond ONLY with this exact JSON structure:
{{
  "summary": "2-3 sentences explaining what happened and why it matters for a bank",
  "immediate_actions": ["[L1] action within 15 min — triage step 1", "[L1] action within 15 min — triage step 2", "[L1] action within 15 min — triage step 3"],
  "short_term_actions": ["[L2] action within 2 hours — investigation step 1", "[L2] action within 2 hours — step 2", "[L2] containment step"],
  "advanced_actions": ["[L3] strategic action — forensic or architectural step 1", "[L3] strategic action — step 2"],
  "analyst_note": "one banking-specific insight about financial data or transaction risk"
}}"""


async def generate_explanation(
    incident:     dict,
    redis_client: object = None,
) -> dict:
    cache_key = (
        "llm:" +
        hashlib.md5(
            str(incident.get("id", "")).encode()
        ).hexdigest()
    )
    if redis_client:
        try:
            cached = await redis_client.get(cache_key)
            if cached:
                return json.loads(cached)
        except Exception:
            pass

    if not GROQ_KEY:
        logger.warning("No GROQ_API_KEY — using fallback")
        return _fallback(incident)

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            r = await client.post(
                GROQ_URL,
                headers={
                    "Authorization": f"Bearer {GROQ_KEY}",
                    "Content-Type":  "application/json",
                },
                json={
                    "model":       GROQ_MODEL,
                    "messages": [
                        {
                            "role":    "user",
                            "content": _build_prompt(incident),
                        }
                    ],
                    "temperature":      0.3,
                    "max_tokens":       500,
                    "response_format":  {"type": "json_object"},
                },
            )

        if r.status_code != 200:
            logger.error("Groq API %s: %s",
                         r.status_code, r.text[:200])
            return _fallback(incident)

        content = (
            r.json()
            ["choices"][0]["message"]["content"]
        )
        result = _parse_json(content) or _fallback(incident)
        result["source"] = "groq_llama3"
        # Ensure all tiers present
        result.setdefault("short_term_actions", [])
        result.setdefault("advanced_actions", [])

        if redis_client:
            try:
                ttl = int(os.getenv("LLM_CACHE_TTL", 3600))
                await redis_client.setex(
                    cache_key, ttl, json.dumps(result)
                )
            except Exception:
                pass

        logger.info("Groq LLM explanation generated for %s",
                    incident.get("id"))
        return result

    except httpx.TimeoutException:
        logger.warning("Groq API timeout — using fallback")
        return _fallback(incident)
    except Exception as e:
        logger.error("LLM error: %s", e)
        return _fallback(incident)


def _parse_json(text: str) -> dict | None:
    try:
        s = text.find("{")
        e = text.rfind("}") + 1
        if s != -1 and e > s:
            return json.loads(text[s:e])
    except Exception:
        pass
    return None


def _fallback(incident: dict) -> dict:
    score    = incident.get("threat_score", 0)
    severity = incident.get("severity", "MEDIUM")
    src_ip   = incident.get("source_ip", "unknown")
    etype    = incident.get("event_type", "activity").replace("_", " ")
    techs    = incident.get("mitre_techniques", [])
    feeds    = incident.get("blacklist_hits", [])
    misp_hit = incident.get("misp", {}).get("matched", False)
    context  = []
    if misp_hit: context.append("matched in MISP internal CTI")
    if feeds:    context.append(f"blacklisted by {', '.join(feeds)}")
    return {
        "summary": (
            f"A {severity.lower()} severity {etype} detected from "
            f"{src_ip} (score {score}/100). "
            + (f"Context: {'; '.join(context)}. " if context else "")
            + ("Immediate attention required."
               if score >= 75 else "Monitor closely.")
        ),
        "immediate_actions": [
            f"[L1] Block source IP {src_ip} at perimeter firewall",
            f"[L1] Verify alert in Wazuh — confirm {etype} is not a false positive",
            f"[L1] Escalate to L2 if asset handles financial data",
        ],
        "short_term_actions": [
            f"[L2] Review all {etype} alerts from {src_ip} in the past 24h",
            f"[L2] Check MITRE coverage: {', '.join(techs[:2]) or 'N/A'}",
            "[L2] Collect network and endpoint logs from affected asset",
        ],
        "advanced_actions": [
            "[L3] Conduct memory forensics if endpoint shows signs of compromise",
            "[L3] Update detection rules and threat intelligence feeds with observed IOCs",
        ],
        "analyst_note": (
            "Verify if targeted asset handles financial transactions "
            "or customer data — escalate if confirmed."
        ),
        "source": "rule_based_fallback",
    }


# ===========================================================================
# Vulnerability intelligence (CTI pipeline — Part 4)
# ===========================================================================

def _build_vuln_prompt(vuln: dict) -> str:
    assets = vuln.get("affected_assets", [])
    actors = vuln.get("threat_actors", [])
    techniques = vuln.get("mitre_techniques", [])
    products = vuln.get("affected_products", [])

    return f"""You are a cybersecurity analyst for a banking SOC in MENA.
Analyze this vulnerability. Be specific, actionable, and banking-aware.

CVE: {vuln.get('cve_id','N/A')}
Description: {(vuln.get('description') or 'N/A')[:600]}
CVSS v3: {vuln.get('cvss_v3_score','N/A')} ({vuln.get('cvss_v3_severity','N/A')})
Attack Vector: {vuln.get('attack_vector','N/A')} | Complexity: {vuln.get('attack_complexity','N/A')}
EPSS: {float(vuln.get('epss_score') or 0):.3f} ({float(vuln.get('epss_percentile') or 0)*100:.1f}th percentile)
CISA KEV (actively exploited): {'YES' if vuln.get('is_cisa_kev') else 'No'}
Public PoC: {'YES — exploit code is public' if vuln.get('has_public_poc') else 'None known'}
Affected products: {', '.join(str(p) for p in products[:8]) or 'see description'}
Matched to our assets: {', '.join(str(a) for a in assets[:5]) or 'none detected'}
Threat actors: {', '.join(str(a) for a in actors[:5]) or 'none mapped'}
MITRE techniques: {', '.join(str(t) for t in techniques[:5]) or 'none mapped'}
Patch available: {'YES — ' + str(vuln.get('patch_url','')) if vuln.get('patch_available') else 'No patch yet'}
Platform ML score: {float(vuln.get('vuln_score') or 0):.0f}/100 ({vuln.get('vuln_severity','N/A')})

Respond ONLY with this exact JSON (no markdown, no extra keys):
{{
  "summary": "2-3 sentences: what this vulnerability is and why it matters for a bank",
  "attack_scenario": "Concrete step-by-step: how an attacker exploits this against a banking environment",
  "immediate_mitigation": [
    "Specific patch/workaround action with version number or link",
    "Compensating control if no patch is available",
    "Detection rule to add in Wazuh/SIEM to catch exploitation attempts"
  ],
  "long_term_mitigation": [
    "Architecture improvement",
    "Security policy or process change",
    "Monitoring or logging enhancement"
  ],
  "analyst_note": "Banking-specific context: regulatory risk, compliance impact, threat actor interest, SWIFT/CBN/BaFin relevance if applicable"
}}"""


async def generate_vuln_explanation(
    vuln: dict,
    redis_client=None,
) -> dict:
    """
    Generate analyst-ready intelligence for a vulnerability.
    Only called for score >= 65 (HIGH/CRITICAL).
    Cached in Redis for 24 hours.
    """
    cve_id = vuln.get("cve_id", "unknown")
    cache_key = f"vuln_llm:{cve_id}"

    if redis_client:
        try:
            cached = await redis_client.get(cache_key)
            if cached:
                return json.loads(cached)
        except Exception:
            pass

    if not GROQ_KEY:
        logger.warning("No GROQ_API_KEY — using vuln fallback for %s", cve_id)
        return _vuln_fallback(vuln)

    try:
        async with httpx.AsyncClient(timeout=45.0) as client:
            r = await client.post(
                GROQ_URL,
                headers={
                    "Authorization": f"Bearer {GROQ_KEY}",
                    "Content-Type": "application/json",
                },
                json={
                    "model":      GROQ_MODEL,
                    "messages": [{"role": "user", "content": _build_vuln_prompt(vuln)}],
                    "temperature":     0.3,
                    "max_tokens":      700,
                    "response_format": {"type": "json_object"},
                },
            )

        if r.status_code != 200:
            logger.error("Groq vuln API %s: %s", r.status_code, r.text[:200])
            return _vuln_fallback(vuln)

        content = r.json()["choices"][0]["message"]["content"]
        result  = _parse_json(content)
        if not result:
            return _vuln_fallback(vuln)

        result["source"]       = "groq_llama3"
        result["generated_at"] = datetime.now(timezone.utc).isoformat()
        result.setdefault("immediate_mitigation", [])
        result.setdefault("long_term_mitigation", [])

        if redis_client:
            try:
                await redis_client.setex(cache_key, 86400, json.dumps(result))
            except Exception:
                pass

        logger.info("Groq vuln explanation generated for %s", cve_id)
        return result

    except httpx.TimeoutException:
        logger.warning("Groq vuln API timeout for %s", cve_id)
        return _vuln_fallback(vuln)
    except Exception as exc:
        logger.error("LLM vuln error for %s: %s", cve_id, exc)
        return _vuln_fallback(vuln)


def _vuln_fallback(vuln: dict) -> dict:
    """Rule-based fallback when LLM is unavailable."""
    cvss     = vuln.get("cvss_v3_score") or vuln.get("cvss_score") or 0
    sev      = vuln.get("vuln_severity") or vuln.get("cvss_v3_severity") or "MEDIUM"
    cve_id   = vuln.get("cve_id", "unknown")
    av       = vuln.get("attack_vector", "NETWORK")
    products = vuln.get("affected_products") or []
    assets   = vuln.get("affected_assets") or []
    kev      = vuln.get("is_cisa_kev", False)
    poc      = vuln.get("has_public_poc", False)

    prod_str  = ", ".join(str(p) for p in products[:3]) or "affected software"
    asset_str = ", ".join(str(a) for a in assets[:3]) or "no matched assets"

    context = []
    if kev:
        context.append("actively exploited in the wild (CISA KEV)")
    if poc:
        context.append("public exploit code available")

    return {
        "summary": (
            f"{cve_id} is a {sev.lower()}-severity vulnerability (CVSS {cvss}) "
            f"affecting {prod_str}. "
            + (f"Context: {'; '.join(context)}. " if context else "")
            + "Immediate remediation is advised for banking environments."
        ),
        "attack_scenario": (
            f"An attacker with {av.lower()} access can exploit this vulnerability "
            f"to compromise {prod_str}. "
            f"If {asset_str} is exposed, it could lead to unauthorized access or data breach."
        ),
        "immediate_mitigation": [
            f"Apply the latest vendor security patch for {prod_str}",
            "Isolate affected systems from the network if no patch is available",
            f"Add detection rules in Wazuh for exploitation attempts targeting {prod_str}",
        ],
        "long_term_mitigation": [
            "Implement network segmentation to limit blast radius",
            "Establish a vulnerability management SLA aligned with severity",
            "Enable extended logging on affected systems",
        ],
        "analyst_note": (
            "Verify whether affected systems handle financial transactions or customer PII. "
            "If SWIFT or core banking systems are involved, escalate to CISO immediately."
        ),
        "source": "rule_based_fallback",
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


