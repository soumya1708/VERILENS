
import os
import re
import ipaddress
import logging
import httpx

from urllib.parse import urlparse

logger = logging.getLogger("verilens.url_check")


def inspect_url(url: str) -> tuple[list[dict], str]:
    signals = []

    parsed = urlparse(url)
    host = parsed.hostname or ""
    host = host.lower()

    if parsed.scheme != "https":
        signals.append({
            "name": "No HTTPS",
            "detail": (
                "The URL does not use HTTPS. This does not "
                "independently establish malicious intent."
            ),
            "weight": 12,
            "severity": "medium",
        })

    if parsed.username or parsed.password:
        signals.append({
            "name": "Embedded URL credentials",
            "detail": (
                "The URL contains user-information fields that "
                "could obscure the actual destination."
            ),
            "weight": 20,
            "severity": "high",
        })

    if host.count("-") >= 3:
        signals.append({
            "name": "Multiple hyphens in hostname",
            "detail": (
                "The hostname contains multiple hyphens. "
                "This is a review indicator, not proof of fraud."
            ),
            "weight": 5,
            "severity": "low",
        })

    if len(host) > 45:
        signals.append({
            "name": "Unusually long hostname",
            "detail": (
                "The hostname is unusually long. "
                "Review it for misleading subdomains."
            ),
            "weight": 8,
            "severity": "medium",
        })

    try:
        ip = ipaddress.ip_address(host)

        if not ip.is_global:
            signals.append({
                "name": "Non-public IP destination",
                "detail": (
                    "The URL points to a non-public IP address "
                    "rather than an ordinary public website."
                ),
                "weight": 15,
                "severity": "high",
            })

    except ValueError:
        pass

    return signals, host


async def safe_browsing_check(url: str) -> dict:
    api_key = os.getenv("SAFE_BROWSING_API_KEY")

    if not api_key:
        return {
            "available": False,
            "checked": False,
            "threat_found": False,
            "detail": "Safe Browsing API key is not configured.",
        }

    endpoint = (
        "https://safebrowsing.googleapis.com/v4/"
        f"threatMatches:find?key={api_key}"
    )

    body = {
        "client": {
            "clientId": "verilens",
            "clientVersion": "2.1",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        async with httpx.AsyncClient(timeout=12) as client:
            response = await client.post(
                endpoint,
                json=body,
            )

            response.raise_for_status()
            result = response.json()

        matches = result.get("matches", [])

        if matches:
            return {
                "available": True,
                "checked": True,
                "threat_found": True,
                "detail": (
                    "Google Safe Browsing returned a threat match."
                ),
                "matches": matches,
            }

        return {
            "available": True,
            "checked": True,
            "threat_found": False,
            "detail": (
                "No known threat match was returned. "
                "This does not guarantee that the URL is safe."
            ),
        }

    except Exception:
        logger.exception("Safe Browsing request failed.")

        return {
            "available": True,
            "checked": False,
            "threat_found": False,
            "detail": "Safe Browsing verification could not be completed.",
        }


async def check_url(url: str) -> dict:

    parsed = urlparse(url)

    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return {
            "input_type": "url",
            "url": url,
            "classification": "inconclusive",
            "risk_score": 0,
            "risk_level": "Low",
            "confidence": 0,
            "signals": [],
            "evidence": ["Invalid URL structure."],
            "explanation": "The supplied URL could not be analysed.",
            "uncertainty": ["The destination could not be evaluated."],
            "next_steps": ["Provide a valid HTTP or HTTPS URL."],
            "limitations": ["No website reputation assessment was completed."],
        }

    signals, hostname = inspect_url(url)

    browsing = await safe_browsing_check(url)

    evidence = [
        "URL structure inspected without opening the destination."
    ]

    if browsing["checked"]:
        evidence.append(browsing["detail"])

    if browsing["threat_found"]:
        signals.append({
            "name": "Safe Browsing threat match",
            "detail": browsing["detail"],
            "weight": 85,
            "severity": "high",
        })

    elif browsing["checked"]:
        evidence.append(
            "No known threat match was returned. "
            "New or unreported threats may still exist."
        )

    else:
        evidence.append(browsing["detail"])

    total = sum(s["weight"] for s in signals)
    score = min(100, total)

    if score >= 65:
        level = "High"
    elif score >= 30:
        level = "Medium"
    else:
        level = "Low"

    if browsing["threat_found"]:
        classification = "phishing"
    elif score >= 30:
        classification = "inconclusive"
    else:
        classification = "inconclusive"

    if browsing["checked"] and not signals:
        confidence = 50
    elif browsing["threat_found"]:
        confidence = 85
    elif browsing["checked"]:
        confidence = 40
    else:
        confidence = 30

    contributions = [
        {
            "indicator": s["name"],
            "points": s["weight"],
            "reason": s["detail"],
        }
        for s in signals
    ]

    return {
        "input_type": "url",
        "url": url,
        "hostname": hostname,
        "classification": classification,
        "risk_score": score,
        "risk_level": level,
        "confidence": confidence,
        "signals": signals,
        "evidence": evidence,
        "score_breakdown": contributions,
        "explanation": (
            "The URL assessment combines structural indicators "
            "and Google Safe Browsing results when available. "
            "A clean result is not proof of legitimacy."
        ),
        "uncertainty": [
            "Website ownership has not been authenticated.",
            "A URL can change behaviour after inspection.",
            "Newly created threats may not appear in threat-intelligence databases.",
            "The page content has not been independently audited.",
        ],
        "next_steps": [
            "Do not enter passwords or payment information on an unverified website.",
            "Verify the domain using the organization's official website.",
            "Do not bypass browser security warnings.",
        ],
        "limitations": [
            "URL structure checks are heuristic indicators.",
            "Safe Browsing results do not guarantee safety.",
            "The destination website is not opened or crawled by this checker.",
        ],
    }
