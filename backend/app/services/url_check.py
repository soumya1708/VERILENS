import os
import re
import ipaddress
import logging
import httpx
from urllib.parse import urlparse

logger = logging.getLogger("verilens.url_check")

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "shorturl.at", "cutt.ly", "ow.ly"
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".click", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".buzz", ".work", ".zip"
}

BRAND_KEYWORDS = {
    "paypal", "amazon", "apple", "microsoft", "google", "netflix",
    "sbi", "hdfc", "icici", "axis", "kotak", "paytm", "phonepe", "binance", "coinbase"
}

PATH_ACTION_WORDS = {
    "login", "signin", "verify", "secure", "update", "confirm", "unlock", "kyc", "otp", "wallet"
}


def inspect_url(url: str) -> tuple[list[dict], list[str], str]:
    signals = []
    actions = []

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path} {parsed.query}".lower()

    if parsed.scheme != "https":
        signals.append({
            "name": "Unencrypted HTTP connection",
            "detail": f'"{url}" uses HTTP instead of HTTPS. Sensitive data sent over it is not encrypted.',
            "weight": 15,
            "severity": "medium",
        })
        actions.append("Never enter passwords, OTPs, or card details on a plain HTTP page.")

    if parsed.username or parsed.password or "@" in parsed.netloc:
        signals.append({
            "name": "Obfuscated URL authority",
            "detail": f'The URL contains "@" or embedded credentials, which can disguise the true domain ("{host}").',
            "weight": 28,
            "severity": "high",
        })
        actions.append(f'Be cautious: the actual destination server is "{host}", not the text before "@".')

    if host in SHORTENER_DOMAINS:
        signals.append({
            "name": "URL shortener masks destination",
            "detail": f'"{host}" hides the final website address, which is frequently used to mask phishing links.',
            "weight": 18,
            "severity": "medium",
        })
        actions.append("Expand or preview this shortened link safely before deciding to visit it.")

    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        signals.append({
            "name": "High-risk domain extension",
            "detail": f'The domain "{host}" uses a top-level extension commonly abused for temporary scam sites.',
            "weight": 20,
            "severity": "medium",
        })

    if host.startswith("xn--") or ".xn--" in host:
        signals.append({
            "name": "Punycode lookalike encoding",
            "detail": f'"{host}" uses internationalized encoding that can imitate legitimate brand names.',
            "weight": 25,
            "severity": "high",
        })

    if host.count("-") >= 2:
        signals.append({
            "name": "Multiple hyphens in domain",
            "detail": f'"{host}" contains {host.count("-")} hyphens, a common pattern in spoofed domains.',
            "weight": 10,
            "severity": "low",
        })

    if len(host) > 42:
        signals.append({
            "name": "Unusually long hostname",
            "detail": f'"{host}" is {len(host)} characters long. Long hostnames are often used to push the real domain out of sight on mobile.',
            "weight": 12,
            "severity": "medium",
        })

    matched_brands = [b for b in BRAND_KEYWORDS if b in host]
    matched_actions = [w for w in PATH_ACTION_WORDS if w in host or w in path_and_query]
    if matched_brands and matched_actions:
        signals.append({
            "name": "Potential brand impersonation",
            "detail": (
                f'The URL combines brand term(s) ({", ".join(matched_brands)}) with account-action term(s) '
                f'({", ".join(matched_actions)}) inside "{host}".'
            ),
            "weight": 35,
            "severity": "high",
        })
        actions.append(
            f'If you use {matched_brands[0].title()}, close this link and log in only through its official app or bookmarked website.'
        )

    try:
        ip = ipaddress.ip_address(host)
        signals.append({
            "name": "Raw IP address destination",
            "detail": f'The URL points directly to IP address "{ip}" instead of a registered domain name.',
            "weight": 28 if not ip.is_global else 20,
            "severity": "high",
        })
        actions.append("Legitimate consumer sites almost never ask you to log in via a raw IP address.")
    except ValueError:
        pass

    return signals, actions, host


async def safe_browsing_check(url: str) -> dict:
    api_key = os.getenv("SAFE_BROWSING_API_KEY")
    if not api_key:
        return {
            "available": False,
            "checked": False,
            "threat_found": False,
            "detail": "Live threat database lookup was skipped (key not configured).",
        }

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    body = {
        "client": {"clientId": "verilens", "clientVersion": "2.1"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        async with httpx.AsyncClient(timeout=12) as client:
            response = await client.post(endpoint, json=body)
            response.raise_for_status()
            result = response.json()

        matches = result.get("matches", [])
        if matches:
            return {
                "available": True,
                "checked": True,
                "threat_found": True,
                "detail": "Flagged by Google Safe Browsing as a known threat (malware or phishing).",
                "matches": matches,
            }

        return {
            "available": True,
            "checked": True,
            "threat_found": False,
            "detail": "No match found in Google Safe Browsing threat lists.",
        }
    except Exception:
        logger.exception("Safe Browsing request failed.")
        return {
            "available": True,
            "checked": False,
            "threat_found": False,
            "detail": "Threat database lookup could not be completed.",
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
            "score_breakdown": [],
            "explanation": "The supplied text is not a valid HTTP or HTTPS web address.",
            "uncertainty": [],
            "next_steps": ["Provide a complete URL starting with https:// or http://."],
            "limitations": [],
        }

    signals, specific_actions, hostname = inspect_url(url)
    browsing = await safe_browsing_check(url)

    evidence = [f'Inspected URL structure for host "{hostname}" without opening the destination.']
    if browsing["checked"]:
        evidence.append(browsing["detail"])

    if browsing["threat_found"]:
        signals.append({
            "name": "Known threat database match",
            "detail": browsing["detail"],
            "weight": 85,
            "severity": "high",
        })
        specific_actions.insert(0, f'Do not visit "{hostname}" — it is actively flagged as unsafe.')

    score = min(100, sum(s["weight"] for s in signals))
    level = "High" if score >= 60 else "Medium" if score >= 28 else "Low"

    if browsing["threat_found"] or score >= 60:
        classification = "phishing"
    elif score >= 28:
        classification = "suspicious_claim"
    elif browsing["checked"] and not signals:
        classification = "legitimate"
    else:
        classification = "inconclusive"

    if browsing["threat_found"]:
        confidence = 92
    elif browsing["checked"] and signals:
        confidence = 78
    elif browsing["checked"]:
        confidence = 72
    else:
        confidence = 55 if signals else 40

    next_steps = list(dict.fromkeys(specific_actions)) or [
        f'Verify that "{hostname}" matches the official domain before entering any credentials.'
    ]

    explanation = (
        f'Inspection of "{hostname}" found {len(signals)} structural warning signal(s). '
        f'{browsing["detail"]}'
        if signals
        else f'No structural red flags were found on "{hostname}". {browsing["detail"]}'
    )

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
        "score_breakdown": [
            {"indicator": s["name"], "points": s["weight"], "reason": s["detail"]}
            for s in signals
        ],
        "explanation": explanation,
        "uncertainty": [] if browsing["threat_found"] else ["Domain ownership and page contents were not opened or audited."],
        "next_steps": next_steps,
        "urls_detected": [url],
        "url_inspections": [{"url": url, "hostname": hostname, "safe_browsing_checked": browsing["checked"]}],
        "limitations": [],
    }