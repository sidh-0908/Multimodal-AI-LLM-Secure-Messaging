import re
from urllib.parse import urlparse
import ipaddress


SUSPICIOUS_PATH_TERMS = {
    "login": "Credential-related path",
    "signin": "Credential-related path",
    "sign-in": "Credential-related path",
    "password": "Password-related path",
    "verify": "Account verification language",
    "verification": "Account verification language",
    "confirm": "Account confirmation language",
    "update": "Account/update language",
    "secure": "Security-related path",
    "account": "Account-related path",
    "wallet": "Financial/account-related path",
    "payment": "Payment-related path",
    "billing": "Billing-related path",
    "reset": "Password/reset-related path",
}

KNOWN_BRAND_HOSTS = {
    "Apple": {
        "labels": ("apple", "appleid"),
        "official_domains": ("apple.com", "icloud.com"),
    },
    "Amazon": {
        "labels": ("amazon",),
        "official_domains": ("amazon.com", "amazon.co.uk"),
    },
    "Google": {
        "labels": ("google", "gmail"),
        "official_domains": ("google.com", "gmail.com"),
    },
    "Microsoft": {
        "labels": ("microsoft", "microsoftonline"),
        "official_domains": ("microsoft.com", "microsoftonline.com"),
    },
    "PayPal": {
        "labels": ("paypal",),
        "official_domains": ("paypal.com",),
    },
}

RESERVED_TEST_SUFFIXES = (".invalid", ".example", ".test", ".localhost")


def _brand_impersonation_candidates(hostname: str) -> list[str]:
    """Return brands named in a hostname outside their recognized domains."""
    host = (hostname or "").lower().rstrip(".")
    if not host:
        return []

    labels = host.split(".")
    candidates = []
    for brand, metadata in KNOWN_BRAND_HOSTS.items():
        trusted_domain = any(
            host == domain or host.endswith("." + domain)
            for domain in metadata["official_domains"]
        )
        if trusted_domain:
            continue

        aliases = tuple(alias.lower() for alias in metadata["labels"])
        resembles_brand = any(
            label == alias
            or label.startswith(alias + "-")
            or label.endswith("-" + alias)
            or ("-" + alias + "-") in label
            for label in labels
            for alias in aliases
        )
        if resembles_brand:
            candidates.append(brand)
    return candidates


def analyze_url(url: str) -> dict:
    """
    Perform static analysis of a URL.

    This function does NOT visit, download from, or execute anything
    from the URL.
    """

    normalized_input = url.strip() if isinstance(url, str) else ""
    result = {
        "url": normalized_input,
        "domain": "",
        "uses_https": False,
        "domain_is_ip": False,
        "url_length": len(normalized_input),
        "is_reserved_test_domain": False,
        "brand_impersonation_suspected": [],
        "suspicious_path_terms": [],
        "risk_indicators": [],
    }

    if not normalized_input:
        result["risk_indicators"].append("Empty or invalid URL")
        return result

    url = normalized_input
    result["url"] = url

    # Parse URL
    try:
        parsed = urlparse(url)
    except Exception:
        result["risk_indicators"].append("URL parsing failed")
        return result

    # Protocol
    result["uses_https"] = parsed.scheme.lower() == "https"

    if parsed.scheme.lower() == "http":
        result["risk_indicators"].append(
            "URL does not use HTTPS"
        )

    # Domain
    domain = parsed.hostname or ""
    result["domain"] = domain
    normalized_domain = domain.lower().rstrip(".")
    result["is_reserved_test_domain"] = (
        normalized_domain == "localhost"
        or normalized_domain.endswith(RESERVED_TEST_SUFFIXES)
        or normalized_domain in {"example.com", "example.net", "example.org"}
        or normalized_domain.endswith((
            ".example.com", ".example.net", ".example.org"
        ))
    )
    result["brand_impersonation_suspected"] = _brand_impersonation_candidates(
        normalized_domain
    )
    if result["brand_impersonation_suspected"]:
        brands = ", ".join(result["brand_impersonation_suspected"])
        result["risk_indicators"].append(
            "Hostname resembles a known brand ("
            f"{brands}) but does not use a recognized official domain"
        )
    if "xn--" in normalized_domain:
        result["risk_indicators"].append(
            "Hostname contains an internationalized/punycode label that may need visual review"
        )

    # IP address detection
    try:
        ipaddress.ip_address(normalized_domain)
        result["domain_is_ip"] = True
    except ValueError:
        pass

    if result["domain_is_ip"]:
        result["risk_indicators"].append(
            "URL uses an IP address instead of a domain name"
        )

    # URL length
    if len(url) > 100:
        result["risk_indicators"].append(
            "Unusually long URL"
        )

    # @ character
    if "@" in url:
        result["risk_indicators"].append(
            "URL contains '@' character"
        )

    # Suspicious path/query terms
    path_and_query = (
        f"{parsed.path} {parsed.query}"
    ).lower()

    detected_terms = []

    for term in SUSPICIOUS_PATH_TERMS:
        if re.search(
            rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])",
            path_and_query
        ):
            detected_terms.append(term)

    result["suspicious_path_terms"] = sorted(
        set(detected_terms)
    )

    # Add meaningful risk indicators
    added_indicators = set()

    for term in detected_terms:
        indicator = SUSPICIOUS_PATH_TERMS[term]

        if indicator not in added_indicators:
            result["risk_indicators"].append(indicator)
            added_indicators.add(indicator)

    # Explicit credential combination
    credential_terms = {
        "login",
        "signin",
        "sign-in",
        "password",
    }

    if credential_terms.intersection(detected_terms):
        result["risk_indicators"].append(
            "URL contains credential-related language"
        )

    # Verification combination
    verification_terms = {
        "verify",
        "verification",
        "confirm",
    }

    if verification_terms.intersection(detected_terms):
        result["risk_indicators"].append(
            "URL contains account verification language"
        )

    # Remove duplicate indicators while preserving order
    result["risk_indicators"] = list(
        dict.fromkeys(result["risk_indicators"])
    )

    return result


def has_meaningful_url_risk(url_analysis: dict) -> bool:
    """Exclude routine path words such as /login from suspicious-link proof."""
    if not isinstance(url_analysis, dict):
        return False
    url = str(url_analysis.get("url") or "")
    return bool(
        url_analysis.get("domain_is_ip")
        or (url and "@" in url)
        or url_analysis.get("uses_https") is False
        or url_analysis.get("brand_impersonation_suspected")
        or any(
            marker in str(indicator).lower()
            for indicator in url_analysis.get("risk_indicators", [])
            for marker in (
                "internationalized/punycode",
                "unusually long url",
            )
        )
    )


def analyze_urls(urls: list) -> list:
    """
    Analyze multiple URLs without visiting them.
    """

    return [
        analyze_url(url)
        for url in urls
        if isinstance(url, str) and url.strip()
    ]


def extract_urls(text: str) -> list:
    """
    Extract HTTP/HTTPS URLs from text.
    """

    if not text:
        return []

    pattern = r"https?://[^\s<>\"]+"

    urls = re.findall(pattern, text)

    # Remove common trailing punctuation
    cleaned_urls = []

    for url in urls:
        url = url.rstrip(".,!?;:)]}")

        if url not in cleaned_urls:
            cleaned_urls.append(url)

    return cleaned_urls
