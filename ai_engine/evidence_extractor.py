import re

from ai_engine.document_evidence import strip_document_classification_annotations
from ai_engine.url_processor import analyze_url


# ---------------------------------------------------------
# Security-related keywords
# ---------------------------------------------------------

SECURITY_KEYWORDS = [
    "login",
    "log in",
    "signin",
    "sign in",
    "verify",
    "verification",
    "password",
    "passcode",
    "otp",
    "one time password",
    "credential",
    "account",
    "bank",
    "payment",
    "upi",
    "credit card",
    "debit card",
    "refund",
    "invoice",
    "urgent",
    "immediately",
    "suspended",
    "blocked",
    "confirm",
    "update your account",
    "click here",
    "download",
    "install",
    "enable macro",
    "enable content",
]

EVIDENCE_TRUNCATION_MARKER = (
    "\n[Evidence excerpt truncated; remaining source content was not included.]"
)


# ---------------------------------------------------------
# Extract security-relevant text
# ---------------------------------------------------------

def extract_security_relevant_text(
    text: str,
    max_chars: int = 12000
) -> str:
    """
    Extract text surrounding security-relevant keywords.

    If the text is small enough, the complete text is returned.

    If the text is large, only sections surrounding
    security-related keywords are retained.

    This prevents very large documents from being sent
    unnecessarily to the local LLM.
    """

    if not text:
        return ""

    text = text.strip()

    if len(text) <= max_chars:
        return text

    if max_chars <= len(EVIDENCE_TRUNCATION_MARKER):
        return text[:max_chars]

    content_budget = max_chars - len(EVIDENCE_TRUNCATION_MARKER)

    lower_text = text.lower()

    matches = []

    for keyword in SECURITY_KEYWORDS:

        start = 0

        while True:

            position = lower_text.find(
                keyword.lower(),
                start
            )

            if position == -1:
                break

            context_start = max(
                0,
                position - 300
            )

            context_end = min(
                len(text),
                position + len(keyword) + 500
            )

            matches.append(
                text[context_start:context_end]
            )

            start = position + len(keyword)

    # Remove duplicate sections
    unique_matches = []

    for match in matches:

        cleaned = match.strip()

        if cleaned and cleaned not in unique_matches:
            unique_matches.append(cleaned)

    if unique_matches:

        filtered_text = "\n...\n".join(
            unique_matches
        )

        if len(filtered_text) > content_budget:
            filtered_text = filtered_text[:content_budget]
        return filtered_text.rstrip() + EVIDENCE_TRUNCATION_MARKER

    # No security keyword found.
    # Send only a limited beginning portion.
    return text[:content_budget].rstrip() + EVIDENCE_TRUNCATION_MARKER


# ---------------------------------------------------------
# Extract URLs
# ---------------------------------------------------------

def extract_urls_from_text(text: str) -> list:
    """
    Extract all HTTP/HTTPS URLs from text.
    """

    if not text:
        return []

    urls = re.findall(
        r"https?://[^\s<>\"]+",
        text
    )

    cleaned_urls = []

    for url in urls:

        url = url.rstrip(
            ".,!?;:)"
        )

        if url not in cleaned_urls:
            cleaned_urls.append(url)

    return cleaned_urls


# ---------------------------------------------------------
# Extract multimodal evidence
# ---------------------------------------------------------

def extract_evidence(
    message_text: str = "",
    image_text: str = "",
    pdf_text: str = "",
    document_text: str = "",
    spreadsheet_text: str = "",
    presentation_text: str = "",
    url: str = "",
    file_analysis: dict = None
) -> dict:

    # Explicit corpus labels belong to test metadata, not classifier evidence.
    # Keep the original extracted content in file_analysis for audit/reporting.
    classifier_sources = {
        "message": strip_document_classification_annotations(message_text),
        "image": strip_document_classification_annotations(image_text),
        "pdf": strip_document_classification_annotations(pdf_text),
        "document": strip_document_classification_annotations(document_text),
        "spreadsheet": strip_document_classification_annotations(spreadsheet_text),
        "presentation": strip_document_classification_annotations(presentation_text),
    }

    # -----------------------------------------------------
    # Security-focused text
    # -----------------------------------------------------

    filtered_message = (
        extract_security_relevant_text(
            classifier_sources["message"]
        )
    )

    filtered_image = (
        extract_security_relevant_text(
            classifier_sources["image"]
        )
    )

    filtered_pdf = (
        extract_security_relevant_text(
            classifier_sources["pdf"]
        )
    )

    filtered_document = (
        extract_security_relevant_text(
            classifier_sources["document"]
        )
    )

    filtered_spreadsheet = (
        extract_security_relevant_text(
            classifier_sources["spreadsheet"]
        )
    )

    filtered_presentation = (
        extract_security_relevant_text(
            classifier_sources["presentation"]
        )
    )

    # -----------------------------------------------------
    # URL extraction
    # -----------------------------------------------------

    all_text_sources = list(classifier_sources.values())

    detected_urls = []

    for source_text in all_text_sources:

        for detected_url in extract_urls_from_text(
            source_text
        ):

            if detected_url not in detected_urls:
                detected_urls.append(detected_url)

    # Explicit URL supplied to the pipeline
    if url and url not in detected_urls:
        detected_urls.insert(
            0,
            url
        )

    # -----------------------------------------------------
    # URL analysis
    # -----------------------------------------------------

    url_analysis = []

    for detected_url in detected_urls:

        try:

            url_analysis.append(
                analyze_url(
                    detected_url
                )
            )

        except Exception as error:

            url_analysis.append({
                "url": detected_url,
                "error": str(error)
            })

    # -----------------------------------------------------
    # Final evidence structure
    # -----------------------------------------------------

    evidence = {

        # Original message
        "message_text": filtered_message,

        # Image/OCR evidence
        "image_text": filtered_image,

        # PDF evidence
        "pdf_text": filtered_pdf,

        # Generic document evidence
        "document_text": filtered_document,

        # Spreadsheet evidence
        "spreadsheet_text": filtered_spreadsheet,

        # Presentation evidence
        "presentation_text": filtered_presentation,

        # URL evidence
        "detected_urls": detected_urls,

        "url_analysis": url_analysis,

        # Universal file analysis
        "file_analysis": file_analysis or {}
    }

    return evidence
