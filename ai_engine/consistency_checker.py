from ai_engine.llm_processor import ALLOWED_CATEGORIES, ALLOWED_RISK_LEVELS

def validate_consistency(llm_result: dict) -> dict:
    """
    Validate consistency between the LLM's threat category,
    risk level, confidence, explanation and recommendation.

    This module only reports inconsistencies.
    It never modifies the original LLM result.
    """

    if not isinstance(llm_result, dict):
        return {
            "is_consistent": False,
            "warnings": ["Invalid LLM result supplied."],
            "checks": []
        }

    warnings = []
    checks = []

    def add_check(name: str, passed: bool, warning: str = ""):
        checks.append({
            "check": name,
            "passed": passed
        })

        if not passed and warning:
            warnings.append(warning)

    # -----------------------------------------------------
    # 1. Required fields
    # -----------------------------------------------------

    required_fields = [
        "threat_category",
        "risk_level",
        "confidence",
        "evidence",
        "explanation",
        "recommended_action"
    ]

    missing_fields = [
        field for field in required_fields
        if field not in llm_result
    ]

    add_check(
        "required_fields_validation",
        len(missing_fields) == 0,
        (
            "Missing required fields: "
            + ", ".join(missing_fields)
            if missing_fields else ""
        )
    )

    category = llm_result.get("threat_category")
    risk = llm_result.get("risk_level")
    confidence = llm_result.get("confidence")
    analysis_status = str(llm_result.get("analysis_status") or "").strip().lower()
    explanation = llm_result.get("explanation", "")
    recommendation = llm_result.get("recommended_action", "")

    # -----------------------------------------------------
    # 2. Confidence validation
    # -----------------------------------------------------

    valid_confidence = confidence is None or (
        isinstance(confidence, (int, float))
        and not isinstance(confidence, bool)
        and 0 <= confidence <= 100
    )
    if category == "Unknown" and confidence is not None:
        valid_confidence = False

    add_check(
        "confidence_validation",
        valid_confidence,
        "Confidence must be null when uncalibrated or a number between 0 and 100."
    )

    # -----------------------------------------------------
    # 3. Category and risk alignment
    # -----------------------------------------------------

    incomplete_status = analysis_status in {
        "incomplete", "partial", "failed", "unsupported", "unsupported_or_corrupt",
    }
    coverage = llm_result.get("llm_content_coverage")
    log_summary_interpretation = (
        isinstance(coverage, dict)
        and coverage.get("analysis_mode") == "deterministic_log_summary"
        and analysis_status == "complete"
    )
    undetermined_pair = (
        category == "Unknown"
        and risk == "Unknown"
        and (incomplete_status or log_summary_interpretation)
        and confidence is None
    )
    category_risk_valid = undetermined_pair or (
        category in ALLOWED_CATEGORIES
        and risk in ALLOWED_RISK_LEVELS
        and (category != "No Threat Detected" or risk == "Low")
    )

    add_check(
        "category_risk_alignment",
        category_risk_valid,
        "Threat category and risk level are missing or invalid."
    )

    # -----------------------------------------------------
    # 4. Threat and confidence alignment
    # -----------------------------------------------------

    threat_confidence_valid = True

    if (
        category not in (None, "No Threat Detected")
        and valid_confidence
        and confidence == 0
    ):
        threat_confidence_valid = False

    add_check(
        "threat_confidence_alignment",
        threat_confidence_valid,
        "A threat category was assigned with zero confidence."
    )

    # -----------------------------------------------------
    # 5. Explanation consistency
    # -----------------------------------------------------

    explanation_text = (
        explanation.lower()
        if isinstance(explanation, str)
        else ""
    )

    denial_phrases = [
        "no actual malicious activity",
        "does not constitute malicious activity",
        "not evidence of actual phishing",
        "no evidence of phishing",
        "no malicious activity",
        "not a real threat",
        "no threat is present"
    ]

    contains_threat_denial = any(
        phrase in explanation_text
        for phrase in denial_phrases
    )

    explanation_valid = not (
        category not in (None, "No Threat Detected")
        and contains_threat_denial
    )

    add_check(
        "explanation_consistency",
        explanation_valid,
        (
            "Explanation denies malicious activity "
            "while a threat category is assigned."
        )
    )

    # -----------------------------------------------------
    # 6. Recommendation consistency
    # -----------------------------------------------------

    recommendation_text = (
        recommendation.lower()
        if isinstance(recommendation, str)
        else ""
    )

    no_action_phrases = [
        "no action required",
        "no further action needed",
        "no action is necessary"
    ]

    recommends_no_action = any(
        phrase in recommendation_text
        for phrase in no_action_phrases
    )

    recommendation_valid = not (
        category not in (None, "No Threat Detected")
        and risk in ("Medium", "High", "Critical")
        and recommends_no_action
    )
    if undetermined_pair and recommends_no_action:
        recommendation_valid = False

    add_check(
        "recommendation_consistency",
        recommendation_valid,
        (
            "A Medium/High threat classification "
            "conflicts with a no-action recommendation."
        )
    )

    # -----------------------------------------------------
    # 7. Final result
    # -----------------------------------------------------

    return {
        "is_consistent": len(warnings) == 0,
        "warnings": warnings,
        "checks": checks
    }
