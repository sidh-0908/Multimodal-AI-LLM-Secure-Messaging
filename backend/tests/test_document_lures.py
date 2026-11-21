"""Document lure rules need combined, source-linked requests, independent of LLMs."""

import os
from pathlib import Path
import unittest

from ai_engine.document_evidence import extract_document_lure_evidence


class DocumentLureRuleTests(unittest.TestCase):
    def assert_lure(self, text, kind):
        findings = extract_document_lure_evidence(text)
        self.assertEqual([item["kind"] for item in findings], [kind], findings)
        finding = findings[0]
        self.assertIn(finding["text"], text)
        self.assertEqual(finding["rule_id"], "document." + kind)
        self.assertEqual(finding["severity"], "Medium")
        self.assertEqual(finding["risk_level"], "Medium")
        self.assertTrue(finding["source_location"])
        self.assertEqual(finding["source_modality"], "extracted_text")
        self.assertFalse(finding["compromise_confirmed"])
        return finding

    def test_delivery_fee_and_deadline_are_a_single_source_linked_observation(self):
        text = (
            "Fictional training notice. Your parcel could not be delivered. "
            "Pay the handling fee within 24 hours to arrange delivery. "
            "Review the delivery status at https://example.com/delivery."
        )
        finding = self.assert_lure(text, "delivery_payment_lure")
        self.assertIn("Pay the handling fee", finding["text"])
        self.assertTrue(finding["reported_context"]["simulation_disclosed"])

    def test_sensitive_request_uses_local_deadline_across_dotted_time_abbreviation(self):
        text = (
            "[DOCUMENT] Confirm your student profile before 6:00 p.m. to keep your application active. "
            "The sample asks the recipient to provide student identification details."
        )
        finding = self.assert_lure(text, "sensitive_information_lure")
        self.assertIn("before 6:00 p.m.", finding["text"])
        self.assertIn("student identification details", finding["text"])
        self.assertIn("line 1", finding["source_location"])

    def test_urgent_sensitive_request_does_not_need_a_url(self):
        self.assert_lure(
            "Submit your student identification number and date of birth within 12 hours.",
            "sensitive_information_lure",
        )

    def test_account_review_action_and_end_of_day_deadline_are_recognized(self):
        self.assert_lure(
            "It claims that access may be restricted unless the recipient reviews "
            "account details before the end of the day.",
            "urgent_account_restriction",
        )

    def test_equivalent_lure_is_not_counted_again_in_larger_sentence_windows(self):
        self.assert_lure(
            "General parcel notice. Pay the delivery fee today. Routine support information.",
            "delivery_payment_lure",
        )

    def test_urgency_reserved_urls_and_noncoercive_requests_do_not_supply_lures(self):
        harmless = (
            "The library closes early today. Please return books within 24 hours.",
            "Urgent maintenance schedule: https://example.com/account-review.",
            "Reference: https://example.com/pay-handling-fee-within-24-hours/parcel.",
            "Student award information is available today. No personal details are requested.",
            "Please provide student identification details at your next scheduled visit.",
            "Your account will not be restricted. Review your account details today.",
            "Your parcel is delayed. Do not pay a handling fee today.",
            "Your parcel is delayed. Don\u2019t pay a handling fee today.",
            "Never provide student identification details today in response to an unsolicited request.",
            "Your account may be restricted today. Do not review account details using an email link.",
            "[DOCUMENT PARAGRAPH 2 IMAGE OCR: Pictures/parcel.png] Pay the library fee today.",
        )
        for text in harmless:
            with self.subTest(text=text):
                self.assertEqual(extract_document_lure_evidence(text), [])

    def test_corpus_annotations_cannot_create_findings_with_or_without_document_markers(self):
        for prefix in ("", "[DOCUMENT] "):
            for label in ("Expected threat classification", "Ground-truth classification", "Defensive indicators"):
                with self.subTest(prefix=prefix, label=label):
                    self.assertEqual(extract_document_lure_evidence(
                        prefix + label + ": Pay the parcel handling fee today."
                    ), [])
                    self.assertEqual(extract_document_lure_evidence(
                        "Routine document contents. " + prefix + label + ": Pay the parcel handling fee today."
                    ), [])

    def test_signals_in_separate_paragraphs_are_not_combined(self):
        text = "A parcel delivery is scheduled.\n\nPay the annual library fee today."
        self.assertEqual(extract_document_lure_evidence(text), [])

    def test_reported_ocr_text_retains_image_modality_and_exact_source_excerpt(self):
        text = "[DOCUMENT PARAGRAPH 2 IMAGE OCR: Pictures/inline.png] Pay the parcel fee today."
        findings = extract_document_lure_evidence(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["source_modality"], "image_ocr")
        self.assertIn("Pictures/inline.png", findings[0]["source_location"])
        self.assertIn(findings[0]["text"], text)

    def test_trailing_source_marker_cannot_change_an_earlier_text_finding_modality(self):
        text = "[DOCUMENT PARAGRAPH 1] Pay the parcel fee today. [IMAGE OCR: Pictures/inline.png]"
        finding = self.assert_lure(text, "delivery_payment_lure")
        self.assertTrue(finding["source_location"].startswith("[DOCUMENT PARAGRAPH 1]"))

    @unittest.skipUnless(os.getenv("SECURECHAT_DOCUMENT_FIXTURE_DIR"), "Original training documents are optional local fixtures")
    def test_original_format_extractors_share_the_same_rule_interface(self):
        from ai_engine import file_analyzer

        folder = Path(os.environ["SECURECHAT_DOCUMENT_FIXTURE_DIR"])
        original_documents = (
            ("Maple_482.docx", "delivery_payment_lure"),
            ("Silver_Pine.odt", "sensitive_information_lure"),
            ("Willow_35.doc", "urgent_account_restriction"),
        )
        for filename, kind in original_documents:
            with self.subTest(filename=filename):
                path = folder / filename
                if path.suffix == ".docx":
                    text = file_analyzer.extract_docx_text(str(path), {})
                elif path.suffix == ".odt":
                    text = file_analyzer.extract_open_document_text(str(path), {})
                else:
                    text = file_analyzer.extract_legacy_doc_text(str(path))["text"]
                findings = extract_document_lure_evidence(text)
                self.assertTrue(any(item["kind"] == kind for item in findings), findings)
                self.assertEqual(findings, extract_document_lure_evidence(text))
                self.assertTrue(all(item["reported_context"]["simulation_disclosed"] for item in findings))


if __name__ == "__main__":
    unittest.main()
