import unittest

from backend.services.analysis_utils import validate_ai_result
from backend.services.ollama_service import _extract_json, OllamaInvalidResponse
from backend.services.text_service import fallback_phishing_detection
from backend.services.url_service import normalize_url, get_heuristic_indicators
from backend.services.ransomware_service import fallback_ransomware_detection, analyze_file_static


class AnalysisServiceTests(unittest.TestCase):
    def test_json_parser_accepts_fenced_json(self):
        self.assertEqual(_extract_json('Result:\n```json\n{"ok": true}\n```'), {"ok": True})

    def test_json_parser_rejects_non_json(self):
        with self.assertRaises(OllamaInvalidResponse):
            _extract_json("not a JSON response")

    def test_ai_schema_rejects_string_boolean(self):
        with self.assertRaises(ValueError):
            validate_ai_result({"is_phishing": "false", "risk_level": "low", "indicators": [], "explanation": "x"}, "is_phishing")

    def test_text_does_not_invent_url_indicator(self):
        result = fallback_phishing_detection("URGENT: your bank account is suspended. Verify your password immediately.")
        self.assertFalse(any("URL present" in item for item in result["indicators"]))
        self.assertTrue(result["is_phishing"])

    def test_url_scheme_validation(self):
        self.assertEqual(normalize_url("example.com"), "https://example.com")
        with self.assertRaises(ValueError):
            normalize_url("javascript:alert(1)")

    def test_typosquatting_signal(self):
        indicators = get_heuristic_indicators("https://paypa1-login.xyz/verify")
        self.assertTrue(any("typosquatting" in item.lower() or "non-matching registered domain" in item.lower() for item in indicators))

    def test_family_name_alone_is_not_infection(self):
        result = fallback_ransomware_detection("This report discusses WannaCry history; no infection was observed.")
        self.assertFalse(result["is_ransomware"])

    def test_ransom_note_is_detected(self):
        result = fallback_ransomware_detection("Your files have been encrypted. Contact our recovery department to restore your files.")
        self.assertTrue(result["is_ransomware"])
        self.assertEqual(result["risk_level"], "high")

    def test_static_triage_returns_hash_and_never_executes(self):
        result = analyze_file_static(b"benign test bytes", "sample.bin")
        self.assertEqual(len(result["file"]["sha256"]), 64)
        self.assertEqual(result["analysis_scope"], "static_file_triage_only")


if __name__ == "__main__":
    unittest.main()
