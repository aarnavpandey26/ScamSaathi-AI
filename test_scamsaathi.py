"""Automated unit and workflow tests for ScamSaathi AI risk engine, URL inspector, and action engine."""

from __future__ import annotations

import io
import unittest
import wave

from actions import (
    OFFICIAL_HELPLINE,
    OFFICIAL_PORTAL_URL,
    RBI_CONSUMER_ADVISORY_URL,
    RBI_KYC_ADVISORY_URL,
    build_protection_plan,
    load_trusted_sources,
)
from gemini_service import (
    GeminiInputError,
    validate_audio_attachment,
    validate_image_attachment,
)
from risk_engine import DEFAULT_INDICATOR_WEIGHTS, assess_risk, inspect_url
from schemas import (
    GeminiScamAssessment,
    ScamCategory,
    SuspiciousIndicator,
    UserExposureState,
)


def _make_assessment(
    *,
    category: ScamCategory = ScamCategory.OTHER_OR_INSUFFICIENT,
    indicators: list[SuspiciousIndicator] | None = None,
    suspicious_links: list[str] | None = None,
    extracted_screenshot_text: str | None = None,
    audio_transcript: str | None = None,
    unclear_speech_flags: list[str] | None = None,
    sources_analyzed: list[str] | None = None,
    model_risk_signal: str = "uncertain_low",
) -> GeminiScamAssessment:
    return GeminiScamAssessment(
        detected_language="English",
        preferred_output_language="English",
        sources_analyzed=sources_analyzed or ["text"],  # type: ignore[arg-type]
        suspected_category=category,
        summary_plain_language="Test summary.",
        indicators=indicators or [],
        suspicious_links=suspicious_links or [],
        extracted_screenshot_text=extracted_screenshot_text,
        audio_transcript=audio_transcript,
        unclear_speech_flags=unclear_speech_flags or [],
        model_risk_signal=model_risk_signal,  # type: ignore[arg-type]
    )


class TestRiskEngineScoring(unittest.TestCase):
    """Tests for configurable weights, single-counting, capping, negation, and evidence validation."""

    def test_exact_weights_and_cap_at_100(self) -> None:
        self.assertEqual(
            DEFAULT_INDICATOR_WEIGHTS,
            {
                "otp_pin_password_request": 35,
                "arrest_or_legal_threat": 30,
                "immediate_payment_demand": 25,
                "remote_access_app_request": 25,
                "suspicious_url_characteristics": 20,
                "artificial_urgency": 15,
                "unsolicited_reward": 15,
            },
        )

        # Trigger all 7 indicators (raw sum = 165 -> must cap at 100, High risk)
        msg = (
            "CONGRATULATIONS! You won KBC lottery prize! "
            "URGENT: Mumbai Cyber Police arrest warrant issued. "
            "Install AnyDesk immediately, share your OTP and ATM PIN, "
            "and pay Rs 5,000 processing fee at http://bit.ly/fakekyc"
        )
        res = assess_risk(msg, _make_assessment(category=ScamCategory.DIGITAL_ARREST, model_risk_signal="high"))
        self.assertEqual(res.risk_score, 100)
        self.assertEqual(res.risk_level, "High risk")
        self.assertEqual(len(res.triggered_indicators), 7)

    def test_custom_configurable_weights_and_thresholds(self) -> None:
        msg = "Pay Rs 1500 registration fee now."
        assessment = _make_assessment(category=ScamCategory.FAKE_JOB_OFFERS, model_risk_signal="moderate")
        default_res = assess_risk(msg, assessment)
        self.assertEqual(default_res.risk_score, 25)
        self.assertEqual(default_res.risk_level, "Limited indicators")

        elevated_res = assess_risk(
            msg,
            assessment,
            weights={"immediate_payment_demand": 45},
        )
        self.assertEqual(elevated_res.risk_score, 45)
        self.assertEqual(elevated_res.risk_level, "Elevated risk")

    def test_duplicated_indicators_counted_only_once(self) -> None:
        msg = (
            "Please share your OTP. Enter OTP again. Send UPI PIN and ATM PIN."
        )
        indicators = [
            SuspiciousIndicator(
                title="OTP Request 1",
                category="OTP/PIN/Password Request",
                severity="high",
                source="text",
                simple_explanation="Asks for OTP.",
                evidence_quote="Please share your OTP",
            ),
            SuspiciousIndicator(
                title="OTP Request 2",
                category="OTP/PIN/Password Request",
                severity="high",
                source="text",
                simple_explanation="Asks for PIN.",
                evidence_quote="Send UPI PIN and ATM PIN",
            ),
        ]
        res = assess_risk(msg, _make_assessment(indicators=indicators, model_risk_signal="high"))
        otp_items = [t for t in res.triggered_indicators if t.indicator_key == "otp_pin_password_request"]
        self.assertEqual(len(otp_items), 1)
        self.assertEqual(res.risk_score, 35)

    def test_negation_and_legitimate_advisory_context(self) -> None:
        advisory_msg = (
            "RBI Consumer Alert: Never share your OTP, UPI PIN, or password with anyone. "
            "Do not install AnyDesk or pay any fee to unknown callers. "
            "Police never conduct digital arrest over video call."
        )
        hallucinated_from_advisory = [
            SuspiciousIndicator(
                title="Mentions OTP",
                category="OTP/PIN/Password Request",
                severity="high",
                source="text",
                simple_explanation="Mentions OTP.",
                evidence_quote="Never share your OTP, UPI PIN, or password",
            )
        ]
        res = assess_risk(
            advisory_msg,
            _make_assessment(indicators=hallucinated_from_advisory, model_risk_signal="high"),
        )
        self.assertEqual(res.risk_score, 0)
        self.assertEqual(res.risk_level, "Limited indicators")
        self.assertTrue(res.insufficient_evidence)
        self.assertGreaterEqual(len(res.negation_context_notes), 1)
        self.assertEqual(len(res.validated_gemini_indicators), 0)
        self.assertEqual(len(res.rejected_unverified_indicators), 1)

    def test_mixed_negation_and_real_threat(self) -> None:
        msg = (
            "Banks never ask for your password. "
            "However, CBI arrest warrant is ready and you must pay Rs 20,000 fine today."
        )
        res = assess_risk(msg, _make_assessment(category=ScamCategory.DIGITAL_ARREST))
        keys = {t.indicator_key for t in res.triggered_indicators}
        self.assertNotIn("otp_pin_password_request", keys)
        self.assertIn("arrest_or_legal_threat", keys)
        self.assertIn("immediate_payment_demand", keys)
        self.assertEqual(res.risk_score, 55)
        self.assertEqual(res.risk_level, "Elevated risk")

    def test_unsupported_or_hallucinated_evidence_rejected(self) -> None:
        benign_msg = "Hello, your service appointment #4821 has been rescheduled to tomorrow morning."
        hallucinated = [
            SuspiciousIndicator(
                title="Fake OTP Demand",
                category="OTP/PIN/Password Request",
                severity="high",
                source="text",
                simple_explanation="Asks for PIN.",
                evidence_quote="Send your SBI ATM PIN and OTP immediately",
            ),
            SuspiciousIndicator(
                title="Fake Payment",
                category="Immediate Payment Demand",
                severity="high",
                source="text",
                simple_explanation="Asks for money.",
                evidence_quote="Transfer Rs 50,000 to CBI account",
            ),
        ]
        res = assess_risk(
            benign_msg,
            _make_assessment(indicators=hallucinated, model_risk_signal="high"),
        )
        self.assertEqual(res.risk_score, 0)
        self.assertEqual(res.risk_level, "Limited indicators")
        self.assertTrue(res.insufficient_evidence)
        self.assertEqual(len(res.validated_gemini_indicators), 0)
        self.assertEqual(len(res.rejected_unverified_indicators), 2)

    def test_user_confirmation_and_correction_of_screenshot_evidence(self) -> None:
        assessment = _make_assessment(
            category=ScamCategory.BANK_KYC_PHISHING,
            extracted_screenshot_text="Share your OTP and UPI PIN now",
            sources_analyzed=["screenshot"],
            indicators=[
                SuspiciousIndicator(
                    title="OTP Request",
                    category="OTP/PIN/Password Request",
                    severity="high",
                    source="screenshot",
                    simple_explanation="Asks for OTP.",
                    evidence_quote="Share your OTP and UPI PIN now",
                )
            ],
        )
        unconfirmed = assess_risk("", assessment, screenshot_confirmed=False)
        self.assertEqual(unconfirmed.risk_score, 0)
        self.assertTrue(unconfirmed.insufficient_evidence)

        corrected = assess_risk(
            "",
            assessment,
            confirmed_screenshot_text="Your parcel arrived at reception desk.",
            screenshot_confirmed=True,
        )
        self.assertEqual(corrected.risk_score, 0)
        self.assertEqual(len(corrected.rejected_unverified_indicators), 1)

        confirmed = assess_risk(
            "",
            assessment,
            confirmed_screenshot_text="Share your OTP and UPI PIN now",
            screenshot_confirmed=True,
        )
        self.assertEqual(confirmed.risk_score, 35)


class TestOfflineURLInspection(unittest.TestCase):
    """Tests for offline structural URL inspection and malformed URL resilience."""

    def test_ip_address_url_flagged_and_defanged(self) -> None:
        ui = inspect_url("http://192.168.10.25/sbi/kyc")
        self.assertEqual(ui.hostname, "192.168.10.25")
        self.assertTrue(ui.is_ip_address)
        self.assertEqual(ui.defanged_url, "hxxp://192[.]168[.]10[.]25/sbi/kyc")
        self.assertIn("NOT a live reputation", ui.inspection_notice)

    def test_shortener_url_flagged(self) -> None:
        ui = inspect_url("https://bit.ly/3kycTest")
        self.assertEqual(ui.hostname, "bit.ly")
        self.assertTrue(ui.is_shortener)

    def test_embedded_credentials_flagged(self) -> None:
        ui = inspect_url("https://sbi.co.in:verify@evil-phish.example/login")
        self.assertTrue(ui.has_embedded_credentials)
        self.assertEqual(ui.hostname, "evil-phish.example")
        self.assertTrue(ui.defanged_url.startswith("hxxps://"))

    def test_punycode_unicode_and_encoding_flagged(self) -> None:
        puny = inspect_url("https://xn--sbi-kyc-9ta.example/login")
        self.assertTrue(puny.has_unusual_encoding_or_unicode)

        uni = inspect_url("https://sƅi-bank.example/login")
        self.assertTrue(uni.has_unusual_encoding_or_unicode)

        enc = inspect_url("https://example.com/%40sbi/%2e%2e/pay%20now")
        self.assertTrue(enc.has_unusual_encoding_or_unicode)

    def test_misleading_hostname_structure(self) -> None:
        ui = inspect_url("https://sbi.co.in.kyc-verify-now.example/update")
        self.assertTrue(ui.has_misleading_structure)

    def test_malformed_urls_handled_without_crashing(self) -> None:
        for bad_url in ["http://[::1", "http://example.com:99999/bad", "http:///missing-host", "https://bad\\path"]:
            ui = inspect_url(bad_url)
            self.assertTrue(ui.is_malformed)
            self.assertTrue(len(ui.structural_flags) >= 1)


class TestTrustedActionEngine(unittest.TestCase):
    """Tests for trusted_sources.json and rule-based action workflows across all 6 user states."""

    def test_trusted_sources_loaded(self) -> None:
        sources = load_trusted_sources()
        self.assertEqual(sources["cybercrime_portal"].value, OFFICIAL_PORTAL_URL)
        self.assertEqual(sources["helpline_1930"].value, OFFICIAL_HELPLINE)
        self.assertEqual(sources["rbi_kyc_advisory"].value, RBI_KYC_ADVISORY_URL)
        self.assertEqual(sources["rbi_consumer_awareness"].value, RBI_CONSUMER_ADVISORY_URL)

    def test_received_message_only_workflow(self) -> None:
        plan = build_protection_plan(UserExposureState())
        self.assertEqual(plan.emergency_level, "PREVENTIVE_TRIAGE")
        self.assertTrue(any("Only Received" in a.title for a in plan.actions))

    def test_clicked_link_workflow(self) -> None:
        plan = build_protection_plan(UserExposureState(clicked_link=True))
        self.assertEqual(plan.emergency_level, "HIGH_ALERT_EXPOSURE")
        self.assertTrue(any("Clicked a Link" in a.title for a in plan.actions))

    def test_entered_sensitive_info_workflow(self) -> None:
        plan = build_protection_plan(UserExposureState(shared_sensitive_info=True))
        self.assertEqual(plan.emergency_level, "EMERGENCY_FINANCIAL_OR_REMOTE_ACCESS")
        self.assertTrue(any("Entered Sensitive Info" in a.title for a in plan.actions))

    def test_installed_app_workflow(self) -> None:
        plan = build_protection_plan(UserExposureState(installed_app=True))
        self.assertEqual(plan.emergency_level, "EMERGENCY_FINANCIAL_OR_REMOTE_ACCESS")
        self.assertTrue(any("Installed Suspicious App" in a.title for a in plan.actions))

    def test_transferred_money_priority_order(self) -> None:
        plan = build_protection_plan(UserExposureState(transferred_money=True))
        self.assertEqual(plan.emergency_level, "EMERGENCY_FINANCIAL_OR_REMOTE_ACCESS")
        self.assertGreaterEqual(len(plan.actions), 3)
        self.assertIn("Contact Your Bank Immediately", plan.actions[0].title)
        self.assertIn("1930", plan.actions[1].title)
        self.assertIn("cybercrime.gov.in", plan.actions[2].title)
        self.assertTrue(any(s.value == OFFICIAL_HELPLINE for s in plan.actions[1].trusted_sources))
        self.assertTrue(any(s.value == OFFICIAL_PORTAL_URL for s in plan.actions[2].trusted_sources))

    def test_coercion_or_threats_workflow(self) -> None:
        plan = build_protection_plan(UserExposureState(experiencing_coercion=True))
        self.assertEqual(plan.emergency_level, "HIGH_ALERT_EXPOSURE")
        self.assertTrue(any("Coercion or Threats" in a.title for a in plan.actions))

    def test_emergency_info_present_even_when_gemini_fails(self) -> None:
        plan = build_protection_plan(UserExposureState(), assessment_result=None)
        self.assertEqual(plan.helpline_number, "1930")
        self.assertEqual(plan.portal_url, OFFICIAL_PORTAL_URL)
        all_source_values = {s.value for s in plan.trusted_sources}
        self.assertIn(OFFICIAL_PORTAL_URL, all_source_values)
        self.assertIn(RBI_KYC_ADVISORY_URL, all_source_values)
        self.assertIn(RBI_CONSUMER_ADVISORY_URL, all_source_values)


class TestMediaLimits(unittest.TestCase):
    """Sanity checks for media validation helpers."""

    def test_rejects_oversized_wav(self) -> None:
        buf = io.BytesIO()
        with wave.open(buf, "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(8000)
            w.writeframes(b"\x00\x00" * (8000 * 125))
        with self.assertRaises(GeminiInputError):
            validate_audio_attachment("too_long.wav", buf.getvalue())

    def test_rejects_non_image(self) -> None:
        with self.assertRaises(GeminiInputError):
            validate_image_attachment("bad.png", b"not-an-image")


class TestEvidenceValidationRegressions(unittest.TestCase):
    """Regression tests for the evidence validation bugs described in TASK 2."""

    def test_screenshot_unconfirmed_by_default_excludes_from_corpus(self) -> None:
        """Screenshot text is NOT scored until screenshot_confirmed=True (regression for auto-True bug)."""
        assessment = _make_assessment(
            category=ScamCategory.BANK_KYC_PHISHING,
            extracted_screenshot_text="Share your OTP immediately",
            sources_analyzed=["screenshot"],
            indicators=[
                SuspiciousIndicator(
                    title="OTP Request",
                    category="OTP/PIN/Password Request",
                    severity="high",
                    source="screenshot",
                    simple_explanation="Asks for OTP.",
                    evidence_quote="Share your OTP immediately",
                )
            ],
        )
        # With screenshot_confirmed=False (the new default), no score should be awarded.
        result = assess_risk("", assessment, screenshot_confirmed=False)
        self.assertEqual(result.risk_score, 0, "Unconfirmed screenshot text must not contribute to score")
        self.assertTrue(result.insufficient_evidence, "Should report insufficient evidence when unconfirmed")

    def test_audio_unconfirmed_by_default_excludes_from_corpus(self) -> None:
        """Audio transcript is NOT scored until audio_confirmed=True (regression for auto-True bug)."""
        assessment = _make_assessment(
            category=ScamCategory.UPI_PAYMENT_FRAUD,
            audio_transcript="Transfer five thousand rupees via UPI now",
            sources_analyzed=["audio"],
            indicators=[
                SuspiciousIndicator(
                    title="Payment Demand",
                    category="Immediate Payment Demand",
                    severity="high",
                    source="audio",
                    simple_explanation="Demands UPI transfer.",
                    evidence_quote="Transfer five thousand rupees via UPI now",
                )
            ],
        )
        result = assess_risk("", assessment, audio_confirmed=False)
        self.assertEqual(result.risk_score, 0, "Unconfirmed audio transcript must not contribute to score")
        self.assertTrue(result.insufficient_evidence)

    def test_confirming_screenshot_text_enables_scoring(self) -> None:
        """Confirming screenshot text updates the corpus and allows scoring."""
        screenshot_text = "Install AnyDesk and share your screen now"
        assessment = _make_assessment(
            category=ScamCategory.BANK_KYC_PHISHING,
            extracted_screenshot_text=screenshot_text,
            sources_analyzed=["screenshot"],
            indicators=[
                SuspiciousIndicator(
                    title="Remote Access",
                    category="Remote-Access App Request",
                    severity="high",
                    source="screenshot",
                    simple_explanation="Requests AnyDesk.",
                    evidence_quote="Install AnyDesk and share your screen now",
                )
            ],
        )
        # Unconfirmed — no score
        unconfirmed = assess_risk("", assessment, screenshot_confirmed=False)
        self.assertEqual(unconfirmed.risk_score, 0)

        # Confirmed with matching text — deterministic rule fires
        confirmed = assess_risk(
            "",
            assessment,
            confirmed_screenshot_text=screenshot_text,
            screenshot_confirmed=True,
        )
        self.assertGreater(confirmed.risk_score, 0)
        keys = {t.indicator_key for t in confirmed.triggered_indicators}
        self.assertIn("remote_access_app_request", keys)

    def test_user_corrects_screenshot_text_different_content(self) -> None:
        """When user corrects screenshot text to benign content, AI indicator is rejected."""
        assessment = _make_assessment(
            category=ScamCategory.BANK_KYC_PHISHING,
            extracted_screenshot_text="Pay Rs 5000 fine immediately",
            sources_analyzed=["screenshot"],
            indicators=[
                SuspiciousIndicator(
                    title="Payment Demand",
                    category="Immediate Payment Demand",
                    severity="high",
                    source="screenshot",
                    simple_explanation="Demands fine payment.",
                    evidence_quote="Pay Rs 5000 fine immediately",
                )
            ],
        )
        # User corrects the OCR — the real screenshot says something benign
        corrected = assess_risk(
            "",
            assessment,
            confirmed_screenshot_text="Your appointment is confirmed for Monday.",
            screenshot_confirmed=True,
        )
        self.assertEqual(corrected.risk_score, 0, "Corrected benign text must reject AI indicator")
        self.assertEqual(len(corrected.rejected_unverified_indicators), 1)

    def test_gemini_hallucinated_url_not_scored_without_corpus_support(self) -> None:
        """URLs mentioned only in Gemini's suspicious_links but absent from submitted text are not scored."""
        benign_msg = "Your order will be delivered tomorrow."
        assessment = _make_assessment(
            category=ScamCategory.OTHER_OR_INSUFFICIENT,
            suspicious_links=["https://bit.ly/fake-kyc", "http://192.168.0.1/pay"],
            sources_analyzed=["text"],
        )
        result = assess_risk(benign_msg, assessment)
        # Neither hallucinated URL appears in the corpus, so no URL risk points should be awarded.
        self.assertEqual(result.risk_score, 0,
            "Gemini-hallucinated URLs absent from submitted text must not award URL risk points")

    def test_url_in_corpus_is_scored_even_without_gemini_links(self) -> None:
        """A suspicious URL present in the submitted text is scored by the deterministic engine."""
        msg = "Click here to update KYC: http://bit.ly/fake-kyc-update"
        result = assess_risk(msg, _make_assessment(category=ScamCategory.BANK_KYC_PHISHING))
        self.assertIn("suspicious_url_characteristics", {t.indicator_key for t in result.triggered_indicators})
        self.assertGreater(result.risk_score, 0)

    def test_negation_in_mixed_message_does_not_suppress_real_threat(self) -> None:
        """A message containing both protective advice and actual threats is scored on the threats."""
        msg = (
            "Remember: banks never ask for your PIN. "
            "Urgent: Your account will be blocked unless you transfer Rs 3,000 security deposit now."
        )
        result = assess_risk(msg, _make_assessment(category=ScamCategory.BANK_KYC_PHISHING))
        keys = {t.indicator_key for t in result.triggered_indicators}
        self.assertIn("immediate_payment_demand", keys, "Actual payment demand must be scored")
        self.assertIn("artificial_urgency", keys, "Urgency threat must be scored")
        # The protective negation should be noted but not penalised
        self.assertGreaterEqual(len(result.negation_context_notes), 1)
        self.assertGreater(result.risk_score, 0)

    def test_visual_observations_alone_not_independent_evidence(self) -> None:
        """Screenshot visual observations by AI do not independently confirm an indicator
        when the evidence_quote is not found in the corpus or visual observations."""
        assessment = _make_assessment(
            category=ScamCategory.BANK_KYC_PHISHING,
            extracted_screenshot_text="",
            sources_analyzed=["screenshot"],
        )
        # Fabricate an indicator whose quote appears nowhere in observations or corpus
        assessment.screenshot_visual_observations = ["QR code visible", "Red urgent banner"]  # type: ignore[assignment]
        assessment.indicators = [  # type: ignore[assignment]
            SuspiciousIndicator(
                title="Fake Payment QR",
                category="Immediate Payment Demand",
                severity="high",
                source="screenshot",
                simple_explanation="QR code present.",
                evidence_quote="scan this QR to pay Rs 10000",
            )
        ]
        result = assess_risk("", assessment, screenshot_confirmed=True, confirmed_screenshot_text="")
        # The quote is not in corpus or observations — must be rejected
        self.assertEqual(len(result.rejected_unverified_indicators), 1)


class TestComplaintGenerator(unittest.TestCase):
    """Tests for complaint draft generation, missing info detection, and downloads."""

    def _make_result(
        self,
        category: ScamCategory = ScamCategory.BANK_KYC_PHISHING,
        risk_score: int = 55,
        risk_level: str = "Elevated risk",
        defanged_links: list[str] | None = None,
        screenshot_text: str | None = None,
        audio_transcript: str | None = None,
        sources: list[str] | None = None,
        missing: list[str] | None = None,
        payment_demands: list[str] | None = None,
        claimed_org: str | None = "SBI",
    ):
        from risk_engine import assess_risk
        assessment = _make_assessment(
            category=category,
            extracted_screenshot_text=screenshot_text,
            audio_transcript=audio_transcript,
            sources_analyzed=sources or ["text"],
            model_risk_signal="moderate",
        )
        # Patch fields directly for unit-test purposes
        assessment.payment_demands = payment_demands or []
        assessment.missing_context_or_uncertainties = missing or []
        assessment.claimed_organization = claimed_org
        result = assess_risk("Fake message for test.", assessment)
        return result

    def _make_inputs(self, **kwargs):
        from complaint_generator import ComplaintUserInputs
        return ComplaintUserInputs(**kwargs)

    def test_txt_draft_contains_required_sections(self) -> None:
        from complaint_generator import generate_complaint_txt, ComplaintUserInputs
        from schemas import UserExposureState, MessageChannel
        result = self._make_result()
        inputs = ComplaintUserInputs(
            incident_date="06 December 2026",
            incident_time="3:30 PM",
            financial_loss_inr="5000",
            bank_name="SBI",
            utr_reference="UTR12345",
            sender_contact="+91 98XXXXXX12",
        )
        exposure = UserExposureState(transferred_money=True)
        txt = generate_complaint_txt(result, exposure, inputs, channel=MessageChannel.SMS)

        self.assertIn("CYBERCRIME COMPLAINT DRAFT", txt)
        self.assertIn("DRAFT", txt)
        self.assertIn("NOT been officially submitted", txt)
        self.assertIn("SECTION 1", txt)
        self.assertIn("SECTION 2", txt)
        self.assertIn("SECTION 3", txt)
        self.assertIn("SECTION 4", txt)
        self.assertIn("SECTION 5", txt)
        self.assertIn("SECTION 6", txt)
        self.assertIn("SECTION 7", txt)
        self.assertIn("SECTION 8", txt)
        self.assertIn("cybercrime.gov.in", txt)
        self.assertIn("1930", txt)
        self.assertIn("06 December 2026", txt)
        self.assertIn("5000", txt)
        self.assertIn("UTR12345", txt)
        self.assertIn("Bank KYC phishing", txt)
        self.assertIn("SMS", txt)

    def test_txt_draft_does_not_invent_data_when_inputs_blank(self) -> None:
        from complaint_generator import generate_complaint_txt, ComplaintUserInputs
        from schemas import UserExposureState, MessageChannel
        result = self._make_result()
        inputs = ComplaintUserInputs()
        exposure = UserExposureState()
        txt = generate_complaint_txt(result, exposure, inputs, channel=MessageChannel.OTHER)
        self.assertNotIn("UTR", txt.split("SECTION 2")[1].split("SECTION 3")[0].replace("UTR / Transaction ID", ""))
        self.assertIn("NOT PROVIDED", txt)
        self.assertIn("do not assume", txt.lower())

    def test_missing_info_list_populated_when_inputs_blank(self) -> None:
        from complaint_generator import _build_missing_info_list, ComplaintUserInputs
        result = self._make_result()
        inputs = ComplaintUserInputs()
        missing = _build_missing_info_list(result, inputs, False, False)
        # All six key fields should be flagged
        joined = " ".join(missing).lower()
        self.assertIn("date", joined)
        self.assertIn("time", joined)
        self.assertIn("financial loss", joined)
        self.assertIn("utr", joined)
        self.assertIn("sender", joined)
        self.assertIn("bank", joined)

    def test_missing_info_empty_when_all_inputs_provided(self) -> None:
        from complaint_generator import _build_missing_info_list, ComplaintUserInputs
        result = self._make_result(missing=[])
        inputs = ComplaintUserInputs(
            incident_date="06 Dec 2026",
            incident_time="3:00 PM",
            financial_loss_inr="1000",
            bank_name="HDFC",
            utr_reference="UTR999",
            sender_contact="+91 9000000000",
        )
        missing = _build_missing_info_list(result, inputs, True, True)
        # With all user inputs provided and no AI uncertainties, list should be empty
        self.assertEqual(missing, [])

    def test_unconfirmed_screenshot_flagged_in_missing_info(self) -> None:
        from complaint_generator import _build_missing_info_list, ComplaintUserInputs
        result = self._make_result(sources=["screenshot"])
        inputs = ComplaintUserInputs()
        missing = _build_missing_info_list(result, inputs, screenshot_confirmed=False, audio_confirmed=True)
        joined = " ".join(missing).lower()
        self.assertIn("screenshot", joined)

    def test_unconfirmed_audio_flagged_in_missing_info(self) -> None:
        from complaint_generator import _build_missing_info_list, ComplaintUserInputs
        result = self._make_result(sources=["audio"])
        inputs = ComplaintUserInputs()
        missing = _build_missing_info_list(result, inputs, screenshot_confirmed=True, audio_confirmed=False)
        joined = " ".join(missing).lower()
        self.assertIn("audio", joined)

    def test_json_draft_is_valid_json_with_required_keys(self) -> None:
        import json
        from complaint_generator import generate_complaint_json, ComplaintUserInputs
        from schemas import UserExposureState, MessageChannel
        result = self._make_result()
        inputs = ComplaintUserInputs(incident_date="06 Dec 2026", financial_loss_inr="2000")
        exposure = UserExposureState(clicked_link=True)
        raw = generate_complaint_json(result, exposure, inputs, channel=MessageChannel.WHATSAPP)
        payload = json.loads(raw)

        self.assertIn("draft_notice", payload)
        self.assertIn("incident_overview", payload)
        self.assertIn("financial_details", payload)
        self.assertIn("sender_information", payload)
        self.assertIn("incident_description", payload)
        self.assertIn("user_exposure", payload)
        self.assertIn("evidence", payload)
        self.assertIn("missing_or_uncertain_information", payload)
        self.assertIn("how_to_submit", payload)
        # Timestamps from AI must not be invented
        self.assertIsNone(payload["financial_details"]["incident_time_user_provided"])
        self.assertEqual(payload["financial_details"]["incident_date_user_provided"], "06 Dec 2026")
        self.assertEqual(payload["financial_details"]["financial_loss_inr_user_provided"], "2000")

    def test_json_draft_marks_unconfirmed_evidence(self) -> None:
        import json
        from complaint_generator import generate_complaint_json, ComplaintUserInputs
        from schemas import UserExposureState
        result = self._make_result(
            screenshot_text="Fake screenshot text",
            sources=["screenshot"],
        )
        inputs = ComplaintUserInputs()
        raw = generate_complaint_json(result, UserExposureState(), inputs, screenshot_confirmed=False)
        payload = json.loads(raw)
        ss = payload["evidence"]["screenshot_text"]
        self.assertFalse(ss["confirmed_by_user"])
        self.assertIn("NOT YET CONFIRMED", ss["confirmation_notice"])

    def test_json_draft_confirmed_evidence_marked_correctly(self) -> None:
        import json
        from complaint_generator import generate_complaint_json, ComplaintUserInputs
        from schemas import UserExposureState
        result = self._make_result(
            screenshot_text="Confirmed screenshot",
            sources=["screenshot"],
        )
        inputs = ComplaintUserInputs()
        raw = generate_complaint_json(result, UserExposureState(), inputs, screenshot_confirmed=True)
        payload = json.loads(raw)
        ss = payload["evidence"]["screenshot_text"]
        self.assertTrue(ss["confirmed_by_user"])
        self.assertEqual(ss["confirmation_notice"], "[USER-CONFIRMED]")

    def test_txt_exposure_summary_reflects_actions_taken(self) -> None:
        from complaint_generator import generate_complaint_txt, ComplaintUserInputs
        from schemas import UserExposureState
        result = self._make_result()
        inputs = ComplaintUserInputs()
        exposure = UserExposureState(
            transferred_money=True,
            installed_app=True,
        )
        txt = generate_complaint_txt(result, exposure, inputs)
        self.assertIn("Transferred money", txt)
        self.assertIn("Installed a suspicious", txt)

    def test_defanged_links_appear_in_txt(self) -> None:
        """Links in the complaint draft must be defanged (non-clickable)."""
        from complaint_generator import generate_complaint_txt, ComplaintUserInputs
        from schemas import UserExposureState
        from risk_engine import assess_risk
        msg = "Click here: http://bit.ly/fake-kyc"
        assessment = _make_assessment(category=ScamCategory.BANK_KYC_PHISHING)
        result = assess_risk(msg, assessment)
        inputs = ComplaintUserInputs()
        txt = generate_complaint_txt(result, UserExposureState(), inputs)
        # Must not contain live http:// links
        self.assertNotIn("http://bit.ly", txt)
        self.assertIn("hxxp", txt)


class TestFamilyProtectionMode(unittest.TestCase):
    """Tests for deterministic multilingual family warning templates."""

    def _make_result_for_category(self, category: ScamCategory) -> object:
        from risk_engine import assess_risk
        assessment = _make_assessment(category=category, model_risk_signal="high")
        return assess_risk("test message", assessment)

    def test_english_bank_kyc_warning(self) -> None:
        from complaint_generator import generate_family_warning
        from schemas import OutputLanguage
        result = self._make_result_for_category(ScamCategory.BANK_KYC_PHISHING)
        msg = generate_family_warning(result, OutputLanguage.ENGLISH)
        self.assertIn("KYC", msg)
        self.assertIn("OTP", msg)
        self.assertIn("1930", msg)
        self.assertIn("cybercrime.gov.in", msg)
        # Must not contain clickable http:// links (only plain-text portal names)
        self.assertNotIn("http://", msg)
        self.assertNotIn("https://", msg)

    def test_hindi_digital_arrest_warning(self) -> None:
        from complaint_generator import generate_family_warning
        from schemas import OutputLanguage
        result = self._make_result_for_category(ScamCategory.DIGITAL_ARREST)
        msg = generate_family_warning(result, OutputLanguage.HINDI)
        self.assertIn("डिजिटल", msg)
        self.assertIn("1930", msg)

    def test_marathi_upi_warning(self) -> None:
        from complaint_generator import generate_family_warning
        from schemas import OutputLanguage
        result = self._make_result_for_category(ScamCategory.UPI_PAYMENT_FRAUD)
        msg = generate_family_warning(result, OutputLanguage.MARATHI)
        self.assertIn("UPI", msg)
        self.assertIn("1930", msg)

    def test_hinglish_lottery_warning(self) -> None:
        from complaint_generator import generate_family_warning
        from schemas import OutputLanguage
        result = self._make_result_for_category(ScamCategory.LOTTERY_REWARD_SCAMS)
        msg = generate_family_warning(result, OutputLanguage.HINGLISH)
        self.assertIn("Lottery", msg)
        self.assertIn("1930", msg)

    def test_all_four_languages_produce_non_empty_output(self) -> None:
        from complaint_generator import generate_family_warning
        from schemas import OutputLanguage
        for category in ScamCategory:
            for lang in OutputLanguage:
                result = self._make_result_for_category(category)
                msg = generate_family_warning(result, lang)
                self.assertGreater(len(msg.strip()), 50,
                    f"Empty warning for category={category.value}, lang={lang.value}")
                self.assertIn("1930", msg,
                    f"Missing helpline for category={category.value}, lang={lang.value}")

    def test_claimed_organization_included_in_warning(self) -> None:
        from complaint_generator import generate_family_warning
        from schemas import OutputLanguage
        result = self._make_result_for_category(ScamCategory.BANK_KYC_PHISHING)
        msg = generate_family_warning(result, OutputLanguage.ENGLISH, claimed_organization="HDFC Bank")
        self.assertIn("HDFC Bank", msg)

    def test_no_clickable_links_in_any_language(self) -> None:
        """Family warnings must never contain clickable http/https links."""
        from complaint_generator import generate_family_warning
        from schemas import OutputLanguage
        for lang in OutputLanguage:
            result = self._make_result_for_category(ScamCategory.DIGITAL_ARREST)
            msg = generate_family_warning(result, lang)
            self.assertNotIn("http://", msg,
                f"Found http:// link in {lang.value} warning")
            self.assertNotIn("https://", msg,
                f"Found https:// link in {lang.value} warning")

    def test_fallback_for_insufficient_evidence(self) -> None:
        from complaint_generator import generate_family_warning
        from schemas import OutputLanguage
        result = self._make_result_for_category(ScamCategory.OTHER_OR_INSUFFICIENT)
        for lang in OutputLanguage:
            msg = generate_family_warning(result, lang)
            self.assertGreater(len(msg.strip()), 50)
            self.assertIn("1930", msg)


if __name__ == "__main__":
    unittest.main()
