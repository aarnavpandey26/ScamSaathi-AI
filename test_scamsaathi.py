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
        from complaint_generator import ComplaintUserInputs, generate_complaint_txt
        from schemas import MessageChannel, UserExposureState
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
        from complaint_generator import ComplaintUserInputs, generate_complaint_txt
        from schemas import MessageChannel, UserExposureState
        result = self._make_result()
        inputs = ComplaintUserInputs()
        exposure = UserExposureState()
        txt = generate_complaint_txt(result, exposure, inputs, channel=MessageChannel.OTHER)
        self.assertNotIn("UTR", txt.split("SECTION 2")[1].split("SECTION 3")[0].replace("UTR / Transaction ID", ""))
        self.assertIn("NOT PROVIDED", txt)
        self.assertIn("do not assume", txt.lower())

    def test_missing_info_list_populated_when_inputs_blank(self) -> None:
        from complaint_generator import ComplaintUserInputs, _build_missing_info_list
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
        from complaint_generator import ComplaintUserInputs, _build_missing_info_list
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
        from complaint_generator import ComplaintUserInputs, _build_missing_info_list
        result = self._make_result(sources=["screenshot"])
        inputs = ComplaintUserInputs()
        missing = _build_missing_info_list(result, inputs, screenshot_confirmed=False, audio_confirmed=True)
        joined = " ".join(missing).lower()
        self.assertIn("screenshot", joined)

    def test_unconfirmed_audio_flagged_in_missing_info(self) -> None:
        from complaint_generator import ComplaintUserInputs, _build_missing_info_list
        result = self._make_result(sources=["audio"])
        inputs = ComplaintUserInputs()
        missing = _build_missing_info_list(result, inputs, screenshot_confirmed=True, audio_confirmed=False)
        joined = " ".join(missing).lower()
        self.assertIn("audio", joined)

    def test_json_draft_is_valid_json_with_required_keys(self) -> None:
        import json

        from complaint_generator import ComplaintUserInputs, generate_complaint_json
        from schemas import MessageChannel, UserExposureState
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

        from complaint_generator import ComplaintUserInputs, generate_complaint_json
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

        from complaint_generator import ComplaintUserInputs, generate_complaint_json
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
        from complaint_generator import ComplaintUserInputs, generate_complaint_txt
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
        from complaint_generator import ComplaintUserInputs, generate_complaint_txt
        from risk_engine import assess_risk
        from schemas import UserExposureState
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


class TestPerformanceAndStateRegressions(unittest.TestCase):
    """Regression tests for Streamlit session caching, lazy fallbacks, immutability, and client reuse."""

    def test_trusted_sources_cached_and_caller_mutation_isolated(self) -> None:
        from pydantic import ValidationError

        s1 = load_trusted_sources()
        helpline_ref = s1["helpline_1930"]
        with self.assertRaises(ValidationError):
            helpline_ref.value = "9999"  # type: ignore[misc]

        s1.clear()
        s2 = load_trusted_sources()
        self.assertIn("helpline_1930", s2)
        self.assertEqual(s2["helpline_1930"].value, OFFICIAL_HELPLINE)

    def test_prepared_corpus_skips_tokenization_on_exact_match_and_caches_tokens(self) -> None:
        from risk_engine import _PreparedCorpus

        prepared = _PreparedCorpus("Urgent notice: share your OTP 123456 immediately.")
        self.assertTrue(prepared.matches_quote("share your OTP"))
        self.assertIsNone(prepared._tokens, "Exact substring match must not allocate token set")

        self.assertTrue(prepared.matches_quote("Urgent notice share OTP immediately"))
        first_tokens_obj = prepared._tokens
        self.assertIsNotNone(first_tokens_obj)

        self.assertFalse(prepared.matches_quote("completely unrelated lottery winner phrase"))
        self.assertIs(prepared._tokens, first_tokens_obj, "Token set must be reused across checks")

    def test_detect_deterministic_flags_reuses_precomputed_urls(self) -> None:
        from unittest.mock import patch

        import risk_engine

        text = "Pay Rs 5000 fine immediately at http://bit.ly/fakekyc"
        pre_urls = risk_engine.inspect_urls_in_text(text)
        with patch.object(risk_engine, "inspect_urls_in_text", wraps=risk_engine.inspect_urls_in_text) as spy:
            flags = risk_engine.detect_deterministic_flags(text, precomputed_urls=pre_urls)
            self.assertEqual(spy.call_count, 0)
        self.assertTrue(any("bit[.]ly" in f for f in flags))

    def test_genai_client_reused_with_bounded_timeout_and_closed_cleanly(self) -> None:
        from unittest.mock import MagicMock, patch

        import gemini_service

        gemini_service.close_cached_clients()
        fake_client = MagicMock()
        raw_secret = "AIzaSyUnitTestSecretKeyDoNotStorePlain"
        try:
            with patch.object(gemini_service.genai, "Client", return_value=fake_client) as mock_cls:
                c1 = gemini_service._get_genai_client(raw_secret)
                c2 = gemini_service._get_genai_client(raw_secret)
                self.assertIs(c1, c2)
                self.assertEqual(mock_cls.call_count, 1)
                _, kwargs = mock_cls.call_args
                self.assertEqual(kwargs["http_options"].timeout, gemini_service.DEFAULT_HTTP_TIMEOUT_MS)
                for key_tuple in gemini_service._CLIENT_CACHE:
                    self.assertNotIn(raw_secret, key_tuple[0])

            gemini_service.close_cached_clients()
            fake_client.close.assert_called_once()
            self.assertEqual(len(gemini_service._CLIENT_CACHE), 0)
        finally:
            gemini_service.close_cached_clients()

    def test_session_media_cache_avoids_revalidation_and_evicts_stale_uploads(self) -> None:
        from unittest.mock import patch

        from PIL import Image

        import app as app_mod

        img_buf = io.BytesIO()
        Image.new("RGB", (64, 64), color=(10, 20, 30)).save(img_buf, format="PNG")
        img_upload = io.BytesIO(img_buf.getvalue())
        img_upload.name = "test_shot.png"  # type: ignore[attr-defined]

        wav_buf = io.BytesIO()
        with wave.open(wav_buf, "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(8000)
            w.writeframes(b"\x01\x00" * 16000)
        wav_upload = io.BytesIO(wav_buf.getvalue())
        wav_upload.name = "test_voice.wav"  # type: ignore[attr-defined]

        fake_state: dict[str, object] = {}
        with (
            patch.object(app_mod.st, "session_state", fake_state),
            patch.object(app_mod, "validate_image_attachment", wraps=app_mod.validate_image_attachment) as img_spy,
            patch.object(app_mod, "validate_audio_attachment", wraps=app_mod.validate_audio_attachment) as aud_spy,
        ):
            imgs1, auds1, errs1, _ = app_mod._collect_validated_media([img_upload], None, wav_upload, None)
            self.assertEqual(errs1, [])
            self.assertEqual(len(imgs1), 1)
            self.assertEqual(len(auds1), 1)
            self.assertEqual(img_spy.call_count, 1)
            self.assertEqual(aud_spy.call_count, 1)

            # Second rerun with unchanged uploads must reuse session cache (0 re-validations)
            imgs2, auds2, errs2, _ = app_mod._collect_validated_media([img_upload], None, wav_upload, None)
            self.assertEqual(errs2, [])
            self.assertIs(imgs1[0], imgs2[0])
            self.assertIs(auds1[0], auds2[0])
            self.assertEqual(img_spy.call_count, 1)
            self.assertEqual(aud_spy.call_count, 1)

            # Removing uploads must immediately evict cached media from session memory
            app_mod._collect_validated_media([], None, None, None)
            self.assertEqual(len(fake_state["validated_media_cache"]), 0)  # type: ignore[arg-type]

    def test_protection_plan_and_risk_rescore_skip_unchanged_inputs(self) -> None:
        from unittest.mock import patch

        import app as app_mod

        assessment = _make_assessment(
            category=ScamCategory.BANK_KYC_PHISHING,
            extracted_screenshot_text="Share your OTP now",
            sources_analyzed=["screenshot"],
        )
        initial_res = assess_risk("", assessment, screenshot_confirmed=False)
        fake_state: dict[str, object] = {
            "assessment_result": initial_res,
            "last_analyzed_text": "",
            "confirmed_screenshot_text": "Share your OTP now",
            "confirmed_audio_transcript": "",
            "screenshot_confirmed": False,
            "audio_confirmed": True,
            "last_risk_signature": app_mod._compute_risk_signature(
                "", assessment, "Share your OTP now", "", False, True
            ),
            "cached_protection_plan": None,
            "cached_protection_plan_key": None,
        }

        with (
            patch.object(app_mod.st, "session_state", fake_state),
            patch.object(app_mod, "build_protection_plan", wraps=app_mod.build_protection_plan) as plan_spy,
            patch.object(app_mod, "assess_risk", wraps=app_mod.assess_risk) as risk_spy,
        ):
            exp = UserExposureState(clicked_link=True)
            p1 = app_mod._get_or_build_protection_plan(exp, initial_res)
            p2 = app_mod._get_or_build_protection_plan(exp, initial_res)
            self.assertIs(p1, p2)
            self.assertEqual(plan_spy.call_count, 1)

            # Unchanged confirmation state skips assess_risk
            app_mod._reevaluate_with_confirmed_evidence()
            self.assertEqual(risk_spy.call_count, 0)

            # Confirming screenshot triggers assess_risk and invalidates cached plan
            fake_state["screenshot_confirmed"] = True
            app_mod._reevaluate_with_confirmed_evidence()
            self.assertEqual(risk_spy.call_count, 1)
            self.assertIsNone(fake_state["cached_protection_plan"])

    def test_duplicate_analyze_skips_gemini_and_lazy_fallback_runs_only_on_error(self) -> None:
        from unittest.mock import patch

        import app as app_mod
        from gemini_service import GeminiNetworkError
        from schemas import MessageChannel, OutputLanguage

        fake_state: dict[str, object] = {}
        mock_assm = _make_assessment(category=ScamCategory.BANK_KYC_PHISHING, model_risk_signal="high")

        with patch.object(app_mod.st, "session_state", fake_state):
            app_mod._init_session_state()
            fake_state["selected_channel"] = MessageChannel.SMS.value
            fake_state["output_language"] = OutputLanguage.ENGLISH.value

            with (
                patch.object(app_mod, "analyze_suspicious_submission", return_value=mock_assm) as gem_spy,
                patch.object(app_mod, "detect_deterministic_flags", wraps=app_mod.detect_deterministic_flags) as fb_spy,
            ):
                msg = "Pay Rs 5000 fine at http://bit.ly/fakekyc"
                app_mod._handle_analysis_submission(msg, [], [], [], ())
                app_mod._handle_analysis_submission(msg, [], [], [], ())
                self.assertEqual(gem_spy.call_count, 1, "Identical consecutive Analyze click must not re-call Gemini")
                self.assertEqual(fb_spy.call_count, 0, "Fallback scan must not run when Gemini succeeds")

            # On Gemini failure, lazy fallback must populate flags and URLs
            with (
                patch.object(app_mod, "analyze_suspicious_submission", side_effect=GeminiNetworkError("offline")),
                patch.object(app_mod, "inspect_urls_in_text", wraps=app_mod.inspect_urls_in_text) as url_spy,
            ):
                app_mod._handle_analysis_submission("Click http://bit.ly/offlinecheck", [], [], [], ())
                self.assertEqual(url_spy.call_count, 1, "Fallback must inspect URLs only once")
                self.assertTrue(len(fake_state["local_fallback_urls"]) == 1)  # type: ignore[arg-type]

            # Reset clears all sensitive & derived keys including cg_* form fields
            fake_state["cg_utr"] = "UTR999999"
            fake_state["cg_sender"] = "+919999999999"
            fake_state["validated_media_cache"] = {"dummy": object()}
            app_mod._clear_session()
            self.assertEqual(fake_state["cg_utr"], "")
            self.assertEqual(fake_state["cg_sender"], "")
            self.assertEqual(fake_state["validated_media_cache"], {})
            self.assertIsNone(fake_state["assessment_result"])

    def test_complaint_draft_uses_user_edited_confirmed_media_text(self) -> None:
        import json

        from complaint_generator import (
            ComplaintUserInputs,
            generate_complaint_json,
            generate_complaint_txt,
        )

        assm = _make_assessment(
            category=ScamCategory.BANK_KYC_PHISHING,
            extracted_screenshot_text="RAW_OCR_MISTAKE_TEXT",
            sources_analyzed=["screenshot"],
        )
        res = assess_risk("", assm, confirmed_screenshot_text="USER_CORRECTED_SCREENSHOT_TEXT", screenshot_confirmed=True)
        txt = generate_complaint_txt(
            res,
            UserExposureState(),
            ComplaintUserInputs(),
            screenshot_confirmed=True,
            confirmed_screenshot_text="USER_CORRECTED_SCREENSHOT_TEXT",
        )
        raw_json = generate_complaint_json(
            res,
            UserExposureState(),
            ComplaintUserInputs(),
            screenshot_confirmed=True,
            confirmed_screenshot_text="USER_CORRECTED_SCREENSHOT_TEXT",
        )
        self.assertIn("USER_CORRECTED_SCREENSHOT_TEXT", txt)
        self.assertNotIn("RAW_OCR_MISTAKE_TEXT", txt)
        self.assertEqual(json.loads(raw_json)["evidence"]["screenshot_text"]["content"], "USER_CORRECTED_SCREENSHOT_TEXT")


if __name__ == "__main__":
    unittest.main()
