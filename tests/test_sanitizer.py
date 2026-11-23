"""Tests for the PII Redactor sanitizer and detection rules."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.sanitizer import Sanitizer, sanitize  # noqa: E402
from src.rules import (  # noqa: E402
    mask_credit_cards,
    mask_phone_numbers,
    mask_aadhaar_numbers,
    mask_passport_numbers,
    detect_person_names,
    mask_person_names,
    _luhn_valid,
    _verhoeff_valid,
    VALID_COUNTRIES,
    COUNTRY_LABELS,
    DEFAULT_COUNTRY_CODE,
)
from app import app  # noqa: E402


# ── Configuration tests ──
def test_valid_countries():
    assert "IN" in VALID_COUNTRIES
    assert "US" in VALID_COUNTRIES
    assert "GB" in VALID_COUNTRIES
    assert "CA" in VALID_COUNTRIES
    assert "AU" in VALID_COUNTRIES
    assert "DE" in VALID_COUNTRIES
    assert "FR" in VALID_COUNTRIES
    assert "AE" in VALID_COUNTRIES
    assert len(VALID_COUNTRIES) == 8


def test_default_country_is_india():
    assert DEFAULT_COUNTRY_CODE == "IN"


def test_country_labels():
    assert "🇮🇳" in COUNTRY_LABELS["IN"]
    assert "🇺🇸" in COUNTRY_LABELS["US"]
    assert "+91" in COUNTRY_LABELS["IN"]
    assert "+1" in COUNTRY_LABELS["US"]


# ── Existing credit card tests ──
def test_mask_credit_card():
    s = Sanitizer(country_code="US")
    out = s.sanitize("card 4111111111111111")
    assert "4111111111111111" not in out
    assert out.endswith("1111")


def test_mask_phone():
    s = Sanitizer(country_code="US")
    out = s.sanitize("call 555-123-4567")
    assert "555-123-4567" not in out
    assert "67" in out


def test_no_change_for_clean_text():
    s = Sanitizer()
    assert s.sanitize("great service") == "great service"


def test_add_rule():
    s = Sanitizer()
    s.add_rule("code", lambda t: t.replace("SECRET123", "*****"))
    assert s.sanitize("code SECRET123") == "code *****"


# ── NEW: Phone number masking — last 2 digits only ──
def test_phone_shows_last_2_digits_only():
    s = Sanitizer(country_code="US")
    out = s.sanitize("call 555-123-4567")
    assert "555-123-4567" not in out
    assert out.endswith("67")
    digits_in_out = [ch for ch in out if ch.isdigit()]
    assert digits_in_out == ["6", "7"]


def test_phone_india_default_country():
    s = Sanitizer(country_code="IN")
    out = s.sanitize("My number is +91 98765 43210")
    assert "9876543210" not in out
    assert out.endswith("10")


def test_phone_usa_country():
    s = Sanitizer(country_code="US")
    out = s.sanitize("Call (555) 123-4567")
    assert "(555) 123-4567" not in out
    assert out.endswith("67")


def test_phone_uk_country():
    s = Sanitizer(country_code="GB")
    out = s.sanitize("Ring +44 20 7946 0958")
    assert "+44 20 7946 0958" not in out
    assert out.endswith("58")


def test_phone_germany_country():
    s = Sanitizer(country_code="DE")
    out = s.sanitize("Nummer +49 30 12345678")
    assert "+49 30 12345678" not in out
    assert out.endswith("78")


def test_phone_france_country():
    s = Sanitizer(country_code="FR")
    out = s.sanitize("Tel +33 1 42 68 53 41")
    assert "+33 1 42 68 53 41" not in out
    assert out.endswith("41")


def test_phone_ae_country():
    s = Sanitizer(country_code="AE")
    out = s.sanitize("Phone +971 4 123 4567")
    assert "+971 4 123 4567" not in out
    assert out.endswith("67")


def test_phone_australia_country():
    s = Sanitizer(country_code="AU")
    out = s.sanitize("Call 0412 345 678")
    assert "0412345678" not in out
    assert out.endswith("78")


def test_phone_canada_country():
    s = Sanitizer(country_code="CA")
    out = s.sanitize("Call (416) 555-7890")
    assert "(416) 555-7890" not in out
    assert out.endswith("90")


# ── NEW: Credit card masking with spaces/hyphens/Luhn ──
def test_credit_card_with_spaces():
    out = mask_credit_cards("Card 4111 1111 1111 1111")
    assert "4111 1111 1111 1111" not in out
    assert out.endswith("1111")


def test_credit_card_with_hyphens():
    out = mask_credit_cards("Card 4111-1111-1111-1111")
    assert "4111-1111-1111-1111" not in out
    assert out.endswith("1111")


def test_credit_card_mixed_separators():
    out = mask_credit_cards("Card 4111 1111-1111 1111")
    assert "4111 1111-1111 1111" not in out
    assert out.endswith("1111")


def test_credit_card_only_last_4_visible():
    out = mask_credit_cards("Card 4111111111111111")
    digits = [ch for ch in out if ch.isdigit()]
    assert digits == ["1", "1", "1", "1"]


def test_credit_card_13_digits():
    out = mask_credit_cards("Card 4222222222222")
    assert "4222222222222" not in out
    assert out.endswith("2222")


def test_credit_card_19_digits():
    out = mask_credit_cards("Card 4222222222222222224")
    assert "4222222222222222224" not in out
    assert out.endswith("2224")


# ── NEW: Luhn validation ──
def test_luhn_valid_number():
    assert _luhn_valid("4111111111111111") is True


def test_luhn_invalid_number():
    assert _luhn_valid("4111111111111112") is False


def test_credit_card_luhn_valid_masked():
    out = mask_credit_cards("Card 4111111111111111")
    assert "4111111111111111" not in out
    assert out.endswith("1111")


def test_credit_card_luhn_invalid_not_masked():
    out = mask_credit_cards("Card 4111111111111112")
    assert "4111111111111112" in out


# ── NEW: Aadhaar number masking ──
def test_verhoeff_valid():
    """4321 0123 4567 is a known Verhoeff-valid Aadhaar test number."""
    assert _verhoeff_valid("432101234567") is True


def test_verhoeff_invalid():
    assert _verhoeff_valid("432101234568") is False


def test_aadhaar_masked():
    """A valid Aadhaar number should be masked."""
    out = mask_aadhaar_numbers("Aadhaar 4321 0123 4567")
    assert "4321 0123 4567" not in out
    assert out.endswith("4567")


def test_aadhaar_invalid_not_masked():
    """An invalid Aadhaar number should NOT be masked."""
    out = mask_aadhaar_numbers("Aadhaar 4321 0123 4568")
    assert "4321 0123 4568" in out


def test_aadhaar_unformatted():
    """Unformatted 12-digit Aadhaar should be detected and masked."""
    out = mask_aadhaar_numbers("Aadhaar 432101234567")
    assert "432101234567" not in out
    assert out.endswith("4567")


def test_aadhaar_wrong_length_not_masked():
    """11 or 13 digit numbers should not be masked as Aadhaar."""
    out = mask_aadhaar_numbers("Number 12345678901")
    assert "12345678901" in out


# ── NEW: Passport number masking ──
def test_passport_indian_format_masked():
    """Indian passport: 1 letter + 7 digits."""
    out = mask_passport_numbers("Passport: A1234567")
    assert "A1234567" not in out


def test_passport_us_format_masked():
    """US passport: 9 digits."""
    out = mask_passport_numbers("Passport: 123456789")
    assert "123456789" not in out


def test_passport_without_context_not_masked():
    """Passport-like pattern without passport keyword should NOT be masked."""
    out = mask_passport_numbers("Random text A1234567 here")
    assert "A1234567" in out


# ── NEW: Country code mismatch validation ──
def test_country_mismatch_phone_not_masked():
    """Phone number with wrong country code should NOT be masked."""
    s = Sanitizer(country_code="IN")
    out = s.sanitize("Call +1 555-123-4567")
    assert "+1 555-123-4567" in out


def test_country_mismatch_validation_message():
    """API should return validation message for country code mismatch."""
    client = app.test_client()
    response = client.post(
        "/api/sanitize",
        json={
            "text": "Call +1 555-123-4567",
            "country_code": "IN",
        },
    )
    assert response.status_code == 200
    body = response.get_json()
    assert "validation_messages" in body
    assert len(body["validation_messages"]) > 0
    assert "+1" in body["validation_messages"][0]


def test_country_match_phone_masked():
    """Phone number with matching country code SHOULD be masked."""
    s = Sanitizer(country_code="IN")
    out = s.sanitize("Call +91 98765 43210")
    assert "+91 98765 43210" not in out


# ── NEW: Manual credit card editing (live detection) ──
def test_manual_credit_card_edit_live_detection():
    """API should mask credit card number when sent (simulating manual edit)."""
    client = app.test_client()
    response = client.post(
        "/api/sanitize",
        json={"text": "Card 4111 1111 1111 1111"},
    )
    assert response.status_code == 200
    body = response.get_json()
    assert "4111 1111 1111 1111" not in body["sanitized"]
    assert body["sanitized"].endswith("1111")


def test_manual_credit_card_edit_hyphens():
    """API should mask credit card number with hyphens."""
    client = app.test_client()
    response = client.post(
        "/api/sanitize",
        json={"text": "Card 4111-1111-1111-1111"},
    )
    assert response.status_code == 200
    body = response.get_json()
    assert "4111-1111-1111-1111" not in body["sanitized"]
    assert body["sanitized"].endswith("1111")


# ── NEW: Person name detection ──
def test_detect_person_names_with_cardholder():
    detections = detect_person_names("Cardholder: John Doe")
    assert len(detections) == 1
    assert detections[0]["text"] == "John Doe"
    assert detections[0]["context"] == "cardholder"
    assert detections[0]["confidence"] == "high"


def test_detect_person_names_with_name_on_card():
    detections = detect_person_names("Name on card: Jane Smith")
    assert len(detections) == 1
    assert detections[0]["text"] == "Jane Smith"
    assert detections[0]["context"] == "name on card"
    assert detections[0]["confidence"] == "high"


def test_detect_person_names_with_account_holder():
    detections = detect_person_names("Account holder: Alice Johnson")
    assert len(detections) == 1
    assert detections[0]["text"] == "Alice Johnson"
    assert detections[0]["confidence"] == "high"


def test_detect_person_names_unrelated_not_detected():
    """A name without context keyword should not be detected."""
    detections = detect_person_names("John Doe called customer service.")
    assert len(detections) == 0


def test_detect_person_names_case_insensitive():
    detections = detect_person_names("cardholder: sarah connor")
    assert len(detections) == 1
    assert detections[0]["text"] == "sarah connor"
    assert detections[0]["confidence"] == "high"


def test_mask_person_names():
    out = mask_person_names("Cardholder: John Doe")
    assert "John Doe" not in out
    assert "J*** D**" in out


def test_mask_person_names_review_mode():
    """When review_names=True, names are detected but not masked."""
    s = Sanitizer(review_names=True)
    out = s.sanitize("Cardholder: John Doe. Card 4111111111111111.")
    # Card should be masked
    assert "4111111111111111" not in out
    # Name should NOT be masked (review mode)
    assert "John Doe" in out


def test_sanitize_masks_all_pii():
    s = Sanitizer(country_code="US")
    text = "Cardholder: John Doe. Card 4111111111111111. Call 555-123-4567. Aadhaar: 4321 0123 4567. Passport: A1234567."
    out = s.sanitize(text)
    assert "4111111111111111" not in out
    assert "555-123-4567" not in out
    assert "John Doe" not in out
    assert "4321 0123 4567" not in out
    assert "A1234567" not in out


# ── API tests ──
def test_invalid_json_returns_400():
    client = app.test_client()
    response = client.post(
        "/api/sanitize",
        data="{bad json",
        content_type="application/json",
    )
    assert response.status_code == 400
    body = response.get_json()
    assert "error" in body


def test_non_json_content_type_returns_400():
    client = app.test_client()
    response = client.post(
        "/api/sanitize",
        data="text=hello",
        content_type="text/plain",
    )
    assert response.status_code == 400


def test_text_must_be_string():
    client = app.test_client()
    response = client.post(
        "/api/sanitize",
        json={"text": 12345},
    )
    assert response.status_code == 400


def test_request_size_limit_configured():
    assert app.config["MAX_CONTENT_LENGTH"] == 10 * 1024 * 1024


def test_sanitize_endpoint_works():
    client = app.test_client()
    response = client.post(
        "/api/sanitize",
        json={"text": "My card 4111111111111111 was charged."},
    )
    assert response.status_code == 200
    body = response.get_json()
    assert "sanitized" in body
    assert "4111111111111111" not in body["sanitized"]


def test_api_sanitize_with_country_code():
    client = app.test_client()
    response = client.post(
        "/api/sanitize",
        json={
            "text": "Call +91 98765 43210",
            "country_code": "IN",
        },
    )
    assert response.status_code == 200
    body = response.get_json()
    assert "9876543210" not in body["sanitized"]


def test_api_sanitize_with_name_masking():
    client = app.test_client()
    response = client.post(
        "/api/sanitize",
        json={
            "text": "Cardholder: John Smith. Card 4111111111111111.",
            "mask_names": True,
            "mask_cards": True,
        },
    )
    assert response.status_code == 200
    body = response.get_json()
    assert "John Smith" not in body["sanitized"]
    assert "4111111111111111" not in body["sanitized"]


def test_api_sanitize_name_masking_off():
    client = app.test_client()
    response = client.post(
        "/api/sanitize",
        json={
            "text": "Cardholder: John Smith.",
            "mask_names": False,
        },
    )
    assert response.status_code == 200
    body = response.get_json()
    assert "John Smith" in body["sanitized"]


def test_api_sanitize_review_names():
    """review_names=true should NOT mask person names."""
    client = app.test_client()
    response = client.post(
        "/api/sanitize",
        json={
            "text": "Cardholder: John Smith. Card 4111111111111111.",
            "mask_names": True,
            "mask_cards": True,
            "review_names": True,
        },
    )
    assert response.status_code == 200
    body = response.get_json()
    assert "John Smith" in body["sanitized"]  # NOT masked in review mode
    assert "4111111111111111" not in body["sanitized"]  # card IS masked


def test_api_metadata():
    client = app.test_client()
    response = client.get("/api/metadata")
    assert response.status_code == 200
    body = response.get_json()
    assert "countries" in body
    assert len(body["countries"]) == 8
    assert body["default_country"] == "IN"
    assert "pii_categories" in body
    assert len(body["pii_categories"]) == 5
    category_ids = [c["id"] for c in body["pii_categories"]]
    assert "credit_card" in category_ids
    assert "phone_number" in category_ids
    assert "aadhaar_number" in category_ids
    assert "passport_number" in category_ids
    assert "person_name" in category_ids
    assert body["review_names_supported"] is True


def test_api_sanitize_detected_pii():
    """API should return detected PII details."""
    client = app.test_client()
    response = client.post(
        "/api/sanitize",
        json={
            "text": "Cardholder: John Doe. Card 4111111111111111.",
            "mask_names": True,
            "mask_cards": True,
        },
    )
    assert response.status_code == 200
    body = response.get_json()
    assert "detected_pii" in body
    assert "person_names" in body["detected_pii"]
    assert len(body["detected_pii"]["person_names"]) > 0


if __name__ == "__main__":
    test_valid_countries()
    test_default_country_is_india()
    test_country_labels()
    test_mask_credit_card()
    test_mask_phone()
    test_no_change_for_clean_text()
    test_add_rule()
    test_phone_shows_last_2_digits_only()
    test_phone_india_default_country()
    test_phone_usa_country()
    test_phone_uk_country()
    test_phone_germany_country()
    test_phone_france_country()
    test_phone_ae_country()
    test_phone_australia_country()
    test_phone_canada_country()
    test_credit_card_with_spaces()
    test_credit_card_with_hyphens()
    test_credit_card_mixed_separators()
    test_credit_card_only_last_4_visible()
    test_credit_card_13_digits()
    test_credit_card_19_digits()
    test_luhn_valid_number()
    test_luhn_invalid_number()
    test_credit_card_luhn_valid_masked()
    test_credit_card_luhn_invalid_not_masked()
    test_verhoeff_valid()
    test_verhoeff_invalid()
    test_aadhaar_masked()
    test_aadhaar_invalid_not_masked()
    test_aadhaar_unformatted()
    test_aadhaar_wrong_length_not_masked()
    test_passport_indian_format_masked()
    test_passport_us_format_masked()
    test_passport_without_context_not_masked()
    test_country_mismatch_phone_not_masked()
    test_country_mismatch_validation_message()
    test_country_match_phone_masked()
    test_manual_credit_card_edit_live_detection()
    test_manual_credit_card_edit_hyphens()
    test_detect_person_names_with_cardholder()
    test_detect_person_names_with_name_on_card()
    test_detect_person_names_with_account_holder()
    test_detect_person_names_unrelated_not_detected()
    test_detect_person_names_case_insensitive()
    test_mask_person_names()
    test_mask_person_names_review_mode()
    test_sanitize_masks_all_pii()
    test_invalid_json_returns_400()
    test_non_json_content_type_returns_400()
    test_text_must_be_string()
    test_request_size_limit_configured()
    test_sanitize_endpoint_works()
    test_api_sanitize_with_country_code()
    test_api_sanitize_with_name_masking()
    test_api_sanitize_name_masking_off()
    test_api_sanitize_review_names()
    test_api_metadata()
    test_api_sanitize_detected_pii()
    print("All tests passed.")
