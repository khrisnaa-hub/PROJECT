"""Masking rules for sensitive data types.

Supports exactly 5 PII categories:
1. Person Names
2. Mobile Numbers
3. Aadhaar Numbers
4. Passport Numbers
5. Credit Card Numbers

Uses built-in string methods and regex for detection and masking.
No external NLP dependencies — contextual analysis via keywords.
"""
import re

# ─── Credit Card ─────────────────────────────────────────────────────
_CARD_PATTERN = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")


def _digits_only(text):
    """Return only digit characters from text."""
    return "".join(ch for ch in text if ch.isdigit())


def _luhn_valid(digits):
    """Validate a digit string using the Luhn algorithm."""
    total = 0
    for i, ch in enumerate(digits[::-1]):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


# ─── Mobile Numbers (country-specific) ───────────────────────────────
_PHONE_PATTERNS = {
    "IN": re.compile(r"(?:\+91\s?|91\s?|0)?[6-9]\d{4}[ -]?\d{5}"),
    "US": re.compile(r"(?:\+1\s?|1\s?)?(?:\(\d{3}\)\s?|\d{3}[ -]?)\d{3}[ -]?\d{4}"),
    "CA": re.compile(r"(?:\+1\s?|1\s?)?(?:\(\d{3}\)\s?|\d{3}[ -]?)\d{3}[ -]?\d{4}"),
    "GB": re.compile(r"(?:\+44\s?|44\s?|0)\d{2,5}[ -]?\d{3,4}[ -]?\d{4}"),
    "AU": re.compile(r"(?:\+61\s?|61\s?)?\d{3,4}[ -]?\d{3}[ -]?\d{3}"),
    "DE": re.compile(r"(?:\+49\s?|49\s?|0)\d{2,5}[ -]?\d{3,8}"),
    "FR": re.compile(r"(?:\+33\s?|33\s?|0)[1-9](?:[ -]?\d{2}){4}"),
    "AE": re.compile(r"(?:\+971\s?|971\s?|0)?\d[ -]?\d{3}[ -]?\d{3,4}"),
}

_PHONE_FALLBACK = re.compile(r"\+\d{1,3}[ -]?\d{3,14}|\b\d{3}[ -]?\d{3}[ -]?\d{4}\b")

VALID_COUNTRIES = {"IN", "US", "CA", "GB", "AU", "DE", "FR", "AE"}

COUNTRY_DIAL_CODES = {
    "IN": "+91",
    "US": "+1",
    "CA": "+1",
    "GB": "+44",
    "AU": "+61",
    "DE": "+49",
    "FR": "+33",
    "AE": "+971",
}

DEFAULT_COUNTRY_CODE = "IN"

COUNTRY_LABELS = {
    "IN": "🇮🇳 India (+91)",
    "US": "🇺🇸 USA (+1)",
    "GB": "🇬🇧 UK (+44)",
    "CA": "🇨🇦 Canada (+1)",
    "AU": "🇦🇺 Australia (+61)",
    "DE": "🇩🇪 Germany (+49)",
    "FR": "🇫🇷 France (+33)",
    "AE": "🇦🇪 UAE (+971)",
}

DEFAULT_COUNTRY_CODE = "IN"


def find_country_mismatches(text, country_code):
    """Find phone numbers with explicit country code prefixes that don't match
    the selected country.

    Returns a list of dicts with keys: text, start, end, detected_code,
    expected_code, message.
    """
    mismatches = []
    expected_code = COUNTRY_DIAL_CODES.get(country_code, "")

    # Find international phone number patterns with +CC prefix
    intl_pattern = re.compile(r"\+\d{1,3}[\s\-]?\d")

    for match in intl_pattern.finditer(text):
        raw = match.group(0)
        code_match = re.match(r"\+\d{1,3}", raw)
        if code_match:
            detected_code = code_match.group(0)
            if detected_code != expected_code:
                mismatches.append({
                    "text": raw,
                    "start": match.start(),
                    "end": match.end(),
                    "detected_code": detected_code,
                    "expected_code": expected_code,
                    "message": (
                        f"Phone number {raw} uses country code {detected_code}, "
                        f"but {country_code} ({expected_code}) is selected. "
                        f"Number not redacted."
                    ),
                })

    return mismatches


# ─── Aadhaar Numbers (Verhoeff algorithm) ────────────────────────────
# Verhoeff algorithm tables for Aadhaar check-digit validation.
_VERHOeff_MULTIPLY = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 1, 2, 3, 4],
    [6, 5, 9, 8, 7, 1, 0, 4, 2, 3],
    [7, 6, 5, 9, 8, 2, 1, 0, 3, 4],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]

_VERHOeff_PERMUTE = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]

_VERHOeff_INVERSE = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]

_AADHAAR_PATTERN = re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}\b")


def _verhoeff_valid(digits):
    """Validate a 12-digit Aadhaar number using the Verhoeff algorithm."""
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOeff_MULTIPLY[c][_VERHOeff_PERMUTE[i % 8][int(ch)]]
    return _VERHOeff_INVERSE[c] == 0


# ─── Passport Numbers ────────────────────────────────────────────────
# Common passport formats: Indian (A1234567), US/UK (9 alphanumeric).
# Contextual detection near passport-related keywords.
_PASSPORT_CONTEXT_KEYWORDS = [
    "passport", "passport no", "passport number", "travel document",
    "document no", "document number",
]

_PASSPORT_PATTERN = re.compile(r"\b[A-Z][0-9]{6,9}\b|\b[0-9]{8,10}\b")


# ─── Person Names (contextual + capitalized words) ───────────────────
_NAME_PATTERN = re.compile(
    r"(cardholder|name on card|account holder|passenger name|traveler name|"
    r"customer name|client name|user name|full name|name|mr|mrs|ms|dr)\s*"
    r"[:=]?\s*([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,3})",
    re.IGNORECASE,
)


# ─── Masking Functions ───────────────────────────────────────────────

def mask_credit_cards(text):
    """Mask credit card numbers, keeping last 4 digits visible.

    Accepts numbers with spaces, hyphens, or no separators.
    Validates with Luhn algorithm — only masks real card numbers.
    """
    def repl(match):
        raw = match.group(0)
        digits = _digits_only(raw)
        if len(digits) < 13 or len(digits) > 19:
            return raw
        if not _luhn_valid(digits):
            return raw
        return "*" * (len(digits) - 4) + digits[-4:]
    return _CARD_PATTERN.sub(repl, text)


def mask_phone_numbers(text, country_code="IN"):
    """Mask mobile numbers, keeping only last 2 digits visible.

    Args:
        text: Input text to sanitize.
        country_code: ISO country code (IN, US, CA, GB, AU, DE, FR, AE).
    """
    pattern = _PHONE_PATTERNS.get(country_code, _PHONE_FALLBACK)

    def repl(match):
        raw = match.group(0)
        digits = [ch for ch in raw if ch.isdigit()]
        if len(digits) < 4:
            return raw
        masked = ["*"] * (len(digits) - 2) + digits[-2:]
        out = []
        idx = 0
        for ch in raw:
            if ch.isdigit():
                out.append(masked[idx])
                idx += 1
            else:
                out.append(ch)
        return "".join(out)

    return pattern.sub(repl, text)


def mask_aadhaar_numbers(text):
    """Mask Aadhaar numbers, keeping last 4 digits visible.

    Validates with Verhoeff algorithm. Accepts formatted (XXXX XXXX XXXX)
    or unformatted (12 digits) input.
    """
    def repl(match):
        raw = match.group(0)
        digits = _digits_only(raw)
        if len(digits) != 12:
            return raw
        if not _verhoeff_valid(digits):
            return raw
        return "*" * 8 + digits[-4:]
    return _AADHAAR_PATTERN.sub(repl, text)


def mask_passport_numbers(text):
    """Mask passport numbers detected near passport-related keywords.

    Only masks passport-like patterns appearing near a passport context
    keyword. Unrelated alphanumeric strings are left untouched.
    Replacements are applied right-to-left to preserve character positions.
    """
    # Collect all (start, end, masked_window) tuples from keyword contexts
    windows = []
    for keyword in _PASSPORT_CONTEXT_KEYWORDS:
        for kw_match in re.finditer(re.escape(keyword), text, re.IGNORECASE):
            start = max(0, kw_match.end() - 10)
            end = min(len(text), kw_match.end() + 60)
            window = text[start:end]

            def repl(m):
                raw = m.group(0)
                if len(raw) <= 1:
                    return raw
                return raw[0] + "*" * (len(raw) - 1)

            masked_window = _PASSPORT_PATTERN.sub(repl, window)
            windows.append((start, end, masked_window))

    # Apply replacements right-to-left so earlier positions stay valid
    result = text
    for start, end, masked_window in sorted(windows, key=lambda w: w[0], reverse=True):
        result = result[:start] + masked_window + result[end:]

    return result


def detect_person_names(text):
    """Detect person names using contextual analysis.

    Returns a list of dicts with keys: text, start, end, context, confidence.
    Only names near context keywords (cardholder, name on card, account
    holder, passenger name, etc.) are detected. Unrelated names elsewhere
    in the text are ignored.

    This function does NOT modify the text — it only reports detections
    so the caller can decide whether to mask or request manual review.
    """
    detections = []
    for match in _NAME_PATTERN.finditer(text):
        context = match.group(1).lower()
        name = match.group(2)
        start = match.start(2)
        end = match.end(2)
        # Confidence based on keyword specificity
        if context in ("cardholder", "name on card", "account holder", "passenger name", "traveler name"):
            confidence = "high"
        elif context in ("customer name", "client name", "user name", "full name"):
            confidence = "medium"
        else:
            confidence = "low"
        detections.append({
            "text": name,
            "start": start,
            "end": end,
            "context": context,
            "confidence": confidence,
        })
    return detections


def mask_person_names(text, detected_names=None):
    """Mask person names by replacing with first-letter-visible format.

    If detected_names is provided, only those specific names are masked.
    Otherwise, runs detect_person_names() internally.
    """
    if detected_names is None:
        detected_names = detect_person_names(text)

    # Sort by start position descending so replacements don't shift indices
    for det in sorted(detected_names, key=lambda d: d["start"], reverse=True):
        name = det["text"]
        parts = name.split()
        masked_parts = []
        for part in parts:
            if len(part) <= 1:
                masked_parts.append(part)
            else:
                masked_parts.append(part[0] + "*" * (len(part) - 1))
        masked_name = " ".join(masked_parts)
        text = text[:det["start"]] + masked_name + text[det["end"]:]
    return text
