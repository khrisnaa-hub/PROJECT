"""Core sanitizer: applies pluggable masking rules to customer feedback text.

Supports exactly 5 PII categories:
1. Person Names
2. Mobile Numbers
3. Aadhaar Numbers
4. Passport Numbers
5. Credit Card Numbers
"""
from .rules import (
    mask_credit_cards,
    mask_phone_numbers,
    mask_aadhaar_numbers,
    mask_passport_numbers,
    detect_person_names,
    mask_person_names,
)


class Sanitizer:
    def __init__(
        self,
        rules=None,
        country_code="IN",
        mask_names=True,
        review_names=False,
    ):
        self.country_code = country_code
        self.mask_names = mask_names
        self.review_names = review_names
        self.rules = rules or [
            ("credit_card", mask_credit_cards),
            ("phone_number", lambda t: mask_phone_numbers(t, country_code)),
            ("aadhaar_number", mask_aadhaar_numbers),
            ("passport_number", mask_passport_numbers),
        ]
        # Person names handled separately after other rules are applied
        self._name_detections = []

    def sanitize(self, text):
        """Return a privacy-safe version of `text` with sensitive data masked.

        Applies card/phone/aadhaar/passport rules first, then detects and
        (optionally) masks person names on the already-processed text so
        character positions remain correct.

        Person names are only masked if mask_names is True AND
        review_names is False. When review_names is True, names are
        reported but left untouched for manual review.
        """
        result = text
        for _, func in self.rules:
            result = func(result)

        # Detect names on the already-processed text for correct positions
        self._name_detections = detect_person_names(result)

        if self.mask_names and not self.review_names:
            result = mask_person_names(result, self._name_detections)

        return result

    def get_detections(self):
        """Return detected PII details for the last sanitize() call.

        Returns dict with keys: person_names, review_names.
        """
        return {
            "person_names": [
                {
                    "text": d["text"],
                    "context": d["context"],
                    "confidence": d["confidence"],
                    "needs_review": self.review_names,
                }
                for d in self._name_detections
            ],
            "review_names": self.review_names,
        }

    def add_rule(self, name, func):
        """Register a new masking rule (for future PII types)."""
        self.rules.append((name, func))

    def set_country(self, country_code):
        """Update the country code and rebuild phone masking rule."""
        self.country_code = country_code
        self.rules = [
            (name, func) for name, func in self.rules if name != "phone_number"
        ]
        self.rules.insert(
            1, ("phone_number", lambda t: mask_phone_numbers(t, country_code))
        )


def sanitize(
    text,
    rules=None,
    country_code="IN",
    mask_names=True,
    review_names=False,
):
    """Convenience module-level helper using the default rule set."""
    return Sanitizer(
        rules=rules,
        country_code=country_code,
        mask_names=mask_names,
        review_names=review_names,
    ).sanitize(text)
