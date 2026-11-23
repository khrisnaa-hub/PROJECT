"""Document processing for PDF, DOCX, TXT, and CSV files.

Reuses the existing PII detection engine from src/rules.py to redact
sensitive content from uploaded documents. Creates redacted output files
that actually remove sensitive content (not just visually hide it).

Supports exactly 5 PII categories:
1. Person Names
2. Mobile Numbers
3. Aadhaar Numbers
4. Passport Numbers
5. Credit Card Numbers
"""
import os
import re
import csv
import tempfile

from src.sanitizer import Sanitizer
from src.rules import (
    mask_credit_cards,
    mask_phone_numbers,
    mask_aadhaar_numbers,
    mask_passport_numbers,
    detect_person_names,
    mask_person_names,
)

# Supported file extensions
SUPPORTED_EXTENSIONS = {".pdf", ".docx", ".txt", ".csv"}

# Maximum file size in MB
MAX_FILE_SIZE_MB = 10


class DocumentProcessor:
    """Processes uploaded documents and redacts PII from their content."""

    def __init__(
        self,
        country_code="IN",
        mask_cards=True,
        mask_phones=True,
        mask_aadhaar=True,
        mask_passports=True,
        mask_names=True,
    ):
        self.country_code = country_code
        self.mask_cards = mask_cards
        self.mask_phones = mask_phones
        self.mask_aadhaar = mask_aadhaar
        self.mask_passports = mask_passports
        self.mask_names = mask_names
        self.masked_count = 0

        # Build reusable sanitizer with card/phone/aadhaar/passport rules
        rules = []
        if mask_cards:
            rules.append(("credit_card", mask_credit_cards))
        if mask_phones:
            rules.append(("phone_number", lambda t: mask_phone_numbers(t, country_code)))
        if mask_aadhaar:
            rules.append(("aadhaar_number", mask_aadhaar_numbers))
        if mask_passports:
            rules.append(("passport_number", mask_passport_numbers))
        self._sanitizer = Sanitizer(rules=rules, country_code=country_code)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def process_file(self, input_path, output_path):
        """Process a document file and write the redacted version to output_path.

        Args:
            input_path: Path to the source document.
            output_path: Path where the redacted document will be written.

        Returns:
            dict with keys: success (bool), masked_count (int), error (str or None)
        """
        ext = os.path.splitext(input_path)[1].lower()

        if ext not in SUPPORTED_EXTENSIONS:
            return {
                "success": False,
                "masked_count": 0,
                "error": f"Unsupported file type: {ext}. Supported: {', '.join(sorted(SUPPORTED_EXTENSIONS))}",
            }

        if not os.path.exists(input_path):
            return {
                "success": False,
                "masked_count": 0,
                "error": f"File not found: {input_path}",
            }

        file_size_mb = os.path.getsize(input_path) / (1024 * 1024)
        if file_size_mb > MAX_FILE_SIZE_MB:
            return {
                "success": False,
                "masked_count": 0,
                "error": f"File too large: {file_size_mb:.1f} MB. Maximum: {MAX_FILE_SIZE_MB} MB.",
            }

        self.masked_count = 0

        try:
            if ext == ".txt":
                self._process_txt(input_path, output_path)
            elif ext == ".csv":
                self._process_csv(input_path, output_path)
            elif ext == ".docx":
                self._process_docx(input_path, output_path)
            elif ext == ".pdf":
                self._process_pdf(input_path, output_path)

            return {
                "success": True,
                "masked_count": self.masked_count,
                "error": None,
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "success": False,
                "masked_count": 0,
                "error": str(exc),
            }

    # ------------------------------------------------------------------
    # Internal masking helper
    # ------------------------------------------------------------------

    def _mask_text(self, text):
        """Apply masking rules to a text string and update masked_count."""
        result = self._sanitizer.sanitize(text)

        # Mask person names (documents don't use review mode — always mask)
        if self.mask_names:
            name_detections = detect_person_names(result)
            result = mask_person_names(result, name_detections)

        count = len(re.findall(r"\*{2,}", result))
        self.masked_count += count
        return result

    # ------------------------------------------------------------------
    # Format-specific processors
    # ------------------------------------------------------------------

    def _process_txt(self, input_path, output_path):
        """Redact a plain text file."""
        with open(input_path, "r", encoding="utf-8") as f:
            content = f.read()
        masked = self._mask_text(content)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(masked)

    def _process_csv(self, input_path, output_path):
        """Redact a CSV file, masking sensitive content in each cell."""
        with open(input_path, "r", encoding="utf-8", newline="") as f:
            reader = csv.reader(f)
            rows = list(reader)

        masked_rows = []
        for row in rows:
            masked_row = [self._mask_text(cell) for cell in row]
            masked_rows.append(masked_row)

        with open(output_path, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerows(masked_rows)

    def _process_docx(self, input_path, output_path):
        """Redact a DOCX file, masking text in paragraphs and tables."""
        from docx import Document  # imported lazily to avoid hard dependency at import time

        doc = Document(input_path)

        # Redact paragraphs
        for paragraph in doc.paragraphs:
            for run in paragraph.runs:
                run.text = self._mask_text(run.text)

        # Redact tables
        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    for paragraph in cell.paragraphs:
                        for run in paragraph.runs:
                            run.text = self._mask_text(run.text)

        doc.save(output_path)

    def _process_pdf(self, input_path, output_path):
        """Redact a PDF file.

        Extracts text from each page, masks PII, and creates a new PDF
        with the redacted text on corresponding pages. Page count and
        reading order are preserved. Complex formatting (images, fonts)
        is simplified to text content.
        """
        from PyPDF2 import PdfReader, PdfWriter
        from reportlab.pdfgen import canvas
        from reportlab.lib.pagesizes import letter

        reader = PdfReader(input_path)
        writer = PdfWriter()

        for page_num in range(len(reader.pages)):
            page = reader.pages[page_num]
            text = page.extract_text() or ""

            masked_text = self._mask_text(text)

            # Create a new page with the redacted text
            packet = tempfile.SpooledTemporaryFile(max_size=1024 * 1024)
            c = canvas.Canvas(packet, pagesize=letter)
            c.setFont("Helvetica", 10)

            # Split masked text into lines and draw each line
            lines = masked_text.split("\n")
            y = 750  # start near top of page
            for line in lines:
                if y < 50:  # bottom margin
                    c.showPage()
                    c.setFont("Helvetica", 10)
                    y = 750
                c.drawString(50, y, line)
                y -= 14

            c.save()
            packet.seek(0)

            # Read the generated overlay PDF and add its page to writer
            overlay_reader = PdfReader(packet)
            writer.add_page(overlay_reader.pages[0])
            packet.close()

        with open(output_path, "wb") as f:
            writer.write(f)
