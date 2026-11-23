"""Tests for document processing (PDF, DOCX, TXT, CSV)."""
import os
import sys
import tempfile
import csv

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.document_processor import DocumentProcessor, SUPPORTED_EXTENSIONS, MAX_FILE_SIZE_MB  # noqa: E402

# ── Helpers to create test documents ──
def _make_txt(path, content):
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def _make_csv(path, rows):
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerows(rows)


def _make_docx(path, paragraphs=None, tables=None):
    from docx import Document

    doc = Document()
    if paragraphs:
        for p in paragraphs:
            doc.add_paragraph(p)
    if tables:
        for table_data in tables:
            n_rows = len(table_data)
            n_cols = len(table_data[0])
            table = doc.add_table(rows=n_rows, cols=n_cols)
            for i, row in enumerate(table_data):
                row_cells = table.rows[i].cells
                for j, val in enumerate(row):
                    row_cells[j].text = val
    doc.save(path)


def _make_pdf(path, pages_text):
    from reportlab.pdfgen import canvas
    from reportlab.lib.pagesizes import letter

    c = canvas.Canvas(path, pagesize=letter)
    for page_text in pages_text:
        lines = page_text.split("\n")
        y = 750
        for line in lines:
            if y < 50:
                c.showPage()
                y = 750
            c.drawString(50, y, line)
            y -= 14
        c.showPage()
    c.save()


# ── Configuration tests ──
def test_supported_extensions():
    assert ".pdf" in SUPPORTED_EXTENSIONS
    assert ".docx" in SUPPORTED_EXTENSIONS
    assert ".txt" in SUPPORTED_EXTENSIONS
    assert ".csv" in SUPPORTED_EXTENSIONS


def test_max_file_size_mb():
    assert MAX_FILE_SIZE_MB == 10


# ── TXT processing tests ──
def test_txt_redacts_credit_card():
    with tempfile.TemporaryDirectory() as tmpdir:
        input_path = os.path.join(tmpdir, "test.txt")
        output_path = os.path.join(tmpdir, "output.txt")
        _make_txt(input_path, "Cardholder: John Doe. Card 4111111111111111. Call 555-123-4567.")

        processor = DocumentProcessor(country_code="US")
        result = processor.process_file(input_path, output_path)

        assert result["success"] is True
        assert result["masked_count"] > 0

        with open(output_path, "r", encoding="utf-8") as f:
            content = f.read()
        assert "4111111111111111" not in content
        assert "555-123-4567" not in content
        assert "John Doe" not in content
        assert content.endswith("**67.")


def test_txt_preserves_clean_text():
    with tempfile.TemporaryDirectory() as tmpdir:
        input_path = os.path.join(tmpdir, "test.txt")
        output_path = os.path.join(tmpdir, "output.txt")
        _make_txt(input_path, "Great service, very happy!")

        processor = DocumentProcessor()
        result = processor.process_file(input_path, output_path)

        assert result["success"] is True
        assert result["masked_count"] == 0

        with open(output_path, "r", encoding="utf-8") as f:
            content = f.read()
        assert content == "Great service, very happy!"


# ── CSV processing tests ──
def test_csv_redacts_cells():
    with tempfile.TemporaryDirectory() as tmpdir:
        input_path = os.path.join(tmpdir, "test.csv")
        output_path = os.path.join(tmpdir, "output.csv")
        _make_csv(input_path, [
            ["Name", "Card", "Phone"],
            ["Cardholder: John Doe", "4111111111111111", "555-123-4567"],
            ["Jane Smith", "clean data", "clean data"],
        ])

        processor = DocumentProcessor(country_code="US")
        result = processor.process_file(input_path, output_path)

        assert result["success"] is True
        assert result["masked_count"] > 0

        with open(output_path, "r", encoding="utf-8", newline="") as f:
            reader = csv.reader(f)
            rows = list(reader)

        assert "4111111111111111" not in rows[1][1]
        assert "555-123-4567" not in rows[1][2]
        assert "John Doe" not in rows[1][0]  # Cardholder: prefix triggers name masking
        assert rows[2][1] == "clean data"  # unchanged
        assert rows[2][2] == "clean data"  # unchanged
        # Unrelated name without context should NOT be masked
        assert "Jane Smith" in rows[2][0]


# ── DOCX processing tests ──
def test_docx_redacts_paragraphs():
    with tempfile.TemporaryDirectory() as tmpdir:
        input_path = os.path.join(tmpdir, "test.docx")
        output_path = os.path.join(tmpdir, "output.docx")
        _make_docx(
            input_path,
            paragraphs=[
                "Cardholder: John Doe",
                "Card 4111111111111111 was charged.",
                "Call 555-123-4567 for support.",
            ],
        )

        processor = DocumentProcessor(country_code="US")
        result = processor.process_file(input_path, output_path)

        assert result["success"] is True
        assert result["masked_count"] > 0

        from docx import Document
        doc = Document(output_path)
        full_text = "\n".join(p.text for p in doc.paragraphs)
        assert "4111111111111111" not in full_text
        assert "555-123-4567" not in full_text
        assert "John Doe" not in full_text


def test_docx_redacts_tables():
    with tempfile.TemporaryDirectory() as tmpdir:
        input_path = os.path.join(tmpdir, "test.docx")
        output_path = os.path.join(tmpdir, "output.docx")
        _make_docx(
            input_path,
            paragraphs=["Header row"],
            tables=[
                [
                    ["Name", "Card", "Phone"],
                    ["Alice Smith", "4111111111111111", "555-123-4567"],
                ]
            ],
        )

        processor = DocumentProcessor(country_code="US")
        result = processor.process_file(input_path, output_path)

        assert result["success"] is True

        from docx import Document
        doc = Document(output_path)
        table_text = ""
        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    table_text += cell.text + " | "
        assert "4111111111111111" not in table_text
        assert "555-123-4567" not in table_text
        # Unrelated name without context should NOT be masked
        assert "Alice Smith" in table_text


# ── PDF processing tests ──
def test_pdf_redacts_multiple_pages():
    with tempfile.TemporaryDirectory() as tmpdir:
        input_path = os.path.join(tmpdir, "test.pdf")
        output_path = os.path.join(tmpdir, "output.pdf")
        _make_pdf(input_path, [
            "Page 1: Cardholder: John Doe. Card 4111111111111111.",
            "Page 2: Call 555-123-4567 for support.",
        ])

        processor = DocumentProcessor(country_code="US")
        result = processor.process_file(input_path, output_path)

        assert result["success"] is True
        assert result["masked_count"] > 0

        from PyPDF2 import PdfReader
        reader = PdfReader(output_path)
        full_text = ""
        for page in reader.pages:
            full_text += page.extract_text() or ""
        assert "4111111111111111" not in full_text
        assert "555-123-4567" not in full_text
        assert "John Doe" not in full_text


# ── Validation tests ──
def test_unsupported_file_type():
    with tempfile.TemporaryDirectory() as tmpdir:
        input_path = os.path.join(tmpdir, "test.xyz")
        output_path = os.path.join(tmpdir, "output.xyz")
        _make_txt(input_path, "some content")

        processor = DocumentProcessor()
        result = processor.process_file(input_path, output_path)

        assert result["success"] is False
        assert result["masked_count"] == 0
        assert "Unsupported file type" in result["error"]


def test_file_too_large():
    # Create a file larger than 10 MB
    with tempfile.TemporaryDirectory() as tmpdir:
        input_path = os.path.join(tmpdir, "large.txt")
        output_path = os.path.join(tmpdir, "output.txt")
        # Write ~11 MB of data
        with open(input_path, "w") as f:
            f.write("x" * (11 * 1024 * 1024))

        processor = DocumentProcessor()
        result = processor.process_file(input_path, output_path)

        assert result["success"] is False
        assert result["masked_count"] == 0
        assert "File too large" in result["error"]


def test_nonexistent_file():
    processor = DocumentProcessor()
    result = processor.process_file("/nonexistent/file.txt", "/tmp/out.txt")
    assert result["success"] is False
    assert result["masked_count"] == 0


if __name__ == "__main__":
    test_supported_extensions()
    test_max_file_size_mb()
    test_txt_redacts_credit_card()
    test_txt_preserves_clean_text()
    test_csv_redacts_cells()
    test_docx_redacts_paragraphs()
    test_docx_redacts_tables()
    test_pdf_redacts_multiple_pages()
    test_unsupported_file_type()
    test_file_too_large()
    test_nonexistent_file()
    print("All document processing tests passed.")
