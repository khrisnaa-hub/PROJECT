# 🛡️ PII Redactor — Enterprise Data Sanitizer

[![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.0.0-lightgrey.svg)](https://flask.palletsprojects.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Tests: 57 passing](https://img.shields.io/badge/Tests-57%20passing-brightgreen.svg)](tests/)

A professional-grade PII (Personally Identifiable Information) redaction application that detects and masks sensitive data in customer feedback text and documents. Built with Python, Flask, and vanilla HTML/CSS/JavaScript.

---

## 📋 Supported PII Categories (5 types only)

| Category | Detection Method | Masking |
|----------|-----------------|---------|
| Credit Card Numbers | Regex + Luhn algorithm validation | Last 4 digits visible |
| Mobile Numbers | Country-specific regex (8 countries) | Last 2 digits visible |
| Aadhaar Numbers | Regex + Verhoeff algorithm validation | Last 4 digits visible |
| Passport Numbers | Contextual detection near passport keywords | First char visible |
| Person Names | Contextual keyword analysis (cardholder, name on card, etc.) | First letter visible |

No email, residential address, DOB, IP address, medical IDs, PAN, or other PII categories are detected — keeping the scope focused and accurate.

---

## 🌍 Supported Countries for Mobile Numbers

| Country | Code | Dial Code |
|---------|------|-----------|
| India | IN | +91 (default) |
| USA | US | +1 |
| UK | GB | +44 |
| Canada | CA | +1 |
| Australia | AU | +61 |
| Germany | DE | +49 |
| France | FR | +33 |
| UAE | AE | +971 |

---

## 📁 Project Structure

```
pii-redactor/
├── LICENSE                         # MIT License
├── README.md                       # This file
├── .env.example                    # Environment variable template
├── .gitignore                      # Git ignore rules
├── app.py                          # Flask backend + REST API endpoints
├── main.py                         # Entry point to start the web server
├── config.py                       # Centralized configuration (dev/prod)
├── logging_config.py               # Structured JSON logging (PII-safe)
├── requirements.txt                # Python dependencies
├── demo.txt                        # Sample test prompts
├── ui/
│   ├── index.html                  # Frontend UI (premium SaaS design)
│   ├── style.css                   # Styling
│   └── script.js                   # Frontend logic (API calls, drag-drop upload)
├── src/
│   ├── __init__.py
│   ├── sanitizer.py                # Core Sanitizer class + orchestration
│   ├── rules.py                    # PII detection & masking rules (5 categories)
│   ├── document_processor.py       # PDF, DOCX, TXT, CSV processing
│   └── cli.py                      # Command-line interface
├── tests/
│   ├── __init__.py
│   ├── test_sanitizer.py           # Unit & API tests (47 tests)
│   └── test_documents.py           # Document processing tests (10 tests)
└── data/
    ├── sample_feedback.txt
    └── sanitized_output.txt
```

---

## 🚀 Quick Start

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/pii-redactor.git
cd pii-redactor
```

### 2. Set up a virtual environment (recommended)

**PowerShell (Windows):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment variables (optional)

Copy `.env.example` to `.env` and adjust values:

```powershell
# PowerShell
Copy-Item .env.example .env
```

Then edit `.env` with your preferred settings. Never commit `.env` to version control (it is already in `.gitignore`).

### 5. Run the web UI

```bash
python main.py
```

Then open **`http://localhost:5000`** in your browser.

### 6. Run tests

```bash
python tests/test_sanitizer.py
python tests/test_documents.py
```

Total: **57 tests, all passing**.

---

## 🔌 API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Serve the frontend UI |
| `/api/metadata` | GET | Get supported countries and PII categories |
| `/api/sanitize` | POST | Sanitize text (JSON body) |
| `/api/upload` | POST | Upload document for redaction (multipart/form-data) |
| `/api/upload/status/<job_id>` | GET | Check document processing job status |
| `/api/download/<job_id>` | GET | Download redacted document |

### Example: Sanitize text

```bash
curl -X POST http://localhost:5000/api/sanitize \
  -H "Content-Type: application/json" \
  -d '{"text": "Cardholder: John Doe. Card 4111111111111111.", "country_code": "IN"}'
```

### Example: Upload a document

```bash
curl -X POST http://localhost:5000/api/upload \
  -F "file=@document.pdf" \
  -F "country_code=IN" \
  -F "mask_cards=true" \
  -F "mask_phones=true" \
  -F "mask_aadhaar=true" \
  -F "mask_passports=true" \
  -F "mask_names=true"
```

---

## ⚙️ Configuration

Configuration is managed via `config.py` and environment variables. Set environment variables before running the server:

| Variable | Description | Default |
|----------|-------------|---------|
| `FLASK_ENV` | `development` or `production` | `production` |
| `PORT` | Server port | `5000` |
| `LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` | `INFO` |
| `SECRET_KEY` | Flask secret key | `dev-secret-key-change-in-production` |
| `MAX_CONTENT_LENGTH_MB` | Max upload size in MB | `10` |

**Example (PowerShell):**
```powershell
$env:FLASK_ENV="development"
$env:PORT="5000"
python main.py
```

**Example (bash):**
```bash
export FLASK_ENV=development
export PORT=5000
python main.py
```

---

## 🔐 Security Features

- **Debug mode disabled by default** — never runs with `debug=True` in production
- **Request size limits** — 10 MB maximum to prevent abuse
- **Input validation** — JSON content-type checking, type validation
- **PII-safe logging** — raw text and PII are never written to application logs
- **Generic error messages** — no internal system details exposed to clients
- **Secure temporary file handling** — uploaded files stored with UUID names, cleaned up after 1 hour
- **No external NLP dependencies** — contextual analysis via keywords only

---

## 📄 Document Processing

Supports PDF, DOCX, TXT, and CSV files (max 10 MB each). Redacted documents actually remove sensitive content (not just visually hide it). Processed documents can be downloaded via a secure, temporary download link.

---

## 🧪 Test Coverage

- **47 sanitizer tests** — all 5 PII categories, Luhn/Verhoeff validation, country-specific phone masking, review mode, API endpoints, metadata
- **10 document processing tests** — TXT, CSV, DOCX, PDF, validation edge cases

Total: **57 tests, all passing**.

---

## 🤝 Contributing

Contributions are welcome! Please follow these steps:

1. **Fork** the repository
2. **Create a feature branch:** `git checkout -b feature/your-feature-name`
3. **Commit your changes:** `git commit -m "Add: your feature description"`
4. **Push to the branch:** `git push origin feature/your-feature-name`
5. **Open a Pull Request**

### Guidelines
- Follow PEP 8 style for Python code
- Add tests for new features
- Update the README if you change functionality
- Do not commit `.env` files or secrets

---

## 📜 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

## 📞 Support

If you encounter issues or have questions, please open an issue on GitHub or contact the project maintainer.

---

**⚠️ Disclaimer:** All names and identifiers in `demo.txt` are synthetic test data intended for software testing only. They must not be treated as verified real identities.