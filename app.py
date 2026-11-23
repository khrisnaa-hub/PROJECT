"""Flask backend for the Data Sanitizer UI.

Serves the HTML/CSS/JS frontend and exposes API endpoints for:
- Text sanitization (/api/sanitize)
- Document upload and redaction (/api/upload)
- Redacted document download (/api/download/<filename>)
- Supported countries and PII categories metadata (/api/metadata)

Supports exactly 5 PII categories:
1. Person Names
2. Mobile Numbers
3. Aadhaar Numbers
4. Passport Numbers
5. Credit Card Numbers

Configuration is loaded from config.py and environment variables.
Structured JSON logging is used; raw request text and PII are never logged.
"""
from flask import Flask, request, jsonify, send_from_directory
from src.sanitizer import Sanitizer
from src.rules import (
    mask_credit_cards,
    mask_phone_numbers,
    mask_aadhaar_numbers,
    mask_passport_numbers,
    find_country_mismatches,
    detect_person_names,
    _CARD_PATTERN,
    _PHONE_PATTERNS,
    _PHONE_FALLBACK,
    _AADHAAR_PATTERN,
    _PASSPORT_PATTERN,
    _PASSPORT_CONTEXT_KEYWORDS,
    _digits_only,
    _luhn_valid,
    _verhoeff_valid,
    VALID_COUNTRIES,
    COUNTRY_LABELS,
    DEFAULT_COUNTRY_CODE,
)
from src.document_processor import DocumentProcessor, SUPPORTED_EXTENSIONS
from config import get_config
from logging_config import setup_logging
import re
import os
import tempfile
import uuid
import threading
import time

# Load configuration based on FLASK_ENV (defaults to production).
Config = get_config()
app = Flask(__name__, static_folder="ui", static_url_path="")
app.config.from_object(Config)
app.secret_key = Config.SECRET_KEY

# Security: limit request body size (from config / env).
app.config["MAX_CONTENT_LENGTH"] = Config.MAX_CONTENT_LENGTH

# Supported ISO country codes for phone number masking (from config).
VALID_COUNTRIES = Config.VALID_COUNTRIES

# Setup structured logging (never logs raw request text or PII).
logger = setup_logging(level=Config.LOG_LEVEL)

# Secure temporary directory for uploaded and redacted documents.
UPLOAD_FOLDER = os.path.join(tempfile.gettempdir(), "pii_redactor_uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# In-memory store of active processing jobs: {job_id: {status, result, error}}
_jobs = {}
_jobs_lock = threading.Lock()

# Cleanup: remove files older than 1 hour.
_CLEANUP_INTERVAL_SECONDS = 300


def _cleanup_old_files():
    """Remove upload/download files older than 1 hour."""
    now = time.time()
    cutoff = now - 3600  # 1 hour
    try:
        for filename in os.listdir(UPLOAD_FOLDER):
            filepath = os.path.join(UPLOAD_FOLDER, filename)
            if os.path.isfile(filepath):
                try:
                    if os.path.getmtime(filepath) < cutoff:
                        os.remove(filepath)
                except OSError:
                    pass
    except OSError:
        pass


def _start_cleanup_thread():
    """Start a background thread that periodically cleans up old files."""
    def _loop():
        while True:
            time.sleep(_CLEANUP_INTERVAL_SECONDS)
            _cleanup_old_files()

    t = threading.Thread(target=_loop, daemon=True)
    t.start()


_start_cleanup_thread()


def _allowed_file(filename):
    """Check if the file has a supported extension."""
    return "." in filename and \
        os.path.splitext(filename)[1].lower() in SUPPORTED_EXTENSIONS


# ─── Metadata Endpoint ───────────────────────────────────────────────

@app.route("/api/metadata", methods=["GET"])
def api_metadata():
    """Return supported countries and PII categories.

    Returns JSON: {
        "countries": [{"code": "IN", "label": "🇮🇳 India (+91)"}, ...],
        "default_country": "IN",
        "pii_categories": [
            {"id": "credit_card", "label": "Credit Card Numbers"},
            {"id": "phone_number", "label": "Mobile Numbers"},
            {"id": "aadhaar_number", "label": "Aadhaar Numbers"},
            {"id": "passport_number", "label": "Passport Numbers"},
            {"id": "person_name", "label": "Person Names"}
        ],
        "review_names_supported": true
    }
    """
    countries = [
        {"code": code, "label": COUNTRY_LABELS.get(code, code)}
        for code in sorted(VALID_COUNTRIES)
    ]
    return jsonify({
        "countries": countries,
        "default_country": DEFAULT_COUNTRY_CODE,
        "pii_categories": [
            {"id": "credit_card", "label": "Credit Card Numbers"},
            {"id": "phone_number", "label": "Mobile Numbers"},
            {"id": "aadhaar_number", "label": "Aadhaar Numbers"},
            {"id": "passport_number", "label": "Passport Numbers"},
            {"id": "person_name", "label": "Person Names"},
        ],
        "review_names_supported": True,
    })


# ─── Routes ──────────────────────────────────────────────────────────

@app.route("/")
def index():
    """Serve the main UI page."""
    return send_from_directory("ui", "index.html")


@app.route("/api/sanitize", methods=["POST"])
def api_sanitize():
    """Sanitize text sent from the UI.

    Expects JSON: {
        "text": "...",
        "mask_cards": true,
        "mask_phones": true,
        "mask_aadhaar": true,
        "mask_passports": true,
        "mask_names": true,
        "review_names": false,
        "country_code": "IN"
    }
    Returns JSON: {
        "sanitized": "...",
        "masked_count": N,
        "detected_pii": {
            "person_names": [...],
            "mobile_numbers": [...],
            "aadhaar_numbers": [...],
            "passport_numbers": [...],
            "credit_card_numbers": [...]
        }
    }

    Security notes:
    - The raw `text` field may contain sensitive customer data. It is never
      written to application logs.
    - Invalid or missing JSON returns a generic 400 error without exposing
      internal system details.
    """
    if not request.is_json:
        logger.warning(
            "Invalid content type",
            extra={"method": request.method, "path": request.path, "status_code": 400},
        )
        return jsonify({"error": "Request must be JSON"}), 400

    data = request.get_json(silent=True)
    if data is None:
        logger.warning(
            "Invalid JSON format",
            extra={"method": request.method, "path": request.path, "status_code": 400},
        )
        return jsonify({"error": "Invalid JSON format"}), 400

    text = data.get("text", "")
    mask_cards = bool(data.get("mask_cards", True))
    mask_phones = bool(data.get("mask_phones", True))
    mask_aadhaar = bool(data.get("mask_aadhaar", True))
    mask_passports = bool(data.get("mask_passports", True))
    mask_names = bool(data.get("mask_names", True))
    review_names = bool(data.get("review_names", False))
    country_code = data.get("country_code", "IN")

    # Validate country_code against supported list
    if country_code not in VALID_COUNTRIES:
        country_code = Config.DEFAULT_COUNTRY_CODE

    # Validate that text is a string before processing
    if not isinstance(text, str):
        logger.warning(
            "Invalid text field type",
            extra={
                "method": request.method,
                "path": request.path,
                "status_code": 400,
            },
        )
        return jsonify({"error": "Field 'text' must be a string"}), 400

    # Build rules based on toggles
    rules = []
    if mask_cards:
        rules.append(("credit_card", mask_credit_cards))
    if mask_phones:
        rules.append(("phone_number", lambda t: mask_phone_numbers(t, country_code)))
    if mask_aadhaar:
        rules.append(("aadhaar_number", mask_aadhaar_numbers))
    if mask_passports:
        rules.append(("passport_number", mask_passport_numbers))

    temp_sanitizer = Sanitizer(
        rules=rules,
        country_code=country_code,
        mask_names=mask_names,
        review_names=review_names,
    )
    result = temp_sanitizer.sanitize(text)

    # Count masked items in result
    masked_count = len(re.findall(r"\*{2,}", result))

    # Get detections for response — detect PII in original text for reporting
    name_detections = temp_sanitizer.get_detections()["person_names"]

    # Detect credit cards in original text
    credit_card_detections = []
    for match in _CARD_PATTERN.finditer(text):
        raw = match.group(0)
        digits = _digits_only(raw)
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            credit_card_detections.append({"text": raw, "start": match.start(), "end": match.end()})

    # Detect mobile numbers in original text
    phone_pattern = _PHONE_PATTERNS.get(country_code, _PHONE_FALLBACK)
    mobile_detections = []
    for match in phone_pattern.finditer(text):
        raw = match.group(0)
        digits = [ch for ch in raw if ch.isdigit()]
        if len(digits) >= 4:
            mobile_detections.append({"text": raw, "start": match.start(), "end": match.end()})

    # Detect Aadhaar numbers in original text
    aadhaar_detections = []
    for match in _AADHAAR_PATTERN.finditer(text):
        raw = match.group(0)
        digits = _digits_only(raw)
        if len(digits) == 12 and _verhoeff_valid(digits):
            aadhaar_detections.append({"text": raw, "start": match.start(), "end": match.end()})

    # Detect passport numbers in original text (context-aware)
    passport_detections = []
    for keyword in _PASSPORT_CONTEXT_KEYWORDS:
        for kw_match in re.finditer(re.escape(keyword), text, re.IGNORECASE):
            start = max(0, kw_match.end() - 10)
            end = min(len(text), kw_match.end() + 60)
            window = text[start:end]
            for match in _PASSPORT_PATTERN.finditer(window):
                passport_detections.append({
                    "text": match.group(0),
                    "start": start + match.start(),
                    "end": start + match.end(),
                })

    detected_pii = {
        "person_names": name_detections,
        "review_names": temp_sanitizer.get_detections()["review_names"],
        "credit_card_numbers": credit_card_detections,
        "mobile_numbers": mobile_detections,
        "aadhaar_numbers": aadhaar_detections,
        "passport_numbers": passport_detections,
    }

    # Country code validation for phone numbers
    validation_messages = []
    phone_mismatches = find_country_mismatches(text, country_code)
    for mismatch in phone_mismatches:
        validation_messages.append(mismatch["message"])

    # Log sanitized metadata only — never the raw text or PII.
    logger.info(
        "Sanitization complete",
        extra={
            "method": request.method,
            "path": request.path,
            "status_code": 200,
            "masked_count": masked_count,
            "country_code": country_code,
            "mask_cards": mask_cards,
            "mask_phones": mask_phones,
            "mask_aadhaar": mask_aadhaar,
            "mask_passports": mask_passports,
            "mask_names": mask_names,
            "review_names": review_names,
        },
    )

    return jsonify({
        "sanitized": result,
        "masked_count": masked_count,
        "detected_pii": detected_pii,
        "validation_messages": validation_messages,
    })


@app.route("/api/upload", methods=["POST"])
def api_upload():
    """Upload a document for redaction.

    Expects multipart/form-data with:
    - file: the document to redact
    - country_code: ISO country code (optional, default IN)
    - mask_cards: "true"/"false" (optional, default true)
    - mask_phones: "true"/"false" (optional, default true)
    - mask_aadhaar: "true"/"false" (optional, default true)
    - mask_passports: "true"/"false" (optional, default true)
    - mask_names: "true"/"false" (optional, default true)

    Returns JSON: {
        "job_id": "...",
        "filename": "...",
        "status": "processing" | "completed" | "failed",
        "masked_count": N,
        "download_url": "/api/download/<job_id>"
    }
    """
    if "file" not in request.files:
        logger.warning(
            "No file in upload request",
            extra={"method": request.method, "path": request.path, "status_code": 400},
        )
        return jsonify({"error": "No file provided"}), 400

    file = request.files["file"]
    if file.filename == "":
        logger.warning(
            "Empty filename in upload request",
            extra={"method": request.method, "path": request.path, "status_code": 400},
        )
        return jsonify({"error": "No file selected"}), 400

    if not _allowed_file(file.filename):
        logger.warning(
            "Unsupported file type",
            extra={
                "method": request.method,
                "path": request.path,
                "status_code": 400,
                "filename": file.filename,
            },
        )
        return jsonify({
            "error": f"Unsupported file type. Supported: {', '.join(sorted(SUPPORTED_EXTENSIONS))}"
        }), 400

    country_code = request.form.get("country_code", Config.DEFAULT_COUNTRY_CODE)
    if country_code not in VALID_COUNTRIES:
        country_code = Config.DEFAULT_COUNTRY_CODE

    mask_cards = request.form.get("mask_cards", "true").lower() == "true"
    mask_phones = request.form.get("mask_phones", "true").lower() == "true"
    mask_aadhaar = request.form.get("mask_aadhaar", "true").lower() == "true"
    mask_passports = request.form.get("mask_passports", "true").lower() == "true"
    mask_names = request.form.get("mask_names", "true").lower() == "true"

    # Generate a secure, random job ID.
    job_id = str(uuid.uuid4())
    original_filename = file.filename
    safe_filename = f"{job_id}_{original_filename}"
    input_path = os.path.join(UPLOAD_FOLDER, safe_filename)
    output_filename = f"redacted_{original_filename}"
    output_path = os.path.join(UPLOAD_FOLDER, f"{job_id}_{output_filename}")

    # Save the uploaded file securely.
    file.save(input_path)

    # Store initial job status.
    with _jobs_lock:
        _jobs[job_id] = {
            "status": "processing",
            "filename": original_filename,
            "masked_count": 0,
            "error": None,
            "output_path": output_path,
        }

    # Process the document synchronously (for simplicity; can be async later).
    try:
        processor = DocumentProcessor(
            country_code=country_code,
            mask_cards=mask_cards,
            mask_phones=mask_phones,
            mask_aadhaar=mask_aadhaar,
            mask_passports=mask_passports,
            mask_names=mask_names,
        )
        result = processor.process_file(input_path, output_path)

        with _jobs_lock:
            _jobs[job_id]["status"] = "completed" if result["success"] else "failed"
            _jobs[job_id]["masked_count"] = result["masked_count"]
            _jobs[job_id]["error"] = result["error"]

        # Clean up the input file after processing.
        try:
            os.remove(input_path)
        except OSError:
            pass

        # Log completion metadata only — never document contents.
        logger.info(
            "Document processing complete",
            extra={
                "method": request.method,
                "path": request.path,
                "status_code": 200 if result["success"] else 500,
                "job_id": job_id,
                "filename": original_filename,
                "masked_count": result["masked_count"],
            },
        )

    except Exception as exc:  # noqa: BLE001
        with _jobs_lock:
            _jobs[job_id]["status"] = "failed"
            _jobs[job_id]["error"] = str(exc)
        logger.error(
            "Document processing failed",
            extra={
                "method": request.method,
                "path": request.path,
                "status_code": 500,
                "job_id": job_id,
                "filename": original_filename,
            },
        )

    return jsonify({
        "job_id": job_id,
        "filename": original_filename,
        "status": _jobs[job_id]["status"],
        "masked_count": _jobs[job_id]["masked_count"],
        "download_url": f"/api/download/{job_id}",
    })


@app.route("/api/upload/status/<job_id>", methods=["GET"])
def api_upload_status(job_id):
    """Check the status of a document processing job."""
    with _jobs_lock:
        job = _jobs.get(job_id)

    if job is None:
        logger.warning(
            "Job not found",
            extra={"method": request.method, "path": request.path, "status_code": 404},
        )
        return jsonify({"error": "Job not found"}), 404

    return jsonify({
        "job_id": job_id,
        "filename": job["filename"],
        "status": job["status"],
        "masked_count": job["masked_count"],
        "error": job["error"],
        "download_url": f"/api/download/{job_id}" if job["status"] == "completed" else None,
    })


@app.route("/api/download/<job_id>", methods=["GET"])
def api_download(job_id):
    """Download a redacted document.

    The file is removed after being served to ensure secure cleanup.
    """
    with _jobs_lock:
        job = _jobs.get(job_id)

    if job is None:
        logger.warning(
            "Download: job not found",
            extra={"method": request.method, "path": request.path, "status_code": 404},
        )
        return jsonify({"error": "Job not found"}), 404

    if job["status"] != "completed":
        logger.warning(
            "Download: job not completed",
            extra={"method": request.method, "path": request.path, "status_code": 400},
        )
        return jsonify({"error": "Document not ready for download"}), 400

    output_path = job["output_path"]
    if not os.path.exists(output_path):
        logger.warning(
            "Download: file not found",
            extra={"method": request.method, "path": request.path, "status_code": 404},
        )
        return jsonify({"error": "Redacted file not found"}), 404

    original_filename = job["filename"]
    download_name = f"redacted_{original_filename}"

    # Log download metadata only — never document contents.
    logger.info(
        "Document download",
        extra={
            "method": request.method,
            "path": request.path,
            "status_code": 200,
            "job_id": job_id,
            "filename": original_filename,
        },
    )

    # Serve the file and schedule cleanup.
    def _remove_file():
        try:
            os.remove(output_path)
        except OSError:
            pass
        with _jobs_lock:
            if job_id in _jobs:
                del _jobs[job_id]

    response = send_from_directory(
        UPLOAD_FOLDER,
        os.path.basename(output_path),
        as_attachment=True,
        download_name=download_name,
    )
    response.call_on_close(_remove_file)
    return response


@app.errorhandler(413)
def request_too_large(e):
    """Handle requests that exceed MAX_CONTENT_LENGTH."""
    logger.warning(
        "Request too large",
        extra={
            "method": request.method,
            "path": request.path,
            "status_code": 413,
        },
    )
    return jsonify({"error": "Request too large. Maximum size is 10 MB."}), 413


@app.errorhandler(400)
def bad_request(e):
    """Handle bad requests without exposing internal details."""
    logger.warning(
        "Bad request",
        extra={
            "method": request.method,
            "path": request.path,
            "status_code": 400,
        },
    )
    return jsonify({"error": "Invalid request"}), 400


@app.errorhandler(500)
def internal_error(e):
    """Handle server errors without exposing internal details."""
    logger.error(
        "Internal server error",
        extra={
            "method": request.method,
            "path": request.path,
            "status_code": 500,
        },
    )
    return jsonify({"error": "Something went wrong on the server"}), 500


if __name__ == "__main__":
    # Security: debug mode controlled by config (FLASK_ENV).
    # Never enable debug in production.
    app.run(debug=Config.DEBUG, port=int(os.environ.get("PORT", "5000")))
