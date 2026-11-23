const inputText = document.getElementById('inputText');
const outputText = document.getElementById('outputText');
const toggleCard = document.getElementById('toggleCard');
const togglePhone = document.getElementById('togglePhone');
const toggleAadhaar = document.getElementById('toggleAadhaar');
const togglePassport = document.getElementById('togglePassport');
const toggleName = document.getElementById('toggleName');
const toggleReview = document.getElementById('toggleReview');
const countrySelect = document.getElementById('countrySelect');
const copyBtn = document.getElementById('copyBtn');
const maskCountEl = document.getElementById('maskCount');
const charCountEl = document.getElementById('charCount');

// Document upload elements
const uploadArea = document.getElementById('uploadArea');
const fileInput = document.getElementById('fileInput');
const docCountrySelect = document.getElementById('docCountrySelect');
const uploadStatus = document.getElementById('uploadStatus');
const uploadResult = document.getElementById('uploadResult');
const uploadError = document.getElementById('uploadError');
const statusMessage = document.getElementById('statusMessage');
const errorMessage = document.getElementById('errorMessage');
const resultFilename = document.getElementById('resultFilename');
const resultCount = document.getElementById('resultCount');
const downloadBtn = document.getElementById('downloadBtn');

// PII summary elements
const piiSummary = document.getElementById('piiSummary');
const piiList = document.getElementById('piiList');
const piiClose = document.getElementById('piiClose');

// Validation messages elements
const validationMessages = document.getElementById('validationMessages');
const validationList = document.getElementById('validationList');

const API_URL = '/api/sanitize';
const METADATA_URL = '/api/metadata';
const UPLOAD_URL = '/api/upload';
const STATUS_URL = '/api/upload/status/';
const DOWNLOAD_URL = '/api/download/';
let debounceTimer;
let currentJobId = null;
let countries = []; // populated from /api/metadata

// ── Sample Prompts Data ──
const SAMPLE_PROMPTS = {
  banking: `Banking Complaint: Cardholder John Smith. Card 4111111111111111 was charged twice. Please contact me at +919876543210 to resolve this urgent matter.`,

  payment: `Payment Dispute: My card 4111-1111-1111-1111 was charged incorrectly. Name on card: Jane Doe. Aadhaar: 432101234567. Passport: A1234567. Call +15551234567.`,

  insurance: `Insurance Claim: Account holder Alice Johnson. Policy payment made via card 4222222222222. Phone: +442079460958. Aadhaar number 432101234567.`,

  ecommerce: `E-commerce Refund: Customer Bob Wilson. Card 4111111111111111. Refund requested for order #12345. Contact +61412345678. Passport number B2345678.`,

  security: `Corporate Security Incident: Employee Carol Davis. Corporate card 4333333333333333 compromised. Contact +493012345678. Aadhaar: 432101234568 (invalid - should not mask).`
};

// ── Sample Prompts ──
function loadSample(sampleKey) {
  const text = SAMPLE_PROMPTS[sampleKey];
  if (!text) return;
  inputText.value = text;
  updateOutput();
}

// ── Live text redaction (unchanged functionality) ──
async function sanitizeViaApi(text, maskCards, maskPhones, maskAadhaar, maskPassports, maskNames, reviewNames, countryCode) {
  const res = await fetch(API_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      text,
      mask_cards: maskCards,
      mask_phones: maskPhones,
      mask_aadhaar: maskAadhaar,
      mask_passports: maskPassports,
      mask_names: maskNames,
      review_names: reviewNames,
      country_code: countryCode,
    }),
  });

  if (!res.ok) {
    throw new Error(`Request failed`);
  }
  return res.json();
}

async function updateOutput() {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(async () => {
    const text = inputText.value;
    charCountEl.textContent = `${text.length} character${text.length !== 1 ? 's' : ''}`;

    if (!text.trim()) {
      outputText.value = '';
      maskCountEl.textContent = '0 items masked';
      copyBtn.disabled = true;
      piiSummary.classList.add('hidden');
      piiList.innerHTML = '';
      validationMessages.classList.add('hidden');
      validationList.innerHTML = '';
      return;
    }

    try {
      const data = await sanitizeViaApi(
        text,
        toggleCard.checked,
        togglePhone.checked,
        toggleAadhaar.checked,
        togglePassport.checked,
        toggleName.checked,
        toggleReview.checked,
        countrySelect.value
      );
      outputText.value = data.sanitized;
      maskCountEl.textContent = `${data.masked_count} item${data.masked_count !== 1 ? 's' : ''} masked`;

      // Show PII summary if any detections
      renderPiiSummary(data.detected_pii || {});

      // Show validation messages if any
      renderValidationMessages(data.validation_messages || []);
    } catch (err) {
      outputText.value = 'Unable to sanitize. Please check your connection and try again.';
      piiSummary.classList.add('hidden');
      validationMessages.classList.add('hidden');
    }

    copyBtn.disabled = !outputText.value.trim() || outputText.value.startsWith('Unable to sanitize');
  }, 300);
}

function renderPiiSummary(detected) {
  piiList.innerHTML = '';

  const items = [];

  // Person names
  if (detected.person_names && detected.person_names.length > 0) {
    for (const p of detected.person_names) {
      items.push({
        label: p.text || 'Unknown',
        badge: p.needs_review ? 'REVIEW' : 'MASKED',
        badgeClass: p.needs_review ? 'pii-badge-review' : 'pii-badge-high',
        confidence: p.confidence,
      });
    }
  }

  if (items.length > 0) {
    for (const item of items) {
      const el = document.createElement('div');
      el.className = 'pii-item';
      el.innerHTML = `
        <span class="pii-item-text">${escapeHtml(item.label)}</span>
        <div class="pii-item-meta">
          <span class="pii-item-badge ${item.badgeClass}">${item.badge}</span>
          ${item.confidence ? `<span style="color:var(--text-muted);">${item.confidence}</span>` : ''}
        </div>
      `;
      piiList.appendChild(el);
    }
    piiSummary.classList.remove('hidden');
  } else {
    piiSummary.classList.add('hidden');
  }
}

function renderValidationMessages(messages) {
  validationList.innerHTML = '';
  if (messages && messages.length > 0) {
    for (const msg of messages) {
      const li = document.createElement('li');
      li.textContent = msg;
      validationList.appendChild(li);
    }
    validationMessages.classList.remove('hidden');
  } else {
    validationMessages.classList.add('hidden');
  }
}

function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}

// ── Country selector ──
async function loadCountries() {
  try {
    const res = await fetch(METADATA_URL);
    if (!res.ok) throw new Error('Failed to load metadata');
    const data = await res.json();
    countries = data.countries || [];

    // Populate both country selectors
    for (const select of [countrySelect, docCountrySelect]) {
      select.innerHTML = '';
      for (const c of countries) {
        const opt = document.createElement('option');
        opt.value = c.code;
        opt.textContent = c.label;
        if (c.code === data.default_country) {
          opt.selected = true;
        }
        select.appendChild(opt);
      }
    }
  } catch (err) {
    // Fallback: populate with defaults
    const defaults = [
      { code: 'IN', label: '🇮🇳 India (+91)' },
      { code: 'US', label: '🇺🇸 USA (+1)' },
      { code: 'GB', label: '🇬🇧 UK (+44)' },
      { code: 'CA', label: '🇨🇦 Canada (+1)' },
      { code: 'AU', label: '🇦🇺 Australia (+61)' },
      { code: 'DE', label: '🇩🇪 Germany (+49)' },
      { code: 'FR', label: '🇫🇷 France (+33)' },
      { code: 'AE', label: '🇦🇪 UAE (+971)' },
    ];
    for (const select of [countrySelect, docCountrySelect]) {
      select.innerHTML = '';
      for (const c of defaults) {
        const opt = document.createElement('option');
        opt.value = c.code;
        opt.textContent = c.label;
        if (c.code === 'IN') opt.selected = true;
        select.appendChild(opt);
      }
    }
  }
}

// ── Document upload ──
function showUploadStatus(message) {
  uploadStatus.classList.remove('hidden');
  uploadResult.classList.add('hidden');
  uploadError.classList.add('hidden');
  statusMessage.textContent = message;
}

function showUploadResult(filename, maskedCount, jobId) {
  uploadStatus.classList.add('hidden');
  uploadResult.classList.remove('hidden');
  uploadError.classList.add('hidden');
  resultFilename.textContent = filename;
  resultCount.textContent = `${maskedCount} item${maskedCount !== 1 ? 's' : ''} masked`;
  downloadBtn.dataset.jobId = jobId;
  currentJobId = jobId;
}

function showUploadError(message) {
  uploadStatus.classList.add('hidden');
  uploadResult.classList.add('hidden');
  uploadError.classList.remove('hidden');
  errorMessage.textContent = message;
}

async function pollJobStatus(jobId) {
  const maxAttempts = 60;
  let attempts = 0;

  while (attempts < maxAttempts) {
    try {
      const res = await fetch(`${STATUS_URL}${jobId}`);
      if (!res.ok) throw new Error('Status check failed');
      const data = await res.json();

      if (data.status === 'completed') {
        showUploadResult(data.filename, data.masked_count, jobId);
        return;
      }
      if (data.status === 'failed') {
        showUploadError(data.error || 'Processing failed');
        return;
      }

      attempts++;
      await new Promise(resolve => setTimeout(resolve, 1000));
    } catch (err) {
      attempts++;
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
  }

  showUploadError('Processing timed out. Please try again.');
}

async function uploadFile(file) {
  const formData = new FormData();
  formData.append('file', file);
  formData.append('country_code', docCountrySelect.value);
  formData.append('mask_cards', toggleCard.checked);
  formData.append('mask_phones', togglePhone.checked);
  formData.append('mask_aadhaar', toggleAadhaar.checked);
  formData.append('mask_passports', togglePassport.checked);
  formData.append('mask_names', toggleName.checked);

  showUploadStatus('Uploading document…');

  try {
    const res = await fetch(UPLOAD_URL, {
      method: 'POST',
      body: formData,
    });

    if (!res.ok) {
      const errorData = await res.json().catch(() => ({}));
      throw new Error(errorData.error || 'Upload failed');
    }

    const data = await res.json();

    if (data.status === 'completed') {
      showUploadResult(data.filename, data.masked_count, data.job_id);
      currentJobId = data.job_id;
    } else {
      pollJobStatus(data.job_id);
    }
  } catch (err) {
    showUploadError(err.message);
  }
}

// ── Event listeners ──
// Real-time sanitization (debounced) as user types
inputText.addEventListener('input', updateOutput);

// Sample prompts buttons
document.querySelectorAll('.sample-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    const sampleKey = btn.dataset.sample;
    loadSample(sampleKey);
  });
});

// Toggle changes re-run sanitization
toggleCard.addEventListener('change', updateOutput);
togglePhone.addEventListener('change', updateOutput);
toggleAadhaar.addEventListener('change', updateOutput);
togglePassport.addEventListener('change', updateOutput);
toggleName.addEventListener('change', updateOutput);
toggleReview.addEventListener('change', updateOutput);

// Country selection changes re-run sanitization
countrySelect.addEventListener('change', updateOutput);

// Copy to clipboard
copyBtn.addEventListener('click', async () => {
  await navigator.clipboard.writeText(outputText.value);
  const original = copyBtn.textContent;
  copyBtn.textContent = 'Copied!';
  copyBtn.classList.add('btn-copied');
  setTimeout(() => {
    copyBtn.textContent = original;
    copyBtn.classList.remove('btn-copied');
  }, 1500);
});

// PII summary close
piiClose.addEventListener('click', () => {
  piiSummary.classList.add('hidden');
});

// ── Document upload event listeners ──
uploadArea.addEventListener('click', () => {
  fileInput.click();
});

uploadArea.addEventListener('dragover', (e) => {
  e.preventDefault();
  uploadArea.classList.add('drag-over');
});

uploadArea.addEventListener('dragleave', () => {
  uploadArea.classList.remove('drag-over');
});

uploadArea.addEventListener('drop', (e) => {
  e.preventDefault();
  uploadArea.classList.remove('drag-over');
  const files = e.dataTransfer.files;
  if (files.length > 0) {
    handleFileSelected(files[0]);
  }
});

fileInput.addEventListener('change', (e) => {
  if (e.target.files.length > 0) {
    handleFileSelected(e.target.files[0]);
  }
});

function handleFileSelected(file) {
  const maxSize = 10 * 1024 * 1024; // 10 MB
  if (file.size > maxSize) {
    showUploadError(`File too large: ${(file.size / (1024 * 1024)).toFixed(1)} MB. Maximum: 10 MB.`);
    return;
  }

  const ext = file.name.substring(file.name.lastIndexOf('.')).toLowerCase();
  const allowed = ['.pdf', '.docx', '.txt', '.csv'];
  if (!allowed.includes(ext)) {
    showUploadError(`Unsupported file type: ${ext}. Supported: PDF, DOCX, TXT, CSV.`);
    return;
  }

  uploadFile(file);
}

downloadBtn.addEventListener('click', () => {
  if (currentJobId) {
    window.location.href = `${DOWNLOAD_URL}${currentJobId}`;
  }
});

// ── Initialize ──
loadCountries();
updateOutput();
