# ScamShield_v2
# 🛡️ ScamShield AI

**Multimodal Pan-India Cyber-Fraud Detector & 10-Layer Screenshot Forensics Lab**

ScamShield AI is a real-time cyber-safety web application built for Indian users to detect **Digital Arrest calls**, **AI-generated / Photoshopped UPI payment receipts**, **KYC phishing links**, and **fraudulent audio/video call recordings** across **14 Indian languages** with spoken voice alerts.

---

## ✨ Key Features

- **💬 Message & URL Scanner:** Detects Digital Arrest threats, KYC phishing links, fake job/lottery offers, and social-engineering SMS/WhatsApp messages, with built-in one-click demo presets.
- **🖼️ 10-Layer Screenshot & UPI Forensics Lab:** Combines deterministic pixel/metadata analysis (Layers 1–9) with Gemini Multimodal Vision & Indian UPI Domain Forensics (Layer 10) to catch both **Photoshop edits** and **clean AI-generated / fake-app UPI receipts**—even after WhatsApp JPEG recompression.
- **🎙️ Call & Video Recording Analyzer:** Supports `.mp3`, `.wav`, `.m4a`, `.ogg`, `.opus`, `.aac`, `.flac`, `.mp4`, and `.webm` recordings. Automatically normalizes browser MIME types and uses the **Gemini Files API** for recordings larger than 15 MB. Calibrated to distinguish genuine bank branch KYC reminders from actual OTP/PIN/Digital Arrest scams.
- **🌐 14 Indian Languages + Voice Alerts:** Generates localized threat reports across 14 Indian languages (English, Hindi, Marathi, Bengali, Tamil, Telugu, Gujarati, Kannada, Malayalam, Punjabi, Urdu, Nepali, Odia, Assamese) with `gTTS` audio warnings for 12 languages.
- **🏴 Local Scam Template Registry (pHash):** Save perceptual hashes (`scam_hashes.json`) of confirmed fake screenshots to flag repeat templates instantly.
- **🎨 Reactive Spatial Glassmorphism UI:** Interactive HTML5 Constellation Grid background and custom animated SVG shield logo that dynamically shift from **Cyber-Cyan** to **Crimson Red Alert** when a scam is detected.

---

## 🤖 AI Models & Tools Used

### Runtime AI Stack (Inside the Application)
| Component | Model / Library | Purpose |
| :--- | :--- | :--- |
| **Core Multimodal Reasoning (Layer 10)** | **Google Gemini** (`gemini-3.5-flash-lite` primary, auto-fallback to `gemini-2.5-flash` & `gemini-2.5-flash-lite`) via `google-genai` SDK | Structured JSON scam classification (`Pydantic`), Indian UPI UI-domain forensics, and audio/video call analysis |
| **Advisory AI-Image Classifier (Layer 9, Optional)** | **SwinV2** (`haywoodsloan/ai-image-detector-deploy`) via Hugging Face `transformers` | Local deep-learning synthetic image probability check (enabled via sidebar toggle) |
| **OCR Layout Verification (Layer 7, Optional)** | **EasyOCR** | Detects skewed text baselines and garbled tokens in edited screenshots |
| **Multilingual Voice Alerts** | **gTTS** (Google Text-to-Speech) | Converts localized threat summaries into playable MP3 voice alerts |

### AI Tools Used for Development
- **Google Gemini:** System architecture design, 10-layer forensic pipeline engineering, false-positive prompt calibration (genuine UPI receipts & physical-branch bank KYC calls), and debugging.
- **Antigravity IDE:** AI-assisted code editing, refactoring, and local testing workflow.

---

## 📂 Project Structure

```text
ScamShield_v2/
├── app.py                  # Streamlit UI, Constellation Canvas, SVG Logo, Mode Router & Report Renderer
├── analyzer.py             # Gemini API client, Pydantic schema, 503/429 fallback, MIME/Files API handler
├── forensics.py            # Layers 1–9 image forensic pipeline (EXIF, C2PA, ELA, FFT, Noise, pHash, ML)
├── requirements.txt        # Python dependencies for local & Streamlit Cloud deployment
├── .gitignore              # Keeps secrets.toml, __pycache__, and local hashes off GitHub
└── .streamlit/
    └── secrets.toml        # Local-only GEMINI_API_KEY (excluded from Git)
