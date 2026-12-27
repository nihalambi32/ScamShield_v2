import json
import os
import tempfile
from io import BytesIO
from pathlib import Path
from typing import Optional

import numpy as np
from PIL import Image, ImageChops, ImageEnhance, ExifTags

# Optional forensic libraries (graceful fallback if not installed)
try:
    import exifread
except ImportError:
    exifread = None

try:
    import c2pa
except ImportError:
    c2pa = None

try:
    from scipy.ndimage import median_filter
except ImportError:
    median_filter = None

try:
    import imagehash
except ImportError:
    imagehash = None

try:
    import easyocr
except ImportError:
    easyocr = None

try:
    from transformers import pipeline as hf_pipeline
except ImportError:
    hf_pipeline = None


EDITING_TOOL_SIGNATURES = (
    "photoshop", "adobe", "picsart", "canva", "gimp", "snapseed",
    "pixlr", "figma", "lightroom", "inshot", "paint", "midjourney",
    "dall-e", "stable diffusion", "firefly", "gemini", "imagen",
)

AI_DEFAULT_DIMENSIONS = {
    (512, 512), (768, 768), (1024, 1024),
    (1024, 1792), (1792, 1024), (1536, 1536), (2048, 2048),
}

WHATSAPP_COMMON_LONG_EDGES = {1280, 1600}

HASH_DB_PATH = Path("scam_hashes.json")

_OCR_READER = None
_AI_CLASSIFIER = None


def _get_ocr_reader():
    global _OCR_READER
    if _OCR_READER is None and easyocr is not None:
        _OCR_READER = easyocr.Reader(["en"], gpu=False, verbose=False)
    return _OCR_READER


def _get_ai_classifier():
    global _AI_CLASSIFIER
    if _AI_CLASSIFIER is None and hf_pipeline is not None:
        _AI_CLASSIFIER = hf_pipeline(
            "image-classification",
            model="haywoodsloan/ai-image-detector-deploy",
        )
    return _AI_CLASSIFIER


def save_scam_phash(phash_hex: str, label: str = "Confirmed Fake Screenshot") -> None:
    """Save a confirmed fake screenshot's pHash to local scam_hashes.json (Layer 8)."""
    db = {}
    if HASH_DB_PATH.exists():
        try:
            db = json.loads(HASH_DB_PATH.read_text(encoding="utf-8"))
        except Exception:
            db = {}
    db[phash_hex] = label
    HASH_DB_PATH.write_text(json.dumps(db, indent=2), encoding="utf-8")


# --- LAYER 1: EXIF & Metadata Inspection (+ WhatsApp JPEG Detection) ---
def _check_exif_metadata(img: Image.Image, image_bytes: bytes) -> dict:
    detected_editors = set()
    blobs = []
    has_exif = False

    for k, v in (img.info or {}).items():
        if isinstance(v, (str, bytes)):
            val = v.decode("utf-8", errors="ignore") if isinstance(v, bytes) else v
            blobs.append(f"{k}: {val[:200]}")

    try:
        exif = img.getexif()
        if exif:
            has_exif = True
            for tag_id, val in exif.items():
                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                blobs.append(f"{tag_name}: {str(val)[:200]}")
    except Exception:
        pass

    if exifread is not None:
        try:
            tags = exifread.process_file(BytesIO(image_bytes), details=False)
            if tags:
                has_exif = True
            for k, v in tags.items():
                blobs.append(f"{k}: {str(v)[:150]}")
        except Exception:
            pass

    combined = " | ".join(blobs).lower()
    for tool in EDITING_TOOL_SIGNATURES:
        if tool in combined:
            detected_editors.add(tool.title())

    if detected_editors:
        return {
            "layer": "1. EXIF & Metadata",
            "status": "ALERT",
            "score": 35,
            "detail": f"Editing/AI software tags found: {', '.join(sorted(detected_editors))}",
        }

    # Detect likely WhatsApp / social-media recompressed JPEG
    img_format = (img.format or "").upper()
    long_edge = max(img.size)
    if img_format in ("JPEG", "JPG") and not has_exif and long_edge in WHATSAPP_COMMON_LONG_EDGES:
        return {
            "layer": "1. EXIF & Metadata",
            "status": "INFO",
            "score": 0,
            "detail": (
                f"Likely WhatsApp/recompressed JPEG ({img.size[0]}×{img.size[1]}, EXIF stripped) — "
                "pixel forensics (EXIF/C2PA/ELA) have reduced sensitivity; deferring to Layer 10 UI/Domain Forensics."
            ),
        }

    return {
        "layer": "1. EXIF & Metadata",
        "status": "PASS",
        "score": 0,
        "detail": "No editing software tags found in headers (missing camera EXIF is normal for screenshots).",
    }


# --- LAYER 2: C2PA Content Credentials ---
def _check_c2pa(image_bytes: bytes, suffix: str = ".png") -> dict:
    if c2pa is None:
        return {
            "layer": "2. C2PA Credentials",
            "status": "SKIPPED",
            "score": 0,
            "detail": "c2pa-python not installed (install with `pip install c2pa-python`).",
        }

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            tmp.write(image_bytes)
            tmp_path = tmp.name

        reader = c2pa.Reader(tmp_path)
        manifest_json = reader.json()
        if manifest_json:
            lower = manifest_json.lower()
            ai_markers = (
                "trainedalgorithmicmedia",
                "compositewithtrainedalgorithmicmedia",
                "openai",
                "adobe firefly",
                "midjourney",
            )
            if any(m in lower for m in ai_markers):
                return {
                    "layer": "2. C2PA Credentials",
                    "status": "ALERT",
                    "score": 40,
                    "detail": "C2PA manifest confirms AI-generated or AI-edited content.",
                }
            return {
                "layer": "2. C2PA Credentials",
                "status": "INFO",
                "score": 5,
                "detail": "Valid C2PA manifest detected (signed media).",
            }
    except Exception:
        pass
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass

    return {
        "layer": "2. C2PA Credentials",
        "status": "PASS",
        "score": 0,
        "detail": "No C2PA AI-generation credentials found.",
    }


# --- LAYER 3: Error Level Analysis (ELA) ---
def _check_ela(rgb_img: Image.Image) -> tuple[dict, bytes]:
    resaved_buf = BytesIO()
    rgb_img.save(resaved_buf, format="JPEG", quality=90)
    resaved_buf.seek(0)
    resaved_img = Image.open(resaved_buf)

    ela_diff = ImageChops.difference(rgb_img, resaved_img)
    ela_arr = np.asarray(ela_diff, dtype=np.float32).mean(axis=2)

    h, w = ela_arr.shape
    bh, bw = max(1, h // 8), max(1, w // 8)
    tile_means = [
        float(ela_arr[r : r + bh, c : c + bw].mean())
        for r in range(0, h - bh + 1, bh)
        for c in range(0, w - bw + 1, bw)
    ]
    median_tile = float(np.median(tile_means)) + 1e-5
    max_tile = float(np.max(tile_means))
    spike_ratio = round(max_tile / median_tile, 2)

    max_diff = int(np.max(ela_arr))
    scale = min(14.0, 255.0 / max_diff) if max_diff > 0 else 1.0
    ela_heatmap = ImageEnhance.Brightness(ela_diff).enhance(scale)
    ela_buf = BytesIO()
    ela_heatmap.save(ela_buf, format="PNG")

    if spike_ratio >= 6.0 and max_tile >= 8.0:
        result = {
            "layer": "3. Error Level Analysis (ELA)",
            "status": "ALERT",
            "score": 25,
            "detail": f"Strong localized compression spike (ratio {spike_ratio}x, peak {max_diff}/255) — possible pasted/edited region.",
        }
    elif spike_ratio >= 3.8 and max_tile >= 5.0:
        result = {
            "layer": "3. Error Level Analysis (ELA)",
            "status": "WARN",
            "score": 12,
            "detail": f"Moderate localized ELA variance (ratio {spike_ratio}x, peak {max_diff}/255) — inspect bright patches in heatmap.",
        }
    else:
        result = {
            "layer": "3. Error Level Analysis (ELA)",
            "status": "PASS",
            "score": 0,
            "detail": f"Compression error is uniform across the image (spike ratio {spike_ratio}x, peak {max_diff}/255).",
        }
    return result, ela_buf.getvalue()


# --- LAYER 4: Frequency Analysis (2D FFT) ---
def _check_fft(gray_arr: np.ndarray) -> dict:
    small = np.asarray(
        Image.fromarray(gray_arr.astype(np.uint8)).resize((256, 256)), dtype=np.float32
    )
    f_shift = np.fft.fftshift(np.fft.fft2(small))
    mag = np.log1p(np.abs(f_shift))

    cy, cx = 128, 128
    y, x = np.ogrid[:256, :256]
    dist = np.sqrt((x - cx) ** 2 + (y - cy) ** 2)

    high_freq = mag[dist > 70]
    mid_freq = mag[(dist >= 20) & (dist <= 70)]
    hf_ratio = round(float(high_freq.mean() / (mid_freq.mean() + 1e-5)), 3)
    hf_peak_z = round(float((high_freq.max() - high_freq.mean()) / (high_freq.std() + 1e-5)), 2)

    if hf_peak_z > 6.5:
        return {
            "layer": "4. Frequency Analysis (FFT)",
            "status": "WARN",
            "score": 15,
            "detail": f"Periodic high-frequency spectral peaks detected (z={hf_peak_z}, ratio={hf_ratio}) — common in GAN/Diffusion or resampled edits.",
        }
    return {
        "layer": "4. Frequency Analysis (FFT)",
        "status": "PASS",
        "score": 0,
        "detail": f"Normal spectral distribution (HF/MF ratio={hf_ratio}, peak z={hf_peak_z}).",
    }


# --- LAYER 5: Noise Residual Analysis ---
def _check_noise_residual(gray_arr: np.ndarray) -> tuple[dict, bytes]:
    if median_filter is not None:
        denoised = median_filter(gray_arr, size=3)
    else:
        padded = np.pad(gray_arr, 1, mode="edge")
        denoised = (
            padded[:-2, :-2] + padded[:-2, 1:-1] + padded[:-2, 2:]
            + padded[1:-1, :-2] + padded[1:-1, 1:-1] + padded[1:-1, 2:]
            + padded[2:, :-2] + padded[2:, 1:-1] + padded[2:, 2:]
        ) / 9.0

    residual = np.abs(gray_arr - denoised)

    h, w = residual.shape
    bh, bw = max(1, h // 6), max(1, w // 6)
    stds = [
        float(residual[r : r + bh, c : c + bw].std())
        for r in range(0, h - bh + 1, bh)
        for c in range(0, w - bw + 1, bw)
    ]
    med_std = float(np.median(stds)) + 1e-4
    max_std = float(np.max(stds))
    noise_ratio = round(max_std / med_std, 2)

    vis = np.clip(residual * 10.0, 0, 255).astype(np.uint8)
    noise_buf = BytesIO()
    Image.fromarray(vis).save(noise_buf, format="PNG")

    if noise_ratio >= 8.0 and max_std >= 6.0:
        result = {
            "layer": "5. Noise Residual Analysis",
            "status": "WARN",
            "score": 15,
            "detail": f"Inconsistent regional noise variance (ratio {noise_ratio}x) — possible spliced text or overlay.",
        }
    else:
        result = {
            "layer": "5. Noise Residual Analysis",
            "status": "PASS",
            "score": 0,
            "detail": f"Consistent noise floor across tiles (ratio {noise_ratio}x).",
        }
    return result, noise_buf.getvalue()


# --- LAYER 6: Resolution & Aspect Ratio Check ---
def _check_resolution(width: int, height: int, img_format: str) -> dict:
    aspect = round(width / height, 2) if height else 0.0
    if (width, height) in AI_DEFAULT_DIMENSIONS:
        return {
            "layer": "6. Resolution & Aspect Ratio",
            "status": "ALERT",
            "score": 25,
            "detail": f"{width}×{height} px ({img_format}) matches standard AI-generator default dimensions.",
        }
    if 0.92 <= aspect <= 1.08:
        return {
            "layer": "6. Resolution & Aspect Ratio",
            "status": "WARN",
            "score": 10,
            "detail": f"{width}×{height} px (aspect {aspect}:1) — square dimensions are unusual for uncropped mobile screenshots.",
        }
    return {
        "layer": "6. Resolution & Aspect Ratio",
        "status": "PASS",
        "score": 0,
        "detail": f"{width}×{height} px ({img_format}, aspect {aspect}:1) matches normal phone/desktop dimensions.",
    }


# --- LAYER 7: OCR & Layout Alignment Check ---
def _check_ocr_alignment(rgb_img: Image.Image, enable_heavy_ml: bool) -> dict:
    if not enable_heavy_ml:
        return {
            "layer": "7. OCR & Layout Alignment",
            "status": "SKIPPED",
            "score": 0,
            "detail": "Enable 'Deep ML Forensics' in the sidebar to run EasyOCR baseline checks.",
        }
    reader = _get_ocr_reader()
    if reader is None:
        return {
            "layer": "7. OCR & Layout Alignment",
            "status": "SKIPPED",
            "score": 0,
            "detail": "easyocr not installed (install with `pip install easyocr`).",
        }
    try:
        results = reader.readtext(np.asarray(rgb_img))
        if not results:
            return {
                "layer": "7. OCR & Layout Alignment",
                "status": "PASS",
                "score": 0,
                "detail": "No text blocks detected for baseline alignment check.",
            }

        tilted_count = 0
        low_conf_count = 0
        for bbox, text, conf in results:
            dy = abs(bbox[1][1] - bbox[0][1])
            dx = max(1.0, abs(bbox[1][0] - bbox[0][0]))
            if (dy / dx) > 0.08:
                tilted_count += 1
            if conf < 0.45 and len(text.strip()) >= 3:
                low_conf_count += 1

        if tilted_count >= 2 or low_conf_count >= 4:
            return {
                "layer": "7. OCR & Layout Alignment",
                "status": "WARN",
                "score": 15,
                "detail": f"Layout anomaly: {tilted_count} skewed text baselines and {low_conf_count} garbled/low-confidence tokens.",
            }
        return {
            "layer": "7. OCR & Layout Alignment",
            "status": "PASS",
            "score": 0,
            "detail": f"Scanned {len(results)} text boxes — baselines and OCR legibility appear consistent.",
        }
    except Exception as e:
        return {
            "layer": "7. OCR & Layout Alignment",
            "status": "SKIPPED",
            "score": 0,
            "detail": f"OCR check skipped: {e}",
        }


# --- LAYER 8: Perceptual Hashing (pHash) ---
def _check_phash(rgb_img: Image.Image) -> tuple[dict, str]:
    if imagehash is not None:
        ph = imagehash.phash(rgb_img)
        ph_hex = str(ph)
    else:
        small = np.asarray(rgb_img.convert("L").resize((8, 8)), dtype=np.float32)
        bits = (small > small.mean()).flatten()
        val = 0
        for b in bits:
            val = (val << 1) | int(b)
        ph_hex = f"{val:016x}"

    if HASH_DB_PATH.exists():
        try:
            db = json.loads(HASH_DB_PATH.read_text(encoding="utf-8"))
            for known_hex, label in db.items():
                if imagehash is not None:
                    dist = imagehash.hex_to_hash(ph_hex) - imagehash.hex_to_hash(known_hex)
                else:
                    dist = bin(int(ph_hex, 16) ^ int(known_hex, 16)).count("1")
                if dist <= 8:
                    return (
                        {
                            "layer": "8. Perceptual Hash (pHash)",
                            "status": "ALERT",
                            "score": 50,
                            "detail": f"Matches known scam template '{label}' (Hamming distance={dist}, hash={ph_hex}).",
                        },
                        ph_hex,
                    )
        except Exception:
            pass

    return (
        {
            "layer": "8. Perceptual Hash (pHash)",
            "status": "PASS",
            "score": 0,
            "detail": f"No match in local scam template registry (pHash: {ph_hex}).",
        },
        ph_hex,
    )


# --- LAYER 9: AI-Detector ML Classifier (SwinV2 — Advisory) ---
def _check_ai_classifier(rgb_img: Image.Image, enable_heavy_ml: bool) -> dict:
    if not enable_heavy_ml:
        return {
            "layer": "9. AI-Detector Classifier (ML)",
            "status": "SKIPPED",
            "score": 0,
            "detail": "Enable 'Deep ML Forensics' in the sidebar to run the SwinV2 AI detector.",
        }
    clf = _get_ai_classifier()
    if clf is None:
        return {
            "layer": "9. AI-Detector Classifier (ML)",
            "status": "SKIPPED",
            "score": 0,
            "detail": "transformers/torch not installed (install with `pip install transformers torch`).",
        }
    try:
        preds = clf(rgb_img)
        ai_prob = 0.0
        for p in preds:
            lbl = p["label"].lower()
            if "artificial" in lbl or "fake" in lbl or "ai" in lbl:
                ai_prob = float(p["score"])
                break
        pct = round(ai_prob * 100, 1)
        # Advisory weight only (vision backbones can over-trigger on clean UI screenshots)
        if ai_prob >= 0.75:
            return {
                "layer": "9. AI-Detector Classifier (ML)",
                "status": "WARN",
                "score": 15,
                "detail": f"Advisory SwinV2 classifier flags high synthetic probability ({pct}%) — verify with Layer 10 UI checks.",
            }
        if ai_prob >= 0.45:
            return {
                "layer": "9. AI-Detector Classifier (ML)",
                "status": "INFO",
                "score": 5,
                "detail": f"Advisory SwinV2 classifier shows moderate synthetic probability ({pct}%).",
            }
        return {
            "layer": "9. AI-Detector Classifier (ML)",
            "status": "PASS",
            "score": 0,
            "detail": f"Advisory SwinV2 classifier estimates authentic image (AI probability: {pct}%).",
        }
    except Exception as e:
        return {
            "layer": "9. AI-Detector Classifier (ML)",
            "status": "SKIPPED",
            "score": 0,
            "detail": f"ML classifier skipped: {e}",
        }


def run_full_image_forensics(
    image_bytes: bytes,
    mime_type: Optional[str] = None,
    enable_heavy_ml: bool = False,
) -> dict:
    """Run Layers 1–9 and return structured forensic telemetry + ELA & Noise maps."""
    img = Image.open(BytesIO(image_bytes))
    width, height = img.size
    img_format = img.format or "PNG"
    suffix = f".{img_format.lower()}"
    rgb_img = img.convert("RGB")
    gray_arr = np.asarray(rgb_img.convert("L"), dtype=np.float32)

    l1 = _check_exif_metadata(img, image_bytes)
    l2 = _check_c2pa(image_bytes, suffix=suffix)
    l3, ela_bytes = _check_ela(rgb_img)
    l4 = _check_fft(gray_arr)
    l5, noise_bytes = _check_noise_residual(gray_arr)
    l6 = _check_resolution(width, height, img_format)
    l7 = _check_ocr_alignment(rgb_img, enable_heavy_ml=enable_heavy_ml)
    l8, phash_hex = _check_phash(rgb_img)
    l9 = _check_ai_classifier(rgb_img, enable_heavy_ml=enable_heavy_ml)

    layers = [l1, l2, l3, l4, l5, l6, l7, l8, l9]
    forensic_score = min(100, sum(item["score"] for item in layers))
    findings = [f"[{item['status']}] {item['layer']}: {item['detail']}" for item in layers]

    return {
        "layers": layers,
        "findings": findings,
        "metadata_summary": "\n".join(f"- {f}" for f in findings),
        "forensic_score": forensic_score,
        "ela_bytes": ela_bytes,
        "noise_bytes": noise_bytes,
        "phash": phash_hex,
        "dimensions": f"{width}×{height}",
    }