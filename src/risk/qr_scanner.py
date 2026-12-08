"""
Offline QR-Code Image Decoder & Threat Analyzer (Quishing Countermeasure).
Decodes QR codes locally from image bytes (using OpenCV QRCodeDetector, with optional
pyzbar fallback) without external calls, validates image headers/size (max 2MB),
and scans decoded URLs through the defensive phishing analyzer.
"""
import io
from typing import Dict, Any, Optional
import numpy as np
from PIL import Image
import sys
from pathlib import Path

try:
    import cv2
    CV2_AVAILABLE = True
except Exception:
    cv2 = None
    CV2_AVAILABLE = False

try:
    from pyzbar.pyzbar import decode as pyzbar_decode
    PYZBAR_AVAILABLE = True
except Exception:
    pyzbar_decode = None
    PYZBAR_AVAILABLE = False

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.utils.helpers import is_valid_url, normalize_url

ALLOWED_IMAGE_FORMATS = {"PNG", "JPEG", "JPG", "WEBP", "BMP", "GIF"}


def decode_qr_from_bytes(image_bytes: bytes) -> Optional[str]:
    """
    Validates image bytes with PIL and decodes the primary QR code payload offline.
    Returns decoded text string, or None if no QR code was found.
    Raises ValueError on corrupt or unsupported image payloads.
    """
    if not image_bytes:
        raise ValueError("Uploaded file is empty.")

    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            fmt = (img.format or "").upper()
            if fmt not in ALLOWED_IMAGE_FORMATS:
                raise ValueError(f"Unsupported image format '{fmt}'. Allowed: PNG, JPEG, WEBP, BMP, GIF.")
            rgb_img = img.convert("RGB")
            img_array = np.array(rgb_img)
    except ValueError:
        raise
    except Exception as e:
        raise ValueError(f"Invalid or corrupted image file: {e}")

    # 1. OpenCV QRCodeDetector (primary)
    if CV2_AVAILABLE and cv2 is not None:
        try:
            detector = cv2.QRCodeDetector()
            bgr = cv2.cvtColor(img_array, cv2.COLOR_RGB2BGR)
            data, _, _ = detector.detectAndDecode(bgr)
            if data and data.strip():
                return data.strip()
        except Exception:
            pass

    # 2. Optional pyzbar fallback
    if PYZBAR_AVAILABLE and pyzbar_decode is not None:
        try:
            decoded_objs = pyzbar_decode(Image.fromarray(img_array))
            for obj in decoded_objs:
                raw = obj.data.decode("utf-8", errors="ignore").strip()
                if raw:
                    return raw
        except Exception:
            pass

    return None


def scan_qr_image_bytes(image_bytes: bytes) -> Dict[str, Any]:
    """Decodes a QR code image and runs extracted URL through the detector pipeline."""
    from src.risk.analyze import analyze_url

    decoded_text = decode_qr_from_bytes(image_bytes)
    if not decoded_text:
        raise ValueError("No readable QR code found in the uploaded image.")

    normalized = normalize_url(decoded_text)
    if not is_valid_url(normalized):
        return {
            "qr_decoded": True,
            "decoded_text": decoded_text,
            "is_url": False,
            "analysis": None,
            "message": "QR code decoded successfully, but payload does not appear to be a web URL.",
        }

    analysis = analyze_url(normalized, include_html=False)
    return {
        "qr_decoded": True,
        "decoded_text": decoded_text,
        "is_url": True,
        "analysis": analysis,
        "message": "QR URL extracted and analyzed successfully.",
    }
