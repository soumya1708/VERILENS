import os
import logging
from io import BytesIO

logger = logging.getLogger("verilens.ocr")


def _extract_with_gemini(data: bytes) -> str:
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return ""

    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model=os.getenv("GEMINI_MODEL", "gemini-2.5-flash"),
            contents=[
                types.Part.from_bytes(data=data, mime_type="image/jpeg"),
                "Transcribe ALL visible text from this screenshot or image exactly as written. Return only the extracted text, no extra commentary.",
            ],
        )
        return (response.text or "").strip()
    except Exception:
        logger.exception("Gemini Vision OCR fallback failed.")
        return ""


def extract_text_from_image(data: bytes) -> str:
    try:
        from PIL import Image, ImageOps, ImageFilter
        import pytesseract

        default_path = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
        if os.path.exists(default_path):
            pytesseract.pytesseract.tesseract_cmd = default_path

        image = Image.open(BytesIO(data)).convert("L")  # Grayscale
        # Upscale small/compressed images so Tesseract reads them better
        w, h = image.size
        if w < 1200:
            scale = 2
            image = image.resize((w * scale, h * scale), Image.Resampling.LANCZOS)

        # Boost contrast and sharpen
        image = ImageOps.autocontrast(image)
        image = image.filter(ImageFilter.SHARPEN)

        text = pytesseract.image_to_string(image, config="--psm 6").strip()

        # If Tesseract still finds nothing (e.g. dark mode or stylized font), try Gemini Vision
        if not text:
            text = _extract_with_gemini(data)

        return text
    except ImportError:
        raise RuntimeError("Install Pillow and pytesseract, and install Tesseract OCR on your system.")
    except Exception as exc:
        raise RuntimeError(f"OCR could not process this image: {exc}")