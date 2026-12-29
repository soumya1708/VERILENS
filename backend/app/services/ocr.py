from io import BytesIO

def extract_text_from_image(data: bytes) -> str:
    try:
        from PIL import Image
        import pytesseract
        image = Image.open(BytesIO(data)).convert("RGB")
        return pytesseract.image_to_string(image).strip()
    except ImportError:
        raise RuntimeError("Install Pillow and pytesseract, and install the Tesseract OCR engine on your system.")
    except Exception as exc:
        raise RuntimeError(f"OCR could not process this image: {exc}")
