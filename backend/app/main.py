import os
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl
from dotenv import load_dotenv

from .services.analysis import analyze_text
from .services.url_check import check_url
from .services.ocr import extract_text_from_image

load_dotenv()

app = FastAPI(title="VeriLens API", version="0.1.0")
origin = os.getenv("FRONTEND_ORIGIN", "http://localhost:5173")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin, "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class TextRequest(BaseModel):
    text: str

class UrlRequest(BaseModel):
    url: HttpUrl

@app.get("/api/health")
def health():
    return {"status": "ok", "service": "verilens-api"}

@app.post("/api/analyze/text")
async def analyze_text_endpoint(payload: TextRequest):
    if len(payload.text.strip()) < 8:
        raise HTTPException(status_code=400, detail="Please provide a little more text to review.")
    return await analyze_text(payload.text)

@app.post("/api/analyze/url")
async def analyze_url_endpoint(payload: UrlRequest):
    return await check_url(str(payload.url))

@app.post("/api/analyze/image")
async def analyze_image_endpoint(file: UploadFile = File(...)):
    allowed = {"image/png", "image/jpeg", "image/webp"}
    if file.content_type not in allowed:
        raise HTTPException(status_code=400, detail="Upload a PNG, JPG, or WEBP image.")
    data = await file.read()
    if len(data) > 5 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Image must be 5 MB or smaller.")
    extracted = extract_text_from_image(data)
    if not extracted.strip():
        raise HTTPException(status_code=422, detail="No readable text was found in this image.")
    report = await analyze_text(extracted)
    report["input_type"] = "screenshot_ocr"
    report["ocr_text"] = extracted
    report["limitations"].append("OCR extracts readable text; it does not prove that the image itself is authentic.")
    return report
