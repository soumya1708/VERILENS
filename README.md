<<<<<<< HEAD
# VeriLens

An AI-assisted digital trust assistant for reviewing suspicious messages, URLs, and screenshots. VeriLens surfaces observable signals, supporting evidence, uncertainty, and safer next steps; it does not claim to prove truth or image authenticity.


# Project Presentation
https://github.com/soumya1708/VERILENS/blob/main/Verilens%20ppt%20(Team%20Alpha).pdf


## Stack
- Frontend: React + Vite + Tailwind CSS
- Backend: Python + FastAPI
- Analysis: Google Gemini (optional), Tavily Search (optional), Google Safe Browsing (optional)
- OCR: Tesseract + Pillow (optional)
- Storage: not required for the starter MVP

## Run locally

### 1. Backend
```bash
cd backend
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
uvicorn app.main:app --reload --port 8000
```

### 2. Frontend
Open a second terminal:
```bash
cd frontend
npm install
copy .env.example .env
npm run dev
```
Open the Vite URL shown in the terminal (normally http://localhost:5173).

## API
- `GET /api/health`
- `POST /api/analyze/text` with `{ "text": "..." }`
- `POST /api/analyze/url` with `{ "url": "https://..." }`
- `POST /api/analyze/image` multipart upload with field `file`

The API returns a structured report containing risk score, confidence, signals, evidence, uncertainty, and next steps.

## Environment variables
See `backend/.env.example`. Keys are optional for local development. Without external API keys, VeriLens still runs heuristic checks and clearly labels unavailable checks.

## Important limitations
- A low-risk URL result is not a guarantee that a site is safe.
- OCR extracts text; it does not establish whether an image is authentic.
- AI-generated explanations are interpretations, not verified facts.
- Do not upload private, financial, or sensitive information during testing.
=======
# VERILENS
VERILENS is an AI-powered digital trust assistant that analyzes suspicious messages, URLs, and screenshots to identify misinformation, scams, and potential manipulation. It provides evidence-backed risk assessments, transparent confidence scores, and actionable safety recommendations.
>>>>>>> 0af190d0ced7403c82f04565546abd6a41ff570e
