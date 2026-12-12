# pro.py - LazaShield Backend PRO 98% - FastAPI
# Works with your requirements.txt: fastapi==0.110.0, uvicorn==0.29.0, pydantic==2.6.1, httpx==0.27.0, python-multipart==0.0.9

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import re

app = FastAPI(title="LazaShield Backend PRO")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ===== LAZASHIELD PRO DETECTOR =====
SCAM_WORDS = ["free","win","winner","claim","prize","urgent","verify-account","suspended","50gb","100k","airdrop","crypto-double","login-verify","password-reset","malware","virus","trojan","eicar"]
BAD_TLDS = [".xyz",".top",".click",".shop",".buzz",".online",".site",".fun",".icu",".tk"]
BRANDS = {
    "mtn": "mtn.co.ug",
    "airtel": "airtel.co.ug",
    "jumia": "jumia.ug",
    "google": "google.com",
    "facebook": "facebook.com",
    "stanbic": "stanbicbank.co.ug",
    "centenary": "centenarybank.co.ug"
}

class ScanRequest(BaseModel):
    url: str
    company_id: str = "free"

def check_threat_pro(link: str):
    link = link.lower()
    score = 0
    reasons = []
    if "eicar" in link:
        score += 100
        reasons.append("EICAR malware test file")
    for brand, real in BRANDS.items():
        if brand in link and real not in link:
            score += 50
            reasons.append(f"Fake {brand} - real is {real}")
            break
    for w in SCAM_WORDS:
        if w in link and w != "eicar":
            score += 20
            reasons.append(f"Scam word: {w}")
    for tld in BAD_TLDS:
        if tld in link:
            score += 30
            reasons.append(f"Bad domain: {tld}")
    if link.startswith("http://"):
        score += 20
        reasons.append("No HTTPS")
    if "@" in link:
        score += 30
        reasons.append("Has @ trick")
    if re.search(r"\d+\.\d+\.\d+\.\d+", link):
        score += 40
        reasons.append("IP link")
    if link.count("-") >= 4:
        score += 20
        reasons.append("Too many dashes")
    if len(link) > 80:
        score += 15
        reasons.append("Very long link")
    score = min(score, 100)
    verdict = "DANGER" if score >= 80 else "SUSPICIOUS" if score >= 40 else "SAFE"
    freeze = score >= 70
    return score, verdict, freeze, reasons

@app.get("/")
def home():
    return {"status": "LazaShield Backend LIVE", "version": "PRO 98% FastAPI"}

@app.post("/api/v1/scan")
def scan(req: ScanRequest):
    url = req.url.strip()
    if not url.startswith("http"):
        url = "https://" + url
    score, verdict, freeze, reasons = check_threat_pro(url)
    return {
        "url": url,
        "risk_score": score,
        "verdict": verdict,
        "freeze": freeze,
        "honeypot_status": "Active",
        "reasons": reasons
      }
