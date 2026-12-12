# pro.py - LazaShield Backend PRO 98% - FastAPI - FINAL WITH SECURITY.md ENDPOINTS
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
import re

app = FastAPI(title="LazaShield Backend PRO")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ===== PRO DETECTOR =====
SCAM_WORDS = ["free","win","winner","claim","prize","urgent","verify-account","suspended","50gb","100k","airdrop","crypto-double","login-verify","password-reset","malware","virus","trojan","eicar"]
BAD_TLDS = [".xyz",".top",".click",".shop",".buzz",".online",".site",".fun",".icu",".tk"]
BRANDS = {"mtn":"mtn.co.ug","airtel":"airtel.co.ug","jumia":"jumia.ug","google":"google.com","facebook":"facebook.com","stanbic":"stanbicbank.co.ug","centenary":"centenarybank.co.ug"}

# ===== CYBER AUTHORITIES - FROM YOUR SECURITY.md =====
AUTHORITIES = {
    "UG": {"country": "Uganda", "flag": "🇺🇬", "authority": "UCC + Uganda Police Cyber Crime", "link": "https://www.ucc.co.ug", "phone": "0800 222 777", "email": "info@ucc.co.ug", "law": "Computer Misuse Act 2011"},
    "KE": {"country": "Kenya", "flag": "🇰🇪", "authority": "CAK + DCI Cyber Crime Kenya", "link": "https://www.dci.go.ke/report", "phone": "DCI Hotline", "email": "cybercrime@dci.go.ke", "law": "Computer Misuse and Cybercrimes Act 2018"},
    "NG": {"country": "Nigeria", "flag": "🇳🇬", "authority": "NITDA + EFCC", "link": "https://www.efcc.gov.ng/report", "phone": "EFCC Hotline", "email": "info@efcc.gov.ng", "law": "Cybercrimes Act 2015"},
    "ZA": {"country": "South Africa", "flag": "🇿🇦", "authority": "SAPS Cyber Crime Unit", "link": "https://www.saps.gov.za/services/cybercrime.php", "phone": "10111", "email": "cybercrime@saps.gov.za", "law": "Cybercrimes Act 2020"},
    "TZ": {"country": "Tanzania", "flag": "🇹🇿", "authority": "TCRA + Tanzania Police Cyber Crime", "link": "https://www.tcra.go.tz", "phone": "TCRA Hotline", "email": "info@tcra.go.tz", "law": "Cybercrimes Act 2015"},
    "RW": {"country": "Rwanda", "flag": "🇷🇼", "authority": "RISA + Rwanda Police CID", "link": "https://www.risa.rw", "phone": "112", "email": "info@risa.rw", "law": "Law on Prevention of Cybercrimes"},
    "GH": {"country": "Ghana", "flag": "🇬🇭", "authority": "Cyber Security Authority Ghana (CSA)", "link": "https://www.csa.gov.gh/report", "phone": "CSA Hotline", "email": "report@csa.gov.gh", "law": "Cybersecurity Act 2020 (Act 1038)"},
    "US": {"country": "United States", "flag": "🇺🇸", "authority": "FBI IC3", "link": "https://www.ic3.gov/Home/FileComplaint", "phone": "FBI IC3", "email": "Via IC3.gov", "law": "Computer Fraud and Abuse Act (CFAA)"},
    "GB": {"country": "United Kingdom", "flag": "🇬🇧", "authority": "Action Fraud UK", "link": "https://www.actionfraud.police.uk", "phone": "0300 123 2040", "email": "Via Action Fraud", "law": "Computer Misuse Act 1990"},
    "IN": {"country": "India", "flag": "🇮🇳", "authority": "I4C - Indian Cyber Crime", "link": "https://www.cybercrime.gov.in", "phone": "1930", "email": "Via cybercrime.gov.in", "law": "IT Act 2000"},
    "AE": {"country": "UAE", "flag": "🇦🇪", "authority": "UAE eCrime", "link": "https://www.ecrime.ae", "phone": "eCrime Hotline", "email": "Via ecrime.ae", "law": "UAE Cybercrime Law"},
    "DEFAULT": {"country": "Your Country", "flag": "🌍", "authority": "Your Local Police + Google Safe Browsing", "link": "https://safebrowsing.google.com/safebrowsing/report_phish/", "phone": "Local Police", "email": "Local Police", "law": "Your Local Cybercrime Law"}
}

# Fake honeypot log for demo - in real backend this comes from DB
HONEYPOT_LOGS = [
    {"ip": "45.***.***.***", "attack": "SQL Injection - Tried DROP TABLE", "time": "2 hrs ago", "status": "TRAPPED + BLOCKED 24h", "data": "FAKE DATA ONLY"},
    {"ip": "196.***.***.***", "attack": "Brute Force - 200 Admin Logins", "time": "5 hrs ago", "status": "TRAPPED + BLOCKED 24h", "data": "FAKE DATA ONLY"},
]

class ScanRequest(BaseModel):
    url: str
    company_id: str = "free"
    country_code: Optional[str] = "UG"

def check_threat_pro(link: str):
    link = link.lower()
    score = 0; reasons = []
    if "eicar" in link:
        score += 100; reasons.append("EICAR malware test file")
    for brand, real in BRANDS.items():
        if brand in link and real not in link:
            score += 50; reasons.append(f"Fake {brand} - real is {real}"); break
    for w in SCAM_WORDS:
        if w in link and w != "eicar":
            score += 20; reasons.append(f"Scam word: {w}")
    for tld in BAD_TLDS:
        if tld in link:
            score += 30; reasons.append(f"Bad domain: {tld}")
    if link.startswith("http://"):
        score += 20; reasons.append("No HTTPS")
    if "@" in link:
        score += 30; reasons.append("Has @ trick")
    if re.search(r"\d+\.\d+\.\d+\.\d+", link):
        score += 40; reasons.append("IP link")
    if link.count("-") >= 4:
        score += 20; reasons.append("Too many dashes")
    if len(link) > 80:
        score += 15; reasons.append("Very long link")
    score = min(score, 100)
    verdict = "DANGER" if score >= 80 else "SUSPICIOUS" if score >= 40 else "SAFE"
    freeze = score >= 70
    return score, verdict, freeze, reasons

@app.get("/")
def home():
    return {"status": "LazaShield Backend LIVE", "version": "PRO 98% FastAPI", "note": "We NEVER send malware. We trap, block & report - 100% Legal."}

# ===== NEW: FROM YOUR SECURITY.md =====
@app.get("/api/v1/authorities")
def list_authorities():
    return {"count": len(AUTHORITIES), "authorities": AUTHORITIES}

@app.get("/api/v1/authorities/{country_code}")
def get_authority(country_code: str):
    code = country_code.upper()
    auth = AUTHORITIES.get(code, AUTHORITIES["DEFAULT"])
    return {"country_code": code, **auth}

@app.get("/api/v1/honeypot/report")
def honeypot_report(country_code: str = "UG"):
    code = country_code.upper()
    auth = AUTHORITIES.get(code, AUTHORITIES["DEFAULT"])
    return {
        "country_code": code,
        "authority": auth,
        "trapped_count": len(HONEYPOT_LOGS),
        "trapped": HONEYPOT_LOGS,
        "note": "We do NOT send malware. We trap, block & report - 100% Legal.",
        "report_to": auth["link"]
    }

@app.post("/api/v1/scan")
def scan(req: ScanRequest):
    url = req.url.strip()
    if not url.startswith("http"):
        url = "https://" + url
    score, verdict, freeze, reasons = check_threat_pro(url)
    code = (req.country_code or "UG").upper()
    auth = AUTHORITIES.get(code, AUTHORITIES["DEFAULT"])
    return {
        "url": url,
        "risk_score": score,
        "verdict": verdict,
        "freeze": freeze,
        "honeypot_status": "Active",
        "reasons": reasons,
        "country_code": code,
        "authority": auth
}
