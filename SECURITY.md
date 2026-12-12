# LAZASHIELD SECURITY - Global Anti-Tamper + Auto Country Reporting

## We NEVER Send Malware
LazaShield is 100% defensive. We do NOT hack back with malware. This is illegal in EVERY country.

## What We DO When Attacked (Legal - In Every Country)
1. **Trap** - Attacker falls into Honeypot, gets FAKE data only
2. **Block** - IP blocked 24h automatically
3. **Log** - IP + Attack + Time + Payload saved
4. **Report** - Auto-detect your country, show YOUR cyber police
5. **Freeze** - Fake sites frozen, domains taken down

## 🌍 AUTO COUNTRY DETECTION - How It Works
LazaShield auto-detects your country from your IP / browser:
- If you are in Uganda -> Shows UCC + Uganda Police Cyber Crime
- If you are in Kenya -> Shows CAK + DCI Kenya
- If you are in Nigeria -> Shows NITDA + EFCC
- If you are in USA -> Shows FBI IC3
- If you are in UK -> Shows Action Fraud
- ... and 20+ more countries!

You don't need to search. LazaShield tells you: "You are in [COUNTRY], report here: [LINK]"

Backend endpoints:
- `GET /api/v1/authorities` - List all countries
- `GET /api/v1/authorities/KE` - Get Kenya authority only
- `GET /api/v1/honeypot/report?country_code=NG` - Honeypot report for Nigeria police
- `POST /api/v1/scan` with `{"country_code": "KE"}` - Scan + returns YOUR authority

Frontend: `detectCountryAndShowAuthority()` in index.html uses https://ipapi.co/json/ + manual dropdown fallback.

## 🌍 CYBER OFFENSE AUTHORITIES BY COUNTRY

### 🇺🇬 UGANDA
- **UCC (Uganda Communications Commission)** - https://www.ucc.co.ug
- **Uganda Police - Cyber Crime Unit** - https://www.upf.go.ug
- **Report:** Call UCC Toll-Free: 0800 222 777 | Email: info@ucc.co.ug
- **Law:** Computer Misuse Act 2011

### 🇰🇪 KENYA
- **Communications Authority of Kenya (CAK)** - https://www.ca.go.ke
- **DCI - Cyber Crime Unit Kenya** - https://www.dci.go.ke
- **Report:** https://www.dci.go.ke/report | Email: cybercrime@dci.go.ke
- **Law:** Computer Misuse and Cybercrimes Act 2018

### 🇳🇬 NIGERIA
- **NITDA (National Information Technology Development Agency)** - https://www.nitda.gov.ng
- **EFCC (Economic and Financial Crimes Commission)** - https://www.efcc.gov.ng
- **Nigeria Police - NPF Cyber Crime** - https://www.npf.gov.ng
- **Report:** https://www.efcc.gov.ng/report | Email: info@efcc.gov.ng
- **Law:** Cybercrimes Act 2015

### 🇿🇦 SOUTH AFRICA
- **SAPS Cyber Crime Unit** - https://www.saps.gov.za
- **Report:** https://www.saps.gov.za/services/cybercrime.php
- **Law:** Cybercrimes Act 2020

### 🇹🇿 TANZANIA
- **TCRA (Tanzania Communications Regulatory Authority)** - https://www.tcra.go.tz
- **Tanzania Police - Cyber Crime** - https://www.police.go.tz
- **Law:** Cybercrimes Act 2015

### 🇷🇼 RWANDA
- **RISA (Rwanda Information Society Authority)** - https://www.risa.rw
- **Rwanda National Police - CID** - https://www.police.gov.rw
- **Law:** Law on Prevention of Cybercrimes

### 🇬🇭 GHANA
- **Cyber Security Authority Ghana (CSA)** - https://www.csa.gov.gh
- **Ghana Police - CID Cyber Crime** - https://www.police.gov.gh
- **Report:** https://www.csa.gov.gh/report | Email: report@csa.gov.gh
- **Law:** Cybersecurity Act 2020 (Act 1038)

### 🇺🇸 USA
- **FBI IC3 (Internet Crime Complaint Center)** - https://www.ic3.gov
- **Report:** https://www.ic3.gov/Home/FileComplaint
- **Law:** Computer Fraud and Abuse Act (CFAA)

### 🇬🇧 UK
- **Action Fraud (UK)** - https://www.actionfraud.police.uk
- **Report:** Call 0300 123 2040 | https://www.actionfraud.police.uk/reporting-fraud-and-cybercrime
- **Law:** Computer Misuse Act 1990

### 🇮🇳 INDIA
- **Indian Cyber Crime Coordination Centre (I4C)** - https://www.cybercrime.gov.in
- **Report:** https://www.cybercrime.gov.in | Call 1930
- **Law:** IT Act 2000

### 🇦🇪 UAE
- **UAE Cyber Crime - eCrime** - https://www.ecrime.ae
- **Report:** https://www.ecrime.ae
- **Law:** UAE Cybercrime Law

### 🌍 INTERNATIONAL - FOR ANY OTHER COUNTRY
- **Google Safe Browsing** - https://safebrowsing.google.com/safebrowsing/report_phish/
- **PhishTank** - https://www.phishtank.com
- **Cloudflare Abuse** - https://www.cloudflare.com/abuse/
- **Interpol Cybercrime** - https://www.interpol.int/Crimes/Cybercrime
- **Your Local Police** - Always report to your nearest police station first!

## 🔒 Anti-Tamper Protections
- Input sanitization: Removes < > " ' ; etc
- Rate limiting: 20 req/min per IP
- Security headers: CSP, X-Frame-Options DENY, HSTS
- CORS: Only lazashield.com can talk to backend
- Payment verification: Backend checks exact amount, frontend price ignored
- Audit logs: All actions logged
- Honeypot: Attackers trapped, not attacked with malware

## For Security Researchers
Found a bug? Contact hello@lazashield.com - We pay bounties. Do NOT exploit it. Report to your country's authority above + to us.
