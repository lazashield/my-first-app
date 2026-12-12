# 🛡️ LAZASHIELD - Scan. Detect. Shield. Freeze. Alarm. Honeypot.
**Built in Kampala, For The World.**

> ✅ **Fixed USD Pricing** | Same Price For Everyone - Uganda, Kenya, Nigeria, USA, UK
> ⚠️ **We NEVER Send Malware.** LazaShield is 100% defensive. We trap, block & report - 100% Legal.

**Live Demo:** https://lazashield.vercel.app  
**Backend:** https://lazashield-backend.up.railway.app  
**Contact:** hello@lazashield.com | Kampala, Uganda

---

## ✨ What Is LazaShield?

LazaShield protects companies and normal people from fake links, fake websites, and hackers.

- 🔍 **Link Scanner** - Paste any link, get Risk Score 0-100 in 1 second
- 🧊 **Auto-Freeze** - Fake sites frozen instantly when Risk >= 70/100
- 🚨 **Alarm** - Sound + Vibrate + Red Flash + WhatsApp Alert
- 🍯 **Honeypot** - Hackers get FAKE data only, IP blocked 24h, logged for police
- 🌍 **Auto-Country Reporting** - Shows YOUR cyber police automatically
- 👯 **Clone Detector** - Finds fake copies of your website
- 📊 **Dashboard** - Health Score, Attacks Blocked, History, Audit Logs

---

## 🚀 Quick Test - Try Now

Paste these into the Free Scanner:

| Link | Should Say |
| :--- | :--- |
| `https://www.eicar.org/download/eicar.com` | **100/100 DANGER - FROZEN + ALARM** |
| `https://mtn-free-50gb.xyz/claim-now` | **100/100 DANGER - FROZEN + ALARM** |
| `https://stanbic-bank-login.com` | **90+ FROZEN + ALARM** |
| `https://google.com` | **SAFE** |
| `https://mtn.co.ug` | **SAFE** |

Try `<script>` in scanner -> 🍯 **HONEYPOT TRAPPED!**  
Click **TEST ALARM** -> Beep + Vibrate + Red Flash

---

## 💰 Pricing - USD Only

| Plan | USD (Visa / Mastercard / MoMo) | USDT (Binance TRC20) |
| :--- | :--- | :--- |
| **FREE** | $0 USD | 0 USDT |
| **PRO** | $13.50 USD | **13.50 USDT** |
| **BUSINESS** | $135.00 USD | **135.00 USDT** |

> Prices are FIXED in USD. No exchange rate. No conversion. No confusion.

## 💳 Payments Accepted
1. **MTN MOMO** - Pay $13.50 / $135 USD equivalent
2. **Airtel Money** - Pay $13.50 / $135 USD equivalent
3. **Bank - Visa / Mastercard / Virtual Card** - Pesapal / Flutterwave / Bank Transfer
4. **USDT Binance TRC20** - 13.50 / 135.00 USDT - TRC20 ONLY

---

## 🍯 Honeypot - Legal Counter-Attack

We NEVER send malware. When hacker attacks, we trap them:
- Give them FAKE data only
- Log their IP + attack + tools
- Block IP for 24h
- Add to Threat Feed for all users
- Generate report for UCC / Police / Google Safe Browsing
- Their fake site gets taken down - 100% Legal.

## 🌍 Global Reporting

LazaShield auto-detects your country and shows YOUR cyber police:
- 🇺🇬 Uganda -> UCC + Uganda Police Cyber Crime
- 🇰🇪 Kenya -> CAK + DCI Kenya
- 🇳🇬 Nigeria -> NITDA + EFCC
- 🇿🇦 South Africa -> SAPS Cyber Crime Unit
- 🇹🇿 Tanzania -> TCRA + Tanzania Police
- 🇷🇼 Rwanda -> RISA + Rwanda Police CID
- 🇬🇭 Ghana -> Cyber Security Authority Ghana (CSA)
- 🇺🇸 USA -> FBI IC3
- 🇬🇧 UK -> Action Fraud
- 🇮🇳 India -> I4C - Indian Cyber Crime
- 🇦🇪 UAE -> UAE eCrime
- + More in `SECURITY.md`

---

## 📁 Files

- `index.html` - Frontend + Honeypot + USD Pricing
- `Backend.py` - Secure Backend + Anti-Tamper + Honeypot
- `requirements.txt` - Dependencies
- `Procfile` - Railway Start Command
- `vercel.json` - Vercel Config
- `SECURITY.md` - Security + Authorities
- `README.md` - This file

## 🚀 Deploy

**1. Frontend - Vercel:**
Upload `index.html` + `vercel.json` to Vercel

**2. Backend - Railway:**
Upload `Backend.py` + `requirements.txt` + `Procfile` to Railway
Start: `uvicorn Backend:app --host 0.0.0.0 --port $PORT`

## 🛠️ Run Locally

```bash
# Backend
pip install -r requirements.txt
uvicorn Backend:app --reload --port 8000

# Frontend
# Just open index.html in browser
