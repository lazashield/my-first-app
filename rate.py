# LazaShield - USD ONLY - No Auto Rate Update Needed
# Run: python update_rates.py
# Prices are FIXED in USD - No UGX, No Conversion Needed
from datetime import datetime

PRO_USD = 13.50
BUSINESS_USD = 135.00
PRO_USDT = 13.50
BUSINESS_USDT = 135.00

def update_readme():
    today = datetime.now().strftime("%Y-%m-%d %H:%M EAT")
    readme = f"""# LAZASHIELD - Scan. Detect. Shield. Freeze. Alarm. Honeypot.
Built in Kampala, For The World.

> ✅ **Fixed USD Pricing:** {today} | No Conversion - Same Price Worldwide

## 💰 Pricing - USD Only

| Plan | USD (Visa / Mastercard / MoMo) | USDT (Binance TRC20) |
| --- | --- | --- |
| **FREE** | 0 USD | 0 USDT |
| **PRO** | $13.50 USD | **13.50 USDT** |
| **BUSINESS** | $135.00 USD | **135.00 USDT** |

> Prices are FIXED in USD. No exchange rate. Same for Uganda, Kenya, Nigeria, USA, UK.

## 💳 Payments Accepted
1. **MTN MOMO** - Pay USD equivalent - +256 700 MOMO XXX
2. **Airtel Money** - Pay USD equivalent - +256 700 AIRTEL XXX
3. **Bank - Visa / Mastercard / Virtual Card** - Pesapal / Flutterwave - YOUR_BANK_DETAILS_HERE
4. **USDT Binance TRC20** - 13.50 / 135.00 USDT - YOUR_BINANCE_USDT_TRC20_ADDRESS_HERE

## 🍯 Honeypot - Legal Counter-Attack
We NEVER send malware. When hacker attacks, we trap them:
- Give them FAKE data only
- Log their IP + attack + tools
- Block IP for 24h
- Add to Threat Feed for all users
- Generate report for UCC / Police / Google Safe Browsing
- Their fake site gets taken down - 100% Legal.

## Files
- index.html - Frontend + Honeypot + USD Pricing
- backend.py - Secure Backend + Anti-Tamper + Honeypot
- requirements.txt - Dependencies
- vercel.json - Vercel Config
- update_rates.py - Keeps README in USD

## Deploy
1. Frontend: Upload index.html + vercel.json to Vercel
2. Backend: Upload backend.py + requirements.txt to Railway
   Start: `uvicorn backend:app --host 0.0.0.0 --port $PORT`
3. Replace MOMO, Airtel, Bank, USDT placeholders with your real details

## Test
- stanbic-bank-login.com -> 90+ FROZEN + ALARM + AUTO FREEZE
- Try <script> in scanner -> 🍯 HONEYPOT TRAPPED!
- Click TEST ALARM -> Beep + Vibrate + Red Flash

## Contact
hello@lazashield.com | Kampala, Uganda
"""
    open("README.md", "w").write(readme)
    print(f"✅ README.md updated: PRO = ${PRO_USD} USD, BUSINESS = ${BUSINESS_USD} USD - USD ONLY, No UGX")

if __name__ == "__main__":
    update_readme()
    print("DONE! USD ONLY!")
