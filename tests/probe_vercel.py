import urllib.request
import json

BASE = 'https://satark-setu-kappa.vercel.app'
tests = [
    ('/', 'Home Page'),
    ('/detector', 'Detector Page'),
    ('/upi-guard', 'UPI Guard Page'),
    ('/url-scanner', 'URL Scanner Page'),
    ('/emergency', 'Emergency Page'),
    ('/dashboard', 'Dashboard Page'),
    ('/about', 'About Page'),
    ('/api/sample-messages', 'Sample Messages API')
]

print("=" * 60)
print("VERCEL PRODUCTION LIVE HEALTH CHECK")
print(f"Base URL: {BASE}")
print("=" * 60)

for path, label in tests:
    resp = urllib.request.urlopen(f'{BASE}{path}')
    print(f'{label:<24} -> Status: {resp.getcode()}')

# Test POST /api/detect with DLT Bank Alert
payload_legit = json.dumps({
    'sender': 'AD-HDFCBK',
    'text': 'Your A/C XX4589 is debited for INR 1,500.00 on 24-Nov-26 by UPI/334455667788/Swiggy. Available Bal: INR 35,420.50. - HDFC Bank',
    'lang': 'en'
}).encode('utf-8')
req = urllib.request.Request(f'{BASE}/api/detect', data=payload_legit, headers={'Content-Type': 'application/json'})
res = json.loads(urllib.request.urlopen(req).read().decode('utf-8'))
bm = res['data']['bank_metadata']
print(f"API /detect (Legit DLT)  -> Risk: {res['data']['risk_level']} ({res['data']['risk_score']}/100) | Classification: {bm['classification']}")

# Test POST /api/detect with Mobile Scam Alert
payload_scam = json.dumps({
    'sender': '+91 9876543210',
    'text': 'Your bank account will be blocked today. Update your KYC immediately using this link: http://sbi-kyc-verify.top',
    'lang': 'en'
}).encode('utf-8')
req_scam = urllib.request.Request(f'{BASE}/api/detect', data=payload_scam, headers={'Content-Type': 'application/json'})
res_scam = json.loads(urllib.request.urlopen(req_scam).read().decode('utf-8'))
bm_scam = res_scam['data']['bank_metadata']
print(f"API /detect (Mobile Scam) -> Risk: {res_scam['data']['risk_level']} ({res_scam['data']['risk_score']}/100) | Classification: {bm_scam['classification']}")

# Test POST /api/upi-guard
payload_upi = json.dumps({
    'text': 'Enter your UPI PIN to claim cashback of Rs 2500 in PhonePe',
    'vpa': 'cashback@paytm',
    'amount': '2500',
    'lang': 'en'
}).encode('utf-8')
req_upi = urllib.request.Request(f'{BASE}/api/upi-guard', data=payload_upi, headers={'Content-Type': 'application/json'})
res_upi = json.loads(urllib.request.urlopen(req_upi).read().decode('utf-8'))
print(f"API /upi-guard            -> Risk: {res_upi['data']['risk_level']} ({res_upi['data']['risk_score']}/100)")

print("=" * 60)
print("ALL LIVE PRODUCTION ENDPOINTS VERIFIED ON VERCEL!")
print("=" * 60)

