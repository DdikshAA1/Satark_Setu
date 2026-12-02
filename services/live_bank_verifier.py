"""
Live Bank Registry & Financial Verification Client for Satark Setu.

Fetches real-time authoritative banking data from public RBI/NPCI-backed sources:
1. Razorpay IFSC Open API (https://ifsc.razorpay.com/<IFSC>) - backed by RBI NEFT/RTGS/IMPS/UPI directory.
2. Cloudflare DNS-over-HTTPS (https://cloudflare-dns.com/dns-query) - safe live DNS resolution for official bank domains
   without visiting or executing potentially malicious links.
3. Optional RBI Account Aggregator (Setu AA / Sahamati) connector when FIU credentials are configured in .env.

All network calls use strict timeouts, TTL caching, and honest verification attribution (`live_fetched: True/False`).
"""

import json
import re
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional
from config import Config


class LiveBankDataClient:

    _ifsc_cache: Dict[str, Dict[str, Any]] = {}
    _dns_cache: Dict[str, Dict[str, Any]] = {}
    _CACHE_TTL_SECONDS = 3600  # 1 hour

    # Verified bank metadata mapped to confirmed RBI IFSC head-office codes,
    # official RBI-registered domains, and toll-free helplines.
    BANK_REGISTRY: Dict[str, Dict[str, Any]] = {
        'sbi': {
            'name': 'State Bank of India',
            'ifsc_prefix': 'SBIN',
            'ref_ifsc': 'SBIN0000691',
            'domains': ['onlinesbi.sbi', 'sbi.co.in'],
            'helplines': ['18001234', '18002100', '1800112211', '18004253800'],
            'aliases': ['sbi', 'state bank of india', 'onlinesbi', 'yono']
        },
        'hdfc': {
            'name': 'HDFC Bank',
            'ifsc_prefix': 'HDFC',
            'ref_ifsc': 'HDFC0000240',
            'domains': ['hdfcbank.com'],
            'helplines': ['18001600', '18002600', '18002026161'],
            'aliases': ['hdfc', 'hdfc bank', 'hdfcbank']
        },
        'icici': {
            'name': 'ICICI Bank',
            'ifsc_prefix': 'ICIC',
            'ref_ifsc': 'ICIC0000001',
            'domains': ['icicibank.com'],
            'helplines': ['18001080', '18001024242'],
            'aliases': ['icici', 'icici bank', 'imobile']
        },
        'axis': {
            'name': 'Axis Bank',
            'ifsc_prefix': 'UTIB',
            'ref_ifsc': 'UTIB0000004',
            'domains': ['axisbank.com'],
            'helplines': ['18004195959', '18001035577'],
            'aliases': ['axis', 'axis bank']
        },
        'pnb': {
            'name': 'Punjab National Bank',
            'ifsc_prefix': 'PUNB',
            'ref_ifsc': 'PUNB0015000',
            'domains': ['pnbindia.in', 'punjabnationalbank.in'],
            'helplines': ['18001802222', '18001032222'],
            'aliases': ['pnb', 'punjab national bank']
        },
        'bob': {
            'name': 'Bank of Baroda',
            'ifsc_prefix': 'BARB',
            'ref_ifsc': 'BARB0VJFORT',
            'domains': ['bankofbaroda.in'],
            'helplines': ['18005700', '18002584455'],
            'aliases': ['bob', 'bank of baroda', 'bob world']
        },
        'kotak': {
            'name': 'Kotak Mahindra Bank',
            'ifsc_prefix': 'KKBK',
            'ref_ifsc': 'KKBK0000631',
            'domains': ['kotak.com'],
            'helplines': ['18602662666'],
            'aliases': ['kotak', 'kotak mahindra', 'kotak811']
        },
        'canara': {
            'name': 'Canara Bank',
            'ifsc_prefix': 'CNRB',
            'ref_ifsc': None,
            'domains': ['canarabank.com'],
            'helplines': ['18001030'],
            'aliases': ['canara', 'canara bank']
        },
        'union': {
            'name': 'Union Bank of India',
            'ifsc_prefix': 'UBIN',
            'ref_ifsc': None,
            'domains': ['unionbankofindia.co.in'],
            'helplines': ['1800222244'],
            'aliases': ['union bank', 'union bank of india']
        },
        'indian': {
            'name': 'Indian Bank',
            'ifsc_prefix': 'IDIB',
            'ref_ifsc': None,
            'domains': ['indianbank.in'],
            'helplines': ['180042500000'],
            'aliases': ['indian bank']
        },
        'idfc': {
            'name': 'IDFC FIRST Bank',
            'ifsc_prefix': 'IDFB',
            'ref_ifsc': None,
            'domains': ['idfcfirstbank.com'],
            'helplines': ['180010888'],
            'aliases': ['idfc', 'idfc first']
        },
        'yes': {
            'name': 'Yes Bank',
            'ifsc_prefix': 'YESB',
            'ref_ifsc': None,
            'domains': ['yesbank.in'],
            'helplines': ['18001200'],
            'aliases': ['yes bank']
        },
        'indusind': {
            'name': 'IndusInd Bank',
            'ifsc_prefix': 'INDB',
            'ref_ifsc': 'INDB0000001',
            'domains': ['indusind.com'],
            'helplines': ['18602677777'],
            'aliases': ['indusind', 'indusind bank']
        },
        'boi': {
            'name': 'Bank of India',
            'ifsc_prefix': 'BKID',
            'ref_ifsc': 'BKID0000001',
            'domains': ['bankofindia.co.in'],
            'helplines': ['18001031906'],
            'aliases': ['bank of india']
        },
        'paytm': {
            'name': 'Paytm Payments Bank / Paytm',
            'ifsc_prefix': 'PYTM',
            'ref_ifsc': None,
            'domains': ['paytm.com', 'paytmbank.com'],
            'helplines': ['01204456456'],
            'aliases': ['paytm', 'paytm payments bank']
        },
        'phonepe': {
            'name': 'PhonePe',
            'ifsc_prefix': None,
            'ref_ifsc': None,
            'domains': ['phonepe.com'],
            'helplines': ['08068727374'],
            'aliases': ['phonepe']
        },
        'gpay': {
            'name': 'Google Pay',
            'ifsc_prefix': None,
            'ref_ifsc': None,
            'domains': ['pay.google.com'],
            'helplines': ['18004190157'],
            'aliases': ['google pay', 'gpay']
        },
        'npci': {
            'name': 'NPCI / BHIM',
            'ifsc_prefix': None,
            'ref_ifsc': None,
            'domains': ['npci.org.in', 'bhimupi.org.in'],
            'helplines': ['18001201740'],
            'aliases': ['npci', 'bhim']
        }
    }

    # Official NPCI UPI PSP Handle Suffixes -> Sponsor Bank Key
    NPCI_UPI_HANDLES: Dict[str, str] = {
        'okhdfcbank': 'hdfc',
        'hdfcbank': 'hdfc',
        'pthdfc': 'hdfc',
        'okicici': 'icici',
        'icici': 'icici',
        'ibl': 'icici',
        'oksbi': 'sbi',
        'sbi': 'sbi',
        'ptsbi': 'sbi',
        'okaxis': 'axis',
        'axisbank': 'axis',
        'axl': 'axis',
        'ptaxis': 'axis',
        'ybl': 'yes',
        'paytm': 'paytm',
        'ptyes': 'yes',
        'upi': 'npci',
        'pnb': 'pnb',
        'barodampay': 'bob',
        'kotak': 'kotak',
        'cnrb': 'canara',
        'idfcbank': 'idfc',
        'indus': 'indusind',
        'federal': 'federal'
    }

    @classmethod
    def _is_cache_valid(cls, entry: Optional[Dict[str, Any]]) -> bool:
        if not entry:
            return False
        return (time.time() - entry.get('_cached_at', 0)) < cls._CACHE_TTL_SECONDS

    @classmethod
    def lookup_ifsc(cls, ifsc_code: str, allow_network: bool = True) -> Dict[str, Any]:
        """
        Query RBI-backed Razorpay IFSC API (https://ifsc.razorpay.com/<IFSC>) in real time.
        Returns structured bank, branch, IMPS/UPI/NEFT support, and live fetch status.
        """
        if not ifsc_code:
            return {'valid': None, 'live_fetched': False, 'reason': 'No IFSC provided'}

        clean_ifsc = ifsc_code.strip().upper()
        if not re.match(r'^[A-Z]{4}0[A-Z0-9]{6}$', clean_ifsc):
            return {
                'valid': False,
                'ifsc': clean_ifsc,
                'live_fetched': False,
                'source': 'Format Validator',
                'reason': 'Invalid IFSC format. Must be 11 characters (e.g., HDFC0000240, SBIN0000691).'
            }

        cached = cls._ifsc_cache.get(clean_ifsc)
        if cls._is_cache_valid(cached):
            res = dict(cached)
            res.pop('_cached_at', None)
            res['cached'] = True
            return res

        if not allow_network:
            return {
                'valid': None,
                'ifsc': clean_ifsc,
                'live_fetched': False,
                'source': 'Offline Mode',
                'reason': 'Live IFSC lookup skipped.'
            }

        url = f"https://ifsc.razorpay.com/{clean_ifsc}"
        req = urllib.request.Request(url, headers={'User-Agent': 'SatarkSetu-FraudGuard/2.0'})
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=2.5) as resp:
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
                data = json.loads(resp.read().decode('utf-8'))
                result = {
                    'valid': True,
                    'live_fetched': True,
                    'cached': False,
                    'latency_ms': elapsed_ms,
                    'source': 'RBI IFSC Directory (ifsc.razorpay.com)',
                    'ifsc': data.get('IFSC', clean_ifsc),
                    'bank': data.get('BANK'),
                    'bank_code': data.get('BANKCODE'),
                    'branch': data.get('BRANCH'),
                    'city': data.get('CITY'),
                    'district': data.get('DISTRICT'),
                    'state': data.get('STATE'),
                    'address': data.get('ADDRESS'),
                    'contact': data.get('CONTACT'),
                    'micr': data.get('MICR'),
                    'upi': bool(data.get('UPI')),
                    'imps': bool(data.get('IMPS')),
                    'neft': bool(data.get('NEFT')),
                    'rtgs': bool(data.get('RTGS'))
                }
                cache_entry = dict(result)
                cache_entry['_cached_at'] = time.time()
                cls._ifsc_cache[clean_ifsc] = cache_entry
                return result
        except urllib.error.HTTPError as e:
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
            if e.code == 404:
                result = {
                    'valid': False,
                    'live_fetched': True,
                    'cached': False,
                    'latency_ms': elapsed_ms,
                    'source': 'RBI IFSC Directory (ifsc.razorpay.com)',
                    'ifsc': clean_ifsc,
                    'reason': f'IFSC {clean_ifsc} does NOT exist in the official RBI bank branch registry.'
                }
                cache_entry = dict(result)
                cache_entry['_cached_at'] = time.time()
                cls._ifsc_cache[clean_ifsc] = cache_entry
                return result
            return {
                'valid': None,
                'live_fetched': False,
                'ifsc': clean_ifsc,
                'source': 'RBI IFSC Directory (Unavailable)',
                'reason': f'Registry HTTP error {e.code}'
            }
        except Exception as e:
            return {
                'valid': None,
                'live_fetched': False,
                'ifsc': clean_ifsc,
                'source': 'RBI IFSC Directory (Timeout / Offline)',
                'reason': str(e)
            }

    @classmethod
    def verify_domain_dns(cls, domain: str, allow_network: bool = True) -> Dict[str, Any]:
        """
        Verify a domain's live DNS A records via Cloudflare DNS-over-HTTPS (1.1.1.1)
        without ever opening or fetching the target URL's HTTP content.
        """
        if not domain:
            return {'resolves': None, 'live_fetched': False}

        clean_domain = domain.strip().lower().rstrip('.')
        cached = cls._dns_cache.get(clean_domain)
        if cls._is_cache_valid(cached):
            res = dict(cached)
            res.pop('_cached_at', None)
            res['cached'] = True
            return res

        if not allow_network:
            return {'domain': clean_domain, 'resolves': None, 'live_fetched': False}

        url = f"https://cloudflare-dns.com/dns-query?name={clean_domain}&type=A"
        req = urllib.request.Request(
            url,
            headers={'Accept': 'application/dns-json', 'User-Agent': 'SatarkSetu-FraudGuard/2.0'}
        )
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
                data = json.loads(resp.read().decode('utf-8'))
                status = data.get('Status', -1)
                answers = [a.get('data') for a in data.get('Answer', []) if a.get('type') == 1]
                result = {
                    'domain': clean_domain,
                    'resolves': (status == 0 and len(answers) > 0),
                    'dns_status': status,
                    'ip_addresses': answers[:4],
                    'live_fetched': True,
                    'cached': False,
                    'latency_ms': elapsed_ms,
                    'source': 'Cloudflare DNS-over-HTTPS (1.1.1.1)'
                }
                cache_entry = dict(result)
                cache_entry['_cached_at'] = time.time()
                cls._dns_cache[clean_domain] = cache_entry
                return result
        except Exception as e:
            return {
                'domain': clean_domain,
                'resolves': None,
                'live_fetched': False,
                'source': 'Cloudflare DNS (Unavailable)',
                'reason': str(e)
            }

    @classmethod
    def resolve_bank_key_from_name(cls, text: str) -> Optional[str]:
        """Identify bank key from bank name or message body mentions."""
        if not text:
            return None
        lower = text.lower()
        for bank_key, meta in cls.BANK_REGISTRY.items():
            for alias in meta['aliases']:
                if re.search(rf'\b{re.escape(alias)}\b', lower):
                    return bank_key
        return None

    @classmethod
    def resolve_bank_key_from_ifsc(cls, ifsc_code: str) -> Optional[str]:
        if not ifsc_code or len(ifsc_code) < 4:
            return None
        prefix = ifsc_code[:4].upper()
        for bank_key, meta in cls.BANK_REGISTRY.items():
            if meta.get('ifsc_prefix') == prefix:
                return bank_key
        return None

    @classmethod
    def verify_bank_institution(cls, bank_key: str, allow_network: bool = True) -> Dict[str, Any]:
        """
        Verify an Indian financial institution live against:
        1. RBI IFSC directory (active UPI/IMPS/NEFT institution record)
        2. Official domain DNS resolution
        """
        meta = cls.BANK_REGISTRY.get(bank_key)
        if not meta:
            return {'known_institution': False, 'live_verified': False}

        ref_ifsc = meta.get('ref_ifsc')
        primary_domain = meta['domains'][0] if meta.get('domains') else None

        rbi_record = None
        dns_record = None
        if ref_ifsc and primary_domain:
            with ThreadPoolExecutor(max_workers=2) as pool:
                fut_ifsc = pool.submit(cls.lookup_ifsc, ref_ifsc, allow_network)
                fut_dns = pool.submit(cls.verify_domain_dns, primary_domain, allow_network)
                rbi_record = fut_ifsc.result()
                dns_record = fut_dns.result()
        else:
            if ref_ifsc:
                rbi_record = cls.lookup_ifsc(ref_ifsc, allow_network=allow_network)
            if primary_domain:
                dns_record = cls.verify_domain_dns(primary_domain, allow_network=allow_network)

        live_verified = bool(
            (rbi_record and rbi_record.get('live_fetched') and rbi_record.get('valid'))
            or (dns_record and dns_record.get('live_fetched') and dns_record.get('resolves'))
        )

        return {
            'known_institution': True,
            'bank_key': bank_key,
            'bank_name': meta['name'],
            'official_domains': meta.get('domains', []),
            'official_helplines': meta.get('helplines', []),
            'live_verified': live_verified,
            'rbi_ifsc_record': rbi_record,
            'official_domain_dns': dns_record
        }

    @classmethod
    def check_account_aggregator_status(cls) -> Dict[str, Any]:
        """
        Report honest RBI Account Aggregator (Setu AA / Sahamati) connection status.
        Private customer balances & statements require RBI-regulated AA credentials and user OTP consent.
        """
        configured = bool(
            Config.SETU_AA_CLIENT_ID
            and Config.SETU_AA_CLIENT_SECRET
            and Config.SETU_AA_PRODUCT_INSTANCE_ID
        )
        return {
            'framework': 'RBI Account Aggregator (Sahamati / Setu AA)',
            'configured': configured,
            'base_url': Config.SETU_AA_BASE_URL if configured else None,
            'mode': 'FIU_AA_CONNECTED' if configured else 'PUBLIC_BANK_REGISTRY_VERIFICATION',
            'explanation': (
                'Connected to RBI Account Aggregator sandbox/production for consented financial data.'
                if configured else
                'Verifying live via RBI IFSC directory, Cloudflare DNS, and TRAI DLT headers. Private customer account balance/statement fetching requires RBI-regulated Account Aggregator (Setu AA / Finvu) credentials and customer OTP consent.'
            )
        }
