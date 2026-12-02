"""
Bank Metadata & TRAI DLT Header Verification Service for Satark Setu.
Analyzes telecom sender IDs (including modern TRAI DLT -S/-T/-P/-G tags),
masked bank account numbers, transaction references (UTR/IMPS/NEFT),
balance indicators, IFSC codes, official contact channels, and performs
live verification against RBI-backed bank registries and official domain DNS.
"""

import re
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse
from services.live_bank_verifier import LiveBankDataClient


class BankMetadataAnalyzer:

    # Recognized Indian Bank TRAI DLT 6-character sender entity codes -> bank_key + name + type
    RECOGNIZED_BANK_HEADERS: Dict[str, Dict[str, str]] = {
        'SBIINB': {'bank_key': 'sbi', 'bank': 'State Bank of India', 'type': 'NetBanking'},
        'SBISMS': {'bank_key': 'sbi', 'bank': 'State Bank of India', 'type': 'Transactional'},
        'ATMSBI': {'bank_key': 'sbi', 'bank': 'State Bank of India', 'type': 'ATM / Card'},
        'SBIUPI': {'bank_key': 'sbi', 'bank': 'State Bank of India', 'type': 'UPI'},
        'SBIPSG': {'bank_key': 'sbi', 'bank': 'State Bank of India', 'type': 'Payment Gateway'},
        'SBICRD': {'bank_key': 'sbi', 'bank': 'SBI Card', 'type': 'Credit Card'},
        'CBSBI':  {'bank_key': 'sbi', 'bank': 'State Bank of India', 'type': 'Core Banking'},
        'HDFCBK': {'bank_key': 'hdfc', 'bank': 'HDFC Bank', 'type': 'Core Banking'},
        'HDFCCC': {'bank_key': 'hdfc', 'bank': 'HDFC Bank', 'type': 'Credit Card'},
        'HDFCAL': {'bank_key': 'hdfc', 'bank': 'HDFC Bank', 'type': 'Alerts'},
        'HDFCUP': {'bank_key': 'hdfc', 'bank': 'HDFC Bank', 'type': 'UPI'},
        'ICICIB': {'bank_key': 'icici', 'bank': 'ICICI Bank', 'type': 'Core Banking'},
        'ICICIT': {'bank_key': 'icici', 'bank': 'ICICI Bank', 'type': 'Transactional'},
        'ICICIN': {'bank_key': 'icici', 'bank': 'ICICI Bank', 'type': 'NetBanking'},
        'ICICIP': {'bank_key': 'icici', 'bank': 'ICICI Bank', 'type': 'iMobile / UPI'},
        'ICICIC': {'bank_key': 'icici', 'bank': 'ICICI Bank', 'type': 'Cards'},
        'AXISBK': {'bank_key': 'axis', 'bank': 'Axis Bank', 'type': 'Core Banking'},
        'AXISBC': {'bank_key': 'axis', 'bank': 'Axis Bank', 'type': 'Credit Card'},
        'AXISCD': {'bank_key': 'axis', 'bank': 'Axis Bank', 'type': 'Cards'},
        'PNBSMS': {'bank_key': 'pnb', 'bank': 'Punjab National Bank', 'type': 'Transactional'},
        'PNBATN': {'bank_key': 'pnb', 'bank': 'Punjab National Bank', 'type': 'ATM'},
        'PNBBNK': {'bank_key': 'pnb', 'bank': 'Punjab National Bank', 'type': 'Core Banking'},
        'PNBOTP': {'bank_key': 'pnb', 'bank': 'Punjab National Bank', 'type': 'OTP Service'},
        'BOBTXN': {'bank_key': 'bob', 'bank': 'Bank of Baroda', 'type': 'Transactional'},
        'BOBSMS': {'bank_key': 'bob', 'bank': 'Bank of Baroda', 'type': 'SMS Alerts'},
        'KOTAKB': {'bank_key': 'kotak', 'bank': 'Kotak Mahindra Bank', 'type': 'Core Banking'},
        'KOTAKS': {'bank_key': 'kotak', 'bank': 'Kotak Mahindra Bank', 'type': 'Alerts'},
        'CANBNK': {'bank_key': 'canara', 'bank': 'Canara Bank', 'type': 'Core Banking'},
        'CANOTP': {'bank_key': 'canara', 'bank': 'Canara Bank', 'type': 'OTP Service'},
        'UBINBK': {'bank_key': 'union', 'bank': 'Union Bank of India', 'type': 'Core Banking'},
        'INDBNK': {'bank_key': 'indian', 'bank': 'Indian Bank', 'type': 'Core Banking'},
        'BOIIND': {'bank_key': 'boi', 'bank': 'Bank of India', 'type': 'Core Banking'},
        'IDFCFB': {'bank_key': 'idfc', 'bank': 'IDFC FIRST Bank', 'type': 'Core Banking'},
        'YESBNK': {'bank_key': 'yes', 'bank': 'Yes Bank', 'type': 'Core Banking'},
        'INDUSB': {'bank_key': 'indusind', 'bank': 'IndusInd Bank', 'type': 'Core Banking'},
        'PAYTMB': {'bank_key': 'paytm', 'bank': 'Paytm Payments Bank / Paytm', 'type': 'Payments'},
        'PHNPAY': {'bank_key': 'phonepe', 'bank': 'PhonePe', 'type': 'UPI Payments'},
        'GPAYIN': {'bank_key': 'gpay', 'bank': 'Google Pay', 'type': 'UPI Payments'},
        'GOOGLE': {'bank_key': 'gpay', 'bank': 'Google Pay', 'type': 'UPI Payments'},
        'BHIMUP': {'bank_key': 'npci', 'bank': 'NPCI / BHIM', 'type': 'UPI Official'},
        'NPCIIN': {'bank_key': 'npci', 'bank': 'NPCI / BHIM', 'type': 'UPI Official'}
    }

    TRAI_SUFFIX_MEANINGS = {
        'S': 'Service / Transactional Alert',
        'T': 'Transactional / OTP',
        'P': 'Promotional (Never used for OTP or Account Freeze)',
        'G': 'Government / Regulatory'
    }

    OFFICIAL_BANK_HELPLINES = [
        '18001234', '18002100', '1800112211', '18004253800',  # SBI
        '18001600', '18002600', '18002026161',                # HDFC
        '18001080', '18001024242',                            # ICICI
        '18004195959', '18001035577',                         # Axis
        '18001802222', '18001032222',                         # PNB
        '18005700', '18002584455',                            # Bank of Baroda
        '18602662666', '18001030', '1800222244', '18001200'   # Kotak, Canara, Union, Yes
    ]

    @classmethod
    def verify_sender_header(cls, sender: str) -> Dict[str, Any]:
        """
        Analyze the SMS sender identifier according to TRAI DLT regulations.
        Supports:
        - 2-part headers: AD-HDFCBK, VK-SBIINB
        - Modern 3-part TRAI headers: AD-HDFCBK-S, VM-SBIINB-T, JK-AXISBK-P
        - Direct 6-letter registered codes: PAYTMB, HDFCBK
        - Flags personal 10-digit Indian numbers and international calling numbers.
        """
        if not sender or not sender.strip():
            return {
                'provided': False,
                'sender_type': 'NOT_PROVIDED',
                'is_registered_bank_header': False,
                'bank_key': None,
                'bank_name': None,
                'trai_category': None,
                'threat_assessment': 'NEUTRAL',
                'explanation': 'Sender ID was not provided.'
            }

        s_clean = sender.strip().upper()
        s_clean = re.sub(r'[\s_]+', '-', s_clean)

        # 1. Check for International phone number (e.g. +44 7911 123456, +1-...)
        raw_digits = re.sub(r'[\s\-\(\)\.]', '', sender.strip())
        if raw_digits.startswith('+') and not raw_digits.startswith('+91') and len(raw_digits) >= 8:
            return {
                'provided': True,
                'raw_sender': sender,
                'sender_type': 'INTERNATIONAL_NUMBER',
                'is_registered_bank_header': False,
                'bank_key': None,
                'bank_name': None,
                'trai_category': None,
                'threat_assessment': 'SEVERE_SUSPICION',
                'explanation': 'Sender is an international phone number. Legitimate Indian banks exclusively operate through domestic telecom headers.'
            }

        # 2. Check if sender is a personal 10-digit Indian phone number
        phone_match = re.search(r'(\+?91)?[- ]?([6-9]\d{9})\b', s_clean)
        if phone_match and not re.search(r'[A-Z]{3,}', s_clean):
            return {
                'provided': True,
                'raw_sender': sender,
                'sender_type': 'PERSONAL_MOBILE_NUMBER',
                'is_registered_bank_header': False,
                'bank_key': None,
                'bank_name': None,
                'trai_category': None,
                'threat_assessment': 'HIGH_SUSPICION',
                'explanation': 'Sender is a personal 10-digit mobile number. Indian banks and utilities NEVER send official banking, KYC, or disconnection notices from personal mobile numbers under TRAI regulations.'
            }

        # 3. Check for TRAI DLT Alphanumeric Header (2-part or 3-part with -S/-T/-P/-G)
        dlt_match = re.match(r'^([A-Z]{2})-([A-Z0-9]{5,8})(?:-([STPG]))?$', s_clean)
        if dlt_match:
            operator_circle = dlt_match.group(1)
            entity_code = dlt_match.group(2)
            trai_suffix = dlt_match.group(3)
            trai_category = cls.TRAI_SUFFIX_MEANINGS.get(trai_suffix) if trai_suffix else None

            if entity_code in cls.RECOGNIZED_BANK_HEADERS:
                bank_info = cls.RECOGNIZED_BANK_HEADERS[entity_code]
                return {
                    'provided': True,
                    'raw_sender': sender,
                    'sender_type': 'VERIFIED_TRAI_DLT_HEADER',
                    'is_registered_bank_header': True,
                    'operator_circle': operator_circle,
                    'entity_code': entity_code,
                    'trai_suffix': trai_suffix,
                    'trai_category': trai_category,
                    'bank_key': bank_info['bank_key'],
                    'bank_name': bank_info['bank'],
                    'header_type': bank_info['type'],
                    'threat_assessment': 'AUTHENTIC_SENDER',
                    'explanation': f'Sender matches verified TRAI DLT registered header for {bank_info["bank"]} ({bank_info["type"]}).'
                }
            else:
                return {
                    'provided': True,
                    'raw_sender': sender,
                    'sender_type': 'STANDARD_TRAI_DLT_HEADER',
                    'is_registered_bank_header': False,
                    'operator_circle': operator_circle,
                    'entity_code': entity_code,
                    'trai_suffix': trai_suffix,
                    'trai_category': trai_category,
                    'bank_key': None,
                    'bank_name': None,
                    'threat_assessment': 'UNVERIFIED_CORPORATE_HEADER',
                    'explanation': f'Formatted as a TRAI corporate sender ({entity_code}), but not recognized in our trusted bank registry.'
                }

        # 4. Direct 6-letter bank entity code without operator prefix (e.g. HDFCBK, PAYTMB)
        if s_clean in cls.RECOGNIZED_BANK_HEADERS:
            bank_info = cls.RECOGNIZED_BANK_HEADERS[s_clean]
            return {
                'provided': True,
                'raw_sender': sender,
                'sender_type': 'REGISTERED_BANK_CODE',
                'is_registered_bank_header': True,
                'bank_key': bank_info['bank_key'],
                'bank_name': bank_info['bank'],
                'header_type': bank_info['type'],
                'trai_category': None,
                'threat_assessment': 'AUTHENTIC_SENDER',
                'explanation': f'Matches recognized bank sender code for {bank_info["bank"]}.'
            }

        # 5. Non-standard sender
        return {
            'provided': True,
            'raw_sender': sender,
            'sender_type': 'CUSTOM_SENDER_TAG',
            'is_registered_bank_header': False,
            'bank_key': None,
            'bank_name': None,
            'trai_category': None,
            'threat_assessment': 'UNVERIFIED',
            'explanation': 'Sender tag does not match standard TRAI telecom bank format.'
        }

    @classmethod
    def extract_bank_metadata(cls, text: str, explicit_ifsc: Optional[str] = None) -> Dict[str, Any]:
        """
        Extract financial entity metadata from the message text:
        - Masked Account numbers (A/C XX1234, Acct ending 9876, Card **3214)
        - Transaction classification (DEBIT / CREDIT / OTP / UNKNOWN) in both verb-first & amount-first phrasings
        - Amounts & Balances
        - Transaction reference numbers (UTR / UPI / IMPS / NEFT)
        - IFSC codes (from text or explicit field)
        - URLs/Domains and Bank Mentions
        - Official toll-free helplines vs personal callback numbers
        """
        if not text:
            return {}

        clean_text = text.strip()
        metadata: Dict[str, Any] = {
            'has_masked_account': False,
            'account_number': None,
            'transaction_type': 'UNKNOWN',
            'amount_extracted': None,
            'balance_extracted': None,
            'has_balance': False,
            'reference_no': None,
            'has_reference': False,
            'ifsc_code': None,
            'urls_found': [],
            'official_tollfree': None,
            'personal_callback_number': None,
            'bank_key_mentioned': None,
            'bank_name_mentioned': None
        }

        # 1. Masked Account / Card Number Detection
        acct_match = re.search(
            r'(?i)\b(?:a\/c|ac|acct|account|card)\s*(?:no\.?|number)?\s*(?:ending(?:\s+with|\s+in)?|#|is)?\s*[:\-\s]?([X\*]{1,10}[\-\s]?\d{3,4}|\.\.\.\d{3,4}|\d{4})\b',
            clean_text
        )
        if acct_match:
            metadata['has_masked_account'] = True
            metadata['account_number'] = acct_match.group(1).strip()

        # 2. Transaction Type & Amount Detection (Verb-first AND Amount-first phrasings)
        curr_amt = r'(?:inr|rs\.?|₹)\s*(\d{1,3}(?:,\d{2,3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)'

        debit_verb_first = re.search(rf'(?i)\b(?:debited|spent|paid|withdrawn|sent|deducted)\s*(?:for|with|by|from\s*a\/c|amount\s*of)?\s*{curr_amt}\b', clean_text)
        debit_amt_first = re.search(rf'(?i){curr_amt}\s*(?:has\s*been|is)?\s*(?:debited|withdrawn|spent|paid|sent|deducted)\b', clean_text)

        credit_verb_first = re.search(rf'(?i)\b(?:credited|received|deposited)\s*(?:with|for|by|amount\s*of)?\s*{curr_amt}\b', clean_text)
        credit_amt_first = re.search(rf'(?i){curr_amt}\s*(?:has\s*been|is)?\s*(?:credited|received|deposited)\b', clean_text)

        otp_match = re.search(r'(?i)\b(?:your\s*otp|one\s*time\s*password|otp\s+for)\b', clean_text)

        if debit_verb_first:
            metadata['transaction_type'] = 'DEBIT'
            metadata['amount_extracted'] = f"INR {debit_verb_first.group(1)}"
        elif debit_amt_first:
            metadata['transaction_type'] = 'DEBIT'
            metadata['amount_extracted'] = f"INR {debit_amt_first.group(1)}"
        elif credit_verb_first:
            metadata['transaction_type'] = 'CREDIT'
            metadata['amount_extracted'] = f"INR {credit_verb_first.group(1)}"
        elif credit_amt_first:
            metadata['transaction_type'] = 'CREDIT'
            metadata['amount_extracted'] = f"INR {credit_amt_first.group(1)}"
        elif otp_match:
            metadata['transaction_type'] = 'OTP'
            generic_amt = re.search(rf'(?i){curr_amt}\b', clean_text)
            if generic_amt:
                metadata['amount_extracted'] = f"INR {generic_amt.group(1)}"
        else:
            generic_amt = re.search(rf'(?i){curr_amt}\b', clean_text)
            if generic_amt:
                metadata['amount_extracted'] = f"INR {generic_amt.group(1)}"

        # 3. Available Balance Metadata
        bal_match = re.search(
            rf'(?i)\b(?:avail(?:able)?|avl|total|updated|clear|closing)?\s*bal(?:ance)?\s*(?:is|in\s+[a-z0-9\s]+)?[:\-]?\s*{curr_amt}\b',
            clean_text
        )
        if bal_match:
            metadata['has_balance'] = True
            metadata['balance_extracted'] = f"INR {bal_match.group(1)}"

        # 4. Transaction Reference / UTR Metadata
        ref_match = re.search(r'(?i)\b(upi\/\d{10,14}|utr\s*[:\-]?\s*[A-Za-z0-9]{8,20}|neft\/[A-Za-z0-9\/\-]+|ref\s*[:\-]?\s*[A-Za-z0-9\/\-]{6,22})\b', clean_text)
        if ref_match:
            metadata['has_reference'] = True
            metadata['reference_no'] = ref_match.group(0)

        # 5. IFSC Code Detection (Explicit input or embedded in message)
        if explicit_ifsc and explicit_ifsc.strip():
            metadata['ifsc_code'] = explicit_ifsc.strip().upper()
        else:
            ifsc_in_text = re.search(r'\b([A-Z]{4}0[A-Z0-9]{6})\b', clean_text.upper())
            if ifsc_in_text:
                metadata['ifsc_code'] = ifsc_in_text.group(1)

        # 6. URL / Domain Extraction
        raw_urls = re.findall(r'https?://[^\s<>"\']+', clean_text)
        metadata['urls_found'] = raw_urls

        # 7. Bank Mention Identification (Accurate alias resolution)
        bank_key = LiveBankDataClient.resolve_bank_key_from_name(clean_text)
        if bank_key:
            metadata['bank_key_mentioned'] = bank_key
            metadata['bank_name_mentioned'] = LiveBankDataClient.BANK_REGISTRY[bank_key]['name']

        # 8. Official Toll-Free Helpline vs Personal Callback Number
        digits_compact = re.sub(r'[\s\-]+', '', clean_text)
        for tollfree in cls.OFFICIAL_BANK_HELPLINES:
            if tollfree in digits_compact:
                metadata['official_tollfree'] = tollfree
                break

        call_match = re.search(r'(?i)\b(call|contact|dial)\s*(on|at|our\s*officer|manager|helpline)?\s*[:\-]?\s*(\+?91[\-\s]?)?([6-9]\d{9})\b', clean_text)
        if call_match:
            metadata['personal_callback_number'] = call_match.group(4)

        return metadata

    @classmethod
    def evaluate_spam_authenticity(
        cls,
        text: str,
        sender: Optional[str] = None,
        explicit_ifsc: Optional[str] = None,
        allow_network: bool = True
    ) -> Dict[str, Any]:
        """
        Evaluate full authenticity score (0-100) separating genuine bank alerts from spam/phishing.
        Performs live verification against RBI-backed IFSC directory and official bank DNS records.
        """
        sender_analysis = cls.verify_sender_header(sender or '')
        msg_metadata = cls.extract_bank_metadata(text, explicit_ifsc=explicit_ifsc)

        auth_score = 0
        spam_signals: List[str] = []
        legit_signals: List[str] = []
        mismatch_flags: List[str] = []

        # Determine effective bank key (Sender header -> Explicit IFSC prefix -> Mentioned bank)
        sender_bank_key = sender_analysis.get('bank_key')
        ifsc_code = msg_metadata.get('ifsc_code')
        ifsc_bank_key = LiveBankDataClient.resolve_bank_key_from_ifsc(ifsc_code) if ifsc_code else None
        mentioned_bank_key = msg_metadata.get('bank_key_mentioned')

        effective_bank_key = sender_bank_key or ifsc_bank_key or mentioned_bank_key

        # --- LIVE BANK REGISTRY VERIFICATION ---
        ifsc_lookup = None
        if ifsc_code:
            ifsc_lookup = LiveBankDataClient.lookup_ifsc(ifsc_code, allow_network=allow_network)

        institution_check = None
        if effective_bank_key:
            institution_check = LiveBankDataClient.verify_bank_institution(effective_bank_key, allow_network=allow_network)

        # Safe live DNS check for any embedded URLs (never visits HTTP body)
        url_domain_checks: List[Dict[str, Any]] = []
        for u in msg_metadata.get('urls_found', [])[:2]:
            try:
                host = urlparse(u).hostname or ''
            except Exception:
                host = ''
            if host:
                dns_res = LiveBankDataClient.verify_domain_dns(host, allow_network=allow_network)
                is_official_match = False
                if effective_bank_key and effective_bank_key in LiveBankDataClient.BANK_REGISTRY:
                    official_domains = LiveBankDataClient.BANK_REGISTRY[effective_bank_key]['domains']
                    is_official_match = any(host == d or host.endswith('.' + d) for d in official_domains)
                dns_res['matches_official_bank_domain'] = is_official_match
                url_domain_checks.append(dns_res)

                if effective_bank_key and not is_official_match:
                    official_list = ', '.join(LiveBankDataClient.BANK_REGISTRY[effective_bank_key]['domains'])
                    mismatch_flags.append('official_domain_mismatch')
                    auth_score -= 45
                    spam_signals.append(
                        f"Link domain '{host}' does NOT match official {LiveBankDataClient.BANK_REGISTRY[effective_bank_key]['name']} domains ({official_list})."
                    )

        # 1. Sender Header Checks
        if sender_analysis['is_registered_bank_header']:
            if sender_analysis.get('trai_suffix') == 'P' and re.search(r'(?i)\b(block|suspend|kyc|otp|debit|arrest)\b', text):
                auth_score -= 40
                mismatch_flags.append('promotional_header_security_claim')
                spam_signals.append(f"TRAI Promotional header ({sender_analysis.get('raw_sender')}) used for urgent security/KYC claim.")
            else:
                auth_score += 40
                legit_signals.append(f"Sender ID matches official TRAI DLT header ({sender_analysis.get('raw_sender')})")
        elif sender_analysis['sender_type'] == 'PERSONAL_MOBILE_NUMBER':
            auth_score -= 50
            spam_signals.append(f"Sender is a personal 10-digit mobile number ({sender_analysis.get('raw_sender')}), not a registered bank channel.")
        elif sender_analysis['sender_type'] == 'INTERNATIONAL_NUMBER':
            auth_score -= 60
            spam_signals.append("Sender uses an international calling code claiming to represent an Indian bank.")

        # Check Sender-Bank vs Message-Bank Mismatch
        if sender_bank_key and mentioned_bank_key and sender_bank_key != mentioned_bank_key:
            # Allow UPI apps (Paytm/PhonePe/GPay) mentioning a partner bank if it's a normal payment,
            # but flag bank-to-bank mismatch (e.g. HDFC header saying SBI account blocked)
            upi_apps = {'paytm', 'phonepe', 'gpay', 'npci'}
            if sender_bank_key not in upi_apps and mentioned_bank_key not in upi_apps:
                mismatch_flags.append('sender_bank_mismatch')
                auth_score -= 45
                spam_signals.append(
                    f"Sender header belongs to {sender_analysis.get('bank_name')}, but message claims {msg_metadata.get('bank_name_mentioned')}."
                )

        # 2. Live RBI IFSC Verification Signals
        if ifsc_lookup:
            if ifsc_lookup.get('valid') is False:
                mismatch_flags.append('invalid_ifsc_code')
                auth_score -= 50
                spam_signals.append(f"IFSC code '{ifsc_code}' failed live RBI bank directory lookup ({ifsc_lookup.get('reason')}).")
            elif ifsc_lookup.get('valid') is True:
                rbi_bank = ifsc_lookup.get('bank') or 'Verified Bank'
                branch = ifsc_lookup.get('branch') or ''
                if sender_bank_key and ifsc_bank_key and sender_bank_key != ifsc_bank_key:
                    mismatch_flags.append('bank_ifsc_mismatch')
                    auth_score -= 45
                    spam_signals.append(f"IFSC {ifsc_code} belongs to {rbi_bank}, conflicting with sender header {sender_analysis.get('bank_name')}.")
                elif mentioned_bank_key and ifsc_bank_key and mentioned_bank_key != ifsc_bank_key and mentioned_bank_key not in {'paytm', 'phonepe', 'gpay', 'npci'}:
                    mismatch_flags.append('bank_ifsc_mismatch')
                    auth_score -= 45
                    spam_signals.append(f"IFSC {ifsc_code} belongs to {rbi_bank}, conflicting with mentioned bank {msg_metadata.get('bank_name_mentioned')}.")
                else:
                    auth_score += 20
                    legit_signals.append(f"Live RBI IFSC verified: {ifsc_code} ({rbi_bank}, {branch}).")

        if institution_check and institution_check.get('live_verified'):
            rbi_rec = institution_check.get('rbi_ifsc_record')
            if rbi_rec and rbi_rec.get('valid') and not mismatch_flags and not spam_signals:
                legit_signals.append(
                    f"Institution verified live via RBI Directory ({rbi_rec.get('bank')} • UPI/IMPS/NEFT Active)."
                )

        # 3. Account & Transaction Metadata Checks
        if msg_metadata.get('has_masked_account'):
            auth_score += 25
            legit_signals.append(f"Message references masked account metadata: {msg_metadata['account_number']}")

        if msg_metadata.get('has_balance'):
            auth_score += 20
            legit_signals.append(f"Includes updated available account balance: {msg_metadata['balance_extracted']}")

        if msg_metadata.get('has_reference'):
            auth_score += 15
            legit_signals.append(f"Includes verifiable transaction reference/UTR: {msg_metadata['reference_no']}")

        if msg_metadata.get('official_tollfree'):
            auth_score += 10
            legit_signals.append(f"Features verified bank toll-free helpline: {msg_metadata['official_tollfree']}")

        # 4. Scam Red Flags in Metadata
        if msg_metadata.get('personal_callback_number'):
            auth_score -= 40
            spam_signals.append(f"Prompts user to call an unverified personal mobile number: {msg_metadata['personal_callback_number']}")

        # Classification
        if auth_score >= 45 and not spam_signals:
            classification = 'VERIFIED_LEGITIMATE_BANK_ALERT'
            is_spam = False
        elif auth_score <= -10 or len(spam_signals) >= 1 and (sender_analysis['sender_type'] in ('PERSONAL_MOBILE_NUMBER', 'INTERNATIONAL_NUMBER') or len(mismatch_flags) >= 1 or len(spam_signals) >= 2):
            classification = 'CONFIRMED_FINANCIAL_SPAM_OR_PHISHING'
            is_spam = True
        else:
            classification = 'UNVERIFIED_COMMUNICATION'
            is_spam = None

        live_bank_verification = {
            'live_verified': bool(
                (ifsc_lookup and ifsc_lookup.get('live_fetched'))
                or (institution_check and institution_check.get('live_verified'))
                or any(d.get('live_fetched') for d in url_domain_checks)
            ),
            'explicit_ifsc_lookup': ifsc_lookup,
            'institution_check': institution_check,
            'url_domain_checks': url_domain_checks,
            'account_aggregator': LiveBankDataClient.check_account_aggregator_status()
        }

        return {
            'is_spam': is_spam,
            'authenticity_score': max(0, min(100, auth_score)),
            'classification': classification,
            'sender_analysis': sender_analysis,
            'extracted_metadata': msg_metadata,
            'mismatch_flags': mismatch_flags,
            'legitimate_signals': legit_signals,
            'spam_signals': spam_signals,
            'live_bank_verification': live_bank_verification
        }
