#!/usr/bin/env python3
from http.server import HTTPServer, BaseHTTPRequestHandler
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA1
from Crypto.Random import get_random_bytes
import base64, binascii, hmac, json, requests, urllib.parse
from datetime import date, timedelta

ENCRYPTION_KEY = "NpiaXAIqR4O59rD9vVd9yhaUe"
RESPONSE_KEY = "k9BDznqrRLKYy3k25flIVf2Vs"
APP_SERVICE_KEY = "Bz%ytPOyj#jsbsFLCWy!uVlQ.$14/#jsINOJB%ytUFj.XSf&Xo/6Om?C#js?&$So"
KEY_SIZE = 256
IV_SIZE = 128
ITERATIONS = 1989
BASE_HEADERS = {
    "appServiceKey": APP_SERVICE_KEY,
    "Origin": "https://consumer.pspcl.in",
    "Referer": "https://consumer.pspcl.in/wss/insta-bill",
}


def load_config():
    with open("config.json") as f:
        return json.load(f)


def gen_key(salt_hex, pw):
    return PBKDF2(pw.encode(), binascii.unhexlify(salt_hex), dkLen=32, count=ITERATIONS,
                  prf=lambda p, s: hmac.new(p, s, SHA1).digest())


def encrypt(pt, pw):
    iv = get_random_bytes(IV_SIZE // 8)
    salt = get_random_bytes(KEY_SIZE // 8)
    key = gen_key(salt.hex(), pw)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pad = 16 - len(pt) % 16
    ct = base64.b64encode(cipher.encrypt(pt.encode() + bytes([pad] * pad))).decode()
    return salt.hex() + iv.hex() + ct


def decrypt(cdata, pw):
    sl, il = KEY_SIZE // 4, IV_SIZE // 4
    key = gen_key(cdata[:sl], pw)
    cipher = AES.new(key, AES.MODE_CBC, binascii.unhexlify(cdata[sl:sl + il]))
    raw = cipher.decrypt(base64.b64decode(cdata[sl + il:]))
    return raw[:-raw[-1]].decode()


def pspcl_post(url, payload, token=None):
    headers = {**BASE_HEADERS}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    resp = requests.post(
        f"https://consumer.pspcl.in{url}",
        json={"_cdata": encrypt(json.dumps(payload), ENCRYPTION_KEY)},
        headers=headers,
        timeout=10,
    )
    return json.loads(decrypt(resp.json()["_cdata"], RESPONSE_KEY))


def login(acc_no, password):
    data = pspcl_post("/servicebe/ex/login", {"accNo": acc_no, "password": password})
    if data.get("status") == "SUCCESS":
        return data["Response"]["accessToken"]
    raise ValueError(data.get("statusMsg") or "Login failed")


def fetch_bill(acc_no):
    data = pspcl_post("/servicebe/ex/ThirdParty/API/BillFetch",
                      {"accNo": acc_no, "switchh": "INTERNAL"})
    return data.get("body", {})


def fetch_history(acc_no, token):
    today = date.today()
    from_date = (today - timedelta(days=365)).strftime("%d-%m-%Y")
    to_date = today.strftime("%d-%m-%Y")
    data = pspcl_post(
        "/servicebe/cs/fetchBillAndPaymentHistory",
        {"type": "bill", "acctId": acc_no, "fromDate": from_date, "toDate": to_date},
        token=token,
    )
    bills = data.get("BillList") or []

    def parse_dmy(s):
        try:
            d, m, y = s.split("-")
            return (int(y), int(m), int(d))
        except Exception:
            return (0, 0, 0)

    return sorted(bills, key=lambda b: parse_dmy(b.get("BillIssuedDate", "")), reverse=True)[:3]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def send_json(self, data, status=200):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", len(body))
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, path, content_type):
        with open(path, "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", len(body))
        self.end_headers()
        self.wfile.write(body)

    def read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(length)) if length else {}

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self.send_file("index.html", "text/html")
        elif parsed.path == "/api/bills":
            try:
                config = load_config()
                results = []
                for acc in config["accounts"]:
                    acc_no = acc["accNo"]
                    try:
                        bill = fetch_bill(acc_no)
                        results.append({
                            "accNo": acc_no,
                            "name": bill.get("ConsumerName", acc_no),
                            "address": bill.get("Address", ""),
                            "mobile": bill.get("MobileNumber", ""),
                            "outstanding": bill.get("OutStandingAmount", "0"),
                            "billAmount": bill.get("BillAmount", "0"),
                            "dueDate": bill.get("BillDueDate", ""),
                            "billDate": bill.get("BillDate", ""),
                            "connectionType": bill.get("ConnectionType", ""),
                            "subdivision": bill.get("SubDivision", ""),
                            "billId": bill.get("BillId", ""),
                        })
                    except Exception as e:
                        results.append({"accNo": acc_no, "error": str(e)})
                self.send_json(results)
            except Exception as e:
                self.send_json({"error": str(e)}, 500)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/history":
            try:
                body = self.read_body()
                acc_no = body["accNo"]
                password = body["password"]
                token = login(acc_no, password)
                history = fetch_history(acc_no, token)
                self.send_json({"history": history})
            except ValueError as e:
                self.send_json({"error": str(e)}, 401)
            except Exception as e:
                self.send_json({"error": str(e)}, 500)
        else:
            self.send_response(404)
            self.end_headers()


if __name__ == "__main__":
    import os
    port = int(os.environ.get("PORT", 8765))
    print(f"PSPCL Dashboard → http://localhost:{port}")
    HTTPServer(("", port), Handler).serve_forever()
