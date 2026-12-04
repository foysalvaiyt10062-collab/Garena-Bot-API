import os
import time
import asyncio
import random
import string
import uuid
import json
import requests
import aiohttp
import hmac
import hashlib
from fastapi import FastAPI, Query
from fastapi.responses import JSONResponse
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from datetime import datetime

app = FastAPI()

# ==========================================
# 1. CONSTANTS & KEYS (FOYSAL.py থেকে)
# ==========================================
FALLBACK_APP_VERSION     = "1.134.14"
FALLBACK_RELEASE_VERSION = "OB55"
LOGIN_HOST               = "loginbp.ppmainecoonghj.com"
FALLBACK_LOGIN_URL       = f"https://{LOGIN_HOST}"
FALLBACK_GOP_URL         = "https://100067.connect.garena.com"

AES_KEY   = bytes([89,103,38,116,99,37,68,69,117,104,54,37,90,99,94,56])
AES_IV    = bytes([54,111,121,90,68,114,50,50,69,51,121,99,104,106,77,37])
KEYSTREAM = bytes([0x30,0x30,0x30,0x32,0x30,0x31,0x37,0x30,
                   0x30,0x30,0x30,0x30,0x32,0x30,0x31,0x37,
                   0x30,0x30,0x30,0x30,0x30,0x32,0x30,0x31,
                   0x37,0x30,0x30,0x30,0x30,0x30,0x32,0x30])
HEX_KEY  = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
API_KEY  = HEX_KEY.encode()

# FOYSAL.py থেকে GGRE_RAW হুবহু কপি করে এখানে বসাও (আমি জায়গা বাঁচাতে ছোট করেছি, কিন্তু তুমি পুরোটা বসাবে)
GGRE_RAW = bytes.fromhex(
    "47475245010101006d020000b260ee08e1f86b4c57f9c70f86bba26ed5d1436bcf52e142db3249d905eded"
    # ... (তোমার FOYSAL.py এর GGRE_RAW এর সম্পূর্ণ হেক্স কোডটা এখানে বসাও) ...
)

REGION_LANG = {"BD":"bn","IND":"hi","ID":"id","ME":"ar","VN":"vi","TH":"th","PK":"ur","TW":"zh","SAC":"es"}

# ==========================================
# 2. PROTO HELPERS
# ==========================================
def enc_varint(n):
    if n < 0: n &= 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        b = n & 0x7F; n >>= 7
        if n: b |= 0x80
        out.append(b)
        if not n: break
    return bytes(out)

def create_proto(fields):
    pkt = bytearray()
    for f, v in fields.items():
        f = int(f)
        if isinstance(v, dict):
            b = create_proto(v)
            pkt += enc_varint((f<<3)|2) + enc_varint(len(b)) + b
        elif isinstance(v, bool):
            pkt += enc_varint((f<<3)|0) + enc_varint(int(v))
        elif isinstance(v, int):
            pkt += enc_varint((f<<3)|0) + enc_varint(v)
        elif isinstance(v, str):
            b = v.encode()
            pkt += enc_varint((f<<3)|2) + enc_varint(len(b)) + b
        elif isinstance(v, (bytes, bytearray)):
            pkt += enc_varint((f<<3)|2) + enc_varint(len(v)) + bytes(v)
    return bytes(pkt)

def dec_varint(data, off):
    r = 0; s = 0
    while off < len(data):
        b = data[off]; r |= (b & 0x7F) << s; off += 1
        if not (b & 0x80): return r, off
        s += 7
    return None, off

def dec_proto(data):
    out = {}; off = 0
    while off < len(data):
        h, off = dec_varint(data, off)
        if h is None: break
        fn, wt = h >> 3, h & 7
        if wt == 0:
            v, off = dec_varint(data, off)
            if v is not None: out[fn] = v
        elif wt == 2:
            ln, off = dec_varint(data, off)
            if ln is None or off + ln > len(data): break
            val = data[off:off+ln]; off += ln
            try:
                s = val.decode("utf-8"); out[fn] = s if s else val.hex()
            except UnicodeDecodeError:
                n = dec_proto(val); out[fn] = n if n else val.hex()
        elif wt == 1: off += 8
        elif wt == 5: off += 4
        else: break
    return out

def _enc_proto_std(fields):
    out = b""
    for f in sorted(int(k) for k in fields.keys()):
        v = fields[f] if f in fields else fields[str(f)]
        if isinstance(v, bool):
            out += enc_varint((f<<3)|0) + enc_varint(int(v))
        elif isinstance(v, int):
            out += enc_varint((f<<3)|0) + enc_varint(v)
        elif isinstance(v, (str, bytes)):
            if isinstance(v, str): v = v.encode()
            out += enc_varint((f<<3)|2) + enc_varint(len(v)) + v
    return out

def _extract_raw_fields(data):
    r = {}; off = 0; n = len(data)
    while off < n:
        h, off = dec_varint(data, off)
        if h is None: break
        fn, wt = h >> 3, h & 7
        if wt == 0:
            v, off = dec_varint(data, off)
            if v is not None: r[fn] = v
        elif wt == 2:
            ln, off = dec_varint(data, off)
            if ln is None or off + ln > n: break
            r[fn] = bytes(data[off:off+ln]); off += ln
        elif wt == 1: off += 8
        elif wt == 5: off += 4
        else: break
    return r

def encrypt_aes(hex_data):
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(bytes.fromhex(hex_data), 16)).hex()

# ==========================================
# 3. NAME & PASSWORD GENERATOR
# ==========================================
_SUP = {'0':'\u2070','1':'\u00B9','2':'\u00B2','3':'\u00B3',
        '4':'\u2074','5':'\u2075','6':'\u2076','7':'\u2077',
        '8':'\u2078','9':'\u2079'}
_FOYSAL_STYLIZED = "FOYSAL"
PASSWORD_PREFIX = "FOYSAL_VAI_YT_OFFICIAL_BD_"

def make_name():
    digits = ''.join(random.choice(string.digits) for _ in range(6))
    return _FOYSAL_STYLIZED + ''.join(_SUP[d] for d in digits)

def make_password():
    return f"{PASSWORD_PREFIX}{''.join(random.choice(string.ascii_letters+string.digits) for _ in range(8))}"

def get_server_time():
    return int(time.time()), time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())

# ==========================================
# 4. GARENA API FUNCTIONS
# ==========================================
async def register_account(password, gop_url, app_version):
    payload = json.dumps({"app_id":100067,"client_type":2,"password":password,"source":2}, separators=(',',':'))
    sig = hmac.new(API_KEY, payload.encode(), hashlib.sha256).hexdigest()
    hdrs = {"User-Agent": f"GarenaMSDK/4.0.44(SM-E135F ;Android 14;en;GB;app {app_version} 2019118525;)",
            "Authorization": f"Signature {sig}", "Accept": "application/json",
            "Content-Type": "application/json; charset=utf-8"}
    for _ in range(3):
        try:
            async with aiohttp.ClientSession() as s:
                async with s.post(f"{gop_url}/api/v2/oauth/guest:register", headers=hdrs,
                                  data=payload, ssl=False, timeout=aiohttp.ClientTimeout(total=15)) as r:
                    d = await r.json(content_type=None)
                    if d.get("code") == 0: return d["data"]["uid"]
        except Exception: pass
        await asyncio.sleep(1)
    return None

async def grant_token(uid, password, gop_url, app_version):
    payload = json.dumps({"client_id":100067,"client_secret":HEX_KEY,"client_type":2,
                          "device_id":f"02-{uuid.uuid4()}","password":password,
                          "response_type":"token","uid":int(uid)}, separators=(',',':'))
    sig = hmac.new(API_KEY, payload.encode(), hashlib.sha256).hexdigest()
    hdrs = {"User-Agent": f"GarenaMSDK/4.0.44(SM-E135F ;Android 14;en;GB;app {app_version} 2019118525;)",
            "Authorization": f"Signature {sig}", "Accept": "application/json",
            "Content-Type": "application/json; charset=utf-8"}
    for _ in range(2):
        try:
            async with aiohttp.ClientSession() as s:
                async with s.post(f"{gop_url}/api/v2/oauth/guest/token:grant", headers=hdrs,
                                  data=payload, ssl=False, timeout=aiohttp.ClientTimeout(total=15)) as r:
                    d = await r.json(content_type=None)
                    if d.get("code") == 0: return d["data"]
        except Exception: pass
        await asyncio.sleep(1)
    return None

def PyL(access_token, open_id, server_time_str, region="BD"):
    # FOYSAL.py এর PyL function হুবহু এখানে paste করো
    # আমি জায়গা বাঁচাতে এখানে দিলাম না, তুমি তোমার FOYSAL.py থেকে কপি করে বসাও
    P = {}
    # ... (PyL এর ভেতরের কোড) ...
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(create_proto(P), 16))

def _major_login_sync(payload, sync_ts):
    url = f"https://{LOGIN_HOST}/MajorLogin"
    headers = {"User-Agent":"UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
               "Accept":"*/*","Accept-Encoding":"deflate, gzip","X-GA-SV":str(sync_ts),
               "Authorization":"Bearer ","X-GA":"v1 1","ReleaseVersion":FALLBACK_RELEASE_VERSION,
               "Content-Type":"application/x-www-form-urlencoded","X-Unity-Version":"2018.4.12f1"}
    for _ in range(3):
        try:
            r = requests.post(url, headers=headers, data=payload, timeout=6.0, verify=False)
            if r.status_code in (200,201) and r.content and len(r.content) > 64:
                return r.content
        except Exception: pass
        time.sleep(0.3)
    return None

def ExtractMajorLogin(ml_resp):
    if not ml_resp or len(ml_resp) <= 64: return None
    cands = [ml_resp[64:], ml_resp] if ml_resp[0] != 0x0a else [ml_resp, ml_resp[64:]]
    for cand in cands:
        rf = _extract_raw_fields(cand)
        jb, kb, ib = rf.get(8), rf.get(22), rf.get(23)
        if isinstance(jb, bytes) and len(jb) > 50 and isinstance(kb, bytes) and isinstance(ib, bytes):
            ub = rf.get(10)
            return {"account_id": rf.get(1) if isinstance(rf.get(1), int) else None,
                    "jwt": jb.decode("utf-8","ignore"),
                    "url": ub.decode("utf-8","ignore") if isinstance(ub, bytes) else None,
                    "key": kb, "iv": ib}
    return None

async def major_register(access_token, oid, name, login_url, lang="en"):
    f14 = bytes(ord(c) ^ KEYSTREAM[i % 32] for i, c in enumerate(oid))
    fields = {1:name, 2:access_token, 3:oid, 5:102000007, 6:4, 7:1,
              13:1, 14:f14, 15:lang, 16:2, 20:"2.132.4", 21:1, 22:GGRE_RAW}
    proto = _enc_proto_std(fields)
    payload = AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(proto, 16))
    url = f"{login_url.rstrip('/')}/MajorRegister"
    hdrs = {"Accept":"*/*","Accept-Encoding":"deflate, gzip","Authorization":"Bearer",
            "Content-Type":"application/x-www-form-urlencoded","ReleaseVersion":FALLBACK_RELEASE_VERSION,
            "User-Agent":"UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "X-GA":"v1 1","X-GA-SV":str(int(time.time())),"X-Unity-Version":"2018.4.12f1"}
    try:
        async with aiohttp.ClientSession() as s:
            async with s.post(url, headers=hdrs, data=payload, ssl=False,
                              timeout=aiohttp.ClientTimeout(total=20)) as r:
                content = await r.read()
                if r.status != 200 or not content: return None
                for off in [0,64,48,32,80,16,8,96,128]:
                    if off >= len(content): continue
                    try:
                        p = dec_proto(content[off:])
                        if p and 3 in p: return p
                    except Exception: pass
    except Exception: pass
    return None

async def choose_region(region, jwt, login_url, sync_ts):
    proto = create_proto({1: region.upper()})
    payload = bytes.fromhex(encrypt_aes(proto.hex()))
    hdrs = {"Accept-Encoding":"gzip","Authorization":f"Bearer {jwt}","Connection":"Keep-Alive",
            "Content-Type":"application/x-www-form-urlencoded","ReleaseVersion":FALLBACK_RELEASE_VERSION,
            "User-Agent":"UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "X-GA":"v1 1","X-GA-SV":str(sync_ts),"X-Unity-Version":"2018.4.12f1"}
    try:
        async with aiohttp.ClientSession() as s:
            async with s.post(f"{login_url.rstrip('/')}/ChooseRegion", data=payload,
                              headers=hdrs, ssl=False, timeout=aiohttp.ClientTimeout(total=10)) as r:
                return r.status
    except Exception: return None

async def get_login_data(payload, jwt, server_url, sync_ts):
    url = f"{server_url.rstrip('/')}/GetLoginData"
    hdrs = {"User-Agent":"UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Accept":"*/*","Accept-Encoding":"deflate, gzip","X-GA-SV":str(sync_ts),
            "Authorization":f"Bearer {jwt}","X-GA":"v1 1","ReleaseVersion":FALLBACK_RELEASE_VERSION,
            "Content-Type":"application/x-www-form-urlencoded","X-Unity-Version":"2018.4.12f1"}
    try:
        async with aiohttp.ClientSession() as s:
            async with s.post(url, headers=hdrs, data=payload, ssl=False,
                              timeout=aiohttp.ClientTimeout(total=10)) as r:
                if r.status != 200: return None
                content = await r.read()
                for off in [0,64,48,32,80,16,128,8,96]:
                    if off >= len(content): continue
                    c = dec_proto(content[off:])
                    if c and len(c) >= 3: return c
    except Exception: pass
    return None

# ==========================================
# 5. BIO FUNCTION
# ==========================================
def encrypt_bio(bio):
    f = {2: 17, 8: bio, 9: 1}
    def vr(n):
        d=[]
        while True:
            b=n&0x7F; n>>=7
            if n: b|=0x80
            d.append(b)
            if not n: break
        return bytes(d)
    p = bytearray()
    for k,v in f.items():
        if isinstance(v,bool): p.extend(vr((k<<3)|0)); p.extend(vr(1 if v else 0))
        elif isinstance(v,int): p.extend(vr((k<<3)|0)); p.extend(vr(v))
        elif isinstance(v,str):
            d=v.encode(); p.extend(vr((k<<3)|2)); p.extend(vr(len(d))); p.extend(d)
    pl = 16 - (len(p)%16)
    enc = AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(p + bytes([pl]*pl))
    return " ".join(f"{b:02X}" for b in enc)

async def send_bio(hex_data, jwt):
    H = {"User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
         "Accept":"*/*","Accept-Encoding":"deflate, gzip","X-GA-SV":str(int(time.time())),
         "Authorization":f"Bearer {jwt}","X-GA":"v1 1","ReleaseVersion":"OB55",
         "Content-Type":"application/x-www-form-urlencoded","X-Unity-Version":"2018.4.12f1"}
    try:
        async with aiohttp.ClientSession() as s:
            async with s.post("https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo",
                              headers=H, data=bytes.fromhex(hex_data.replace(" ","")),
                              timeout=aiohttp.ClientTimeout(total=10), ssl=False) as r:
                return r.status, (await r.text())[:100]
    except Exception as e:
        return 500, str(e)[:100]

# ==========================================
# 6. MAIN PIPELINE (1 Account)
# ==========================================
async def create_one_account(region="BD", bio=""):
    region_up = region.upper()
    lang = REGION_LANG.get(region_up, "en")
    gop = FALLBACK_GOP_URL
    appv = FALLBACK_APP_VERSION

    password = make_password()
    uid = await register_account(password, gop, appv)
    if not uid: return {"error": "Registration failed"}

    tok = await grant_token(uid, password, gop, appv)
    if not tok: return {"error": "Token grant failed"}
    oid, at = tok["open_id"], tok["access_token"]

    name = make_name()
    mr = await major_register(at, oid, name, FALLBACK_LOGIN_URL, lang)
    if not mr: return {"error": "Major Register failed"}

    sync_ts, sync_time = get_server_time()
    lp = PyL(at, oid, sync_time, region_up)
    ml = await asyncio.to_thread(_major_login_sync, lp, sync_ts)
    parsed = ExtractMajorLogin(ml)
    if not parsed: return {"error": "Major Login failed"}

    jwt = parsed["jwt"]
    surl = parsed.get("url")

    if not surl:
        st = await choose_region(region_up, jwt, FALLBACK_LOGIN_URL, sync_ts)
        if st != 200: return {"error": "Choose Region failed"}
        await asyncio.sleep(1)
        ml2 = await asyncio.to_thread(_major_login_sync, lp, sync_ts)
        parsed = ExtractMajorLogin(ml2)
        if not parsed or not parsed.get("url"): return {"error": "Login Retry failed"}
        jwt = parsed["jwt"]; surl = parsed["url"]

    # in-game verify
    ld = await get_login_data(lp, jwt, surl, sync_ts)
    level = 1; acc_id = parsed.get("account_id")
    if ld:
        level = ld.get(6, 1)
        acc_id = acc_id or ld.get(1) or ld.get(5)

    # bio
    bio_status = None
    if bio:
        hex_enc = encrypt_bio(bio[:179])
        bio_status, _ = await send_bio(hex_enc, jwt)

    return {
        "uid": int(uid),
        "password": password,
        "name": name,
        "account_id": str(acc_id) if acc_id else "N/A",
        "region": region_up,
        "level": level,
        "jwt": jwt,
        "bio_status": bio_status,
        "created_at": str(datetime.now())
    }

# ==========================================
# 7. FASTAPI ENDPOINT
# ==========================================
@app.get("/")
def read_root():
    return {"status": "Garena API is running perfectly!"}

@app.get("/bio")
async def generate_bio(
    bio: str = Query("FOYSAL VAI OP", max_length=179),
    amount: int = Query(1, ge=1, le=5),  # এখানে max 5 করা হয়েছে
    region: str = Query("BD"),
    key: str = Query("")
):
    API_SECRET = os.environ.get("API_SECRET", "foysal_vai")
    if key != API_SECRET:
        return JSONResponse(status_code=401, content={"error": "Invalid Key"})
    
    start_time = time.time()
    accounts = []
    failed = 0

    for _ in range(amount):
        try:
            acc = await create_one_account(region=region, bio=bio)
            if acc and "error" not in acc:
                accounts.append(acc)
            else:
                failed += 1
        except Exception as e:
            failed += 1

    return {
        "ok": True,
        "requested": amount,
        "generated": len(accounts),
        "failed": failed,
        "accounts": accounts,
        "elapsed": round(time.time() - start_time, 2)
    }
