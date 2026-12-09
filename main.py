"""
Azam Relay + Konde Relay
- /dizzertv/{channel}  → fetch stream from dizzertv (Azam channels)
- /konde/{channelId}   → fetch stream from Konde API (auto-refresh, in-memory cache)
- /konde/channels      → list all cached Konde channels
"""
import asyncio
import base64
import json
import logging
import os
import re
import time
from typing import Any, Dict, Optional

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("relay")

app = FastAPI(title="Azam + Konde Relay")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Azam / dizzertv config ────────────────────────────────────────────────────

CHANNELS = {
    "azamspo1": "https://proxy.dizzertv.live/aa.php?ch=azamspo1",
    "azamspo2": "https://proxy.dizzertv.live/aa.php?ch=azamspo2",
    "azamspo3": "https://proxy.dizzertv.live/aa.php?ch=azamspo3",
    "azamspo4": "https://proxy.dizzertv.live/aa.php?ch=azamspo4",
    "azamspo5": "https://proxy.dizzertv.live/aa.php?ch=azamspo5",
    "azamtwo":  "https://proxy.dizzertv.live/aa.php?ch=azamspo2",
    "azamzetu": "https://proxy.dizzertv.live/aa.php?ch=azamzetu",
    "azamone":  "https://proxy.dizzertv.live/aa.php?ch=azamone",
}

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Linux; Android 11; Pixel 5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/90.0.4430.91 Mobile Safari/537.36",
    "X-Package-Name": "com.dizzer.tv",
    "X-Requested-With": "com.dizzer.tv",
    "Referer": "https://dizzertv.live/",
    "Origin": "https://dizzertv.live/",
}


def parse(html: str) -> Optional[dict]:
    m = re.search(r'"streamUrl"\s*:\s*"([^"]+)"', html)
    if m:
        stream_url = m.group(1)
        ck = re.search(r'"clearKey"\s*:\s*"([^"]+)"', html)
        return {"streamUrl": stream_url, "clearKey": ck.group(1) if ck else None}

    m = re.search(r'const\s+data\s*=\s*(\{.*?\});', html, re.DOTALL)
    if m:
        try:
            data = json.loads(m.group(1))
            if data.get("streamUrl"):
                return {"streamUrl": data["streamUrl"], "clearKey": data.get("clearKey")}
        except Exception:
            pass

    m = re.search(r'https?://[^\s"\'<>]+\.mpd[^\s"\'<>]*', html)
    if m:
        return {"streamUrl": m.group(0), "clearKey": None}

    return None


# ── Konde config & crypto ─────────────────────────────────────────────────────

KONDE_BASE        = "https://cdn.apisfast.top/api/"
KONDE_UA          = "KondeTV/2 okhttp/4.12.0"
KONDE_PASSCODE    = os.environ.get("KONDE_PASSCODE", "481894")
KONDE_SESSION_TOKEN = os.environ.get("KONDE_SESSION_TOKEN", "")
KONDE_DEVICE_ID   = os.environ.get("KONDE_DEVICE_ID", "")

# In-memory Konde state
# { channelId: { "streamUrl": str, "clearKey": str|None, "expiresAt": float, "name": str } }
konde_cache: Dict[int, dict] = {}
konde_session = {"token": KONDE_SESSION_TOKEN, "device_id": KONDE_DEVICE_ID}
konde_aes: Optional[bytes] = None
konde_kid: Optional[str] = None

KONDE_REFRESH_BEFORE_S = 4 * 3600  # refresh 4h before expiry
KONDE_DEFAULT_TTL_S    = 20 * 3600


def _aes_decrypt(envelope: dict, aes_key: bytes) -> Any:
    combined  = base64.b64decode(envelope["e"])
    iv        = base64.b64decode(envelope["i"])
    return json.loads(AESGCM(aes_key).decrypt(iv, combined, None))


def _parse_cdn_expiry(url: str) -> Optional[float]:
    m = re.search(r'%2C(\d{10})', url)
    if m:
        try:
            return float(m.group(1)) - 300
        except Exception:
            pass
    return None


def _konde_base_headers() -> dict:
    return {
        "Accept":          "application/json",
        "User-Agent":      KONDE_UA,
        "X-Session-Token": konde_session["token"],
        "X-Device-Id":     konde_session["device_id"],
    }


def _konde_crypto_headers() -> dict:
    return {"X-Encrypted": "1", "X-Key-Id": konde_kid or ""}


def _decode_konde(body: Any) -> Any:
    if isinstance(body, dict) and "e" in body and "i" in body and konde_aes:
        return _aes_decrypt(body, konde_aes)
    return body


async def _konde_handshake(client: httpx.AsyncClient) -> None:
    global konde_aes, konde_kid
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_der = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    resp = await client.post(
        f"{KONDE_BASE}v1/crypto/handshake",
        content=json.dumps({"public_key": base64.b64encode(pub_der).decode(), "device_id": konde_session["device_id"]}),
        headers={**_konde_base_headers(), "Content-Type": "application/json; charset=utf-8"},
    )
    body = resp.json()
    if not body.get("success"):
        raise RuntimeError(f"Konde handshake failed: {body}")
    data    = body["data"]
    enc_aes = base64.b64decode(data["encrypted_aes_key"])
    aes_key = priv.decrypt(
        enc_aes,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
    )
    konde_kid = data["key_id"]
    konde_aes = aes_key


async def _konde_renew(client: httpx.AsyncClient) -> bool:
    global konde_session
    logger.info("🔑 Konde session expired — renewing...")
    await _konde_handshake(client)
    iv      = os.urandom(12)
    body    = {"passcode": KONDE_PASSCODE, "device_id": konde_session["device_id"],
               "fcm_token": "", "app_version_code": 2}
    plain   = json.dumps(body).encode()
    comb    = AESGCM(konde_aes).encrypt(iv, plain, None)
    enc_body = {"e": base64.b64encode(comb).decode(), "i": base64.b64encode(iv).decode(), "k": konde_kid}
    resp = await client.post(
        f"{KONDE_BASE}v1/passcode/verify",
        content=json.dumps(enc_body),
        headers={**_konde_base_headers(), **_konde_crypto_headers(), "Content-Type": "application/json; charset=utf-8"},
    )
    data = _decode_konde(resp.json())
    new_token = (data.get("data") or {}).get("session_token")
    if not new_token:
        logger.error(f"Konde renew failed: {data}")
        return False
    konde_session["token"] = new_token
    logger.info("✅ Konde session renewed")
    return True


async def _konde_get(client: httpx.AsyncClient, path: str, retry: bool = True) -> Any:
    resp = await client.get(
        f"{KONDE_BASE}{path}",
        headers={**_konde_base_headers(), **_konde_crypto_headers()},
    )
    if resp.status_code == 401 and retry:
        if await _konde_renew(client):
            return await _konde_get(client, path, retry=False)
        raise RuntimeError("Konde session renewal failed")
    return _decode_konde(resp.json())


async def _konde_fetch_channel(client: httpx.AsyncClient, channel_id: int) -> Optional[dict]:
    resp    = await _konde_get(client, f"v1/channels/{channel_id}/sources")
    sources = (resp.get("data") or {}).get("sources") or []
    if not sources:
        return None
    src     = sources[0]
    url     = src.get("url", "")
    exp     = _parse_cdn_expiry(url) or (time.time() + KONDE_DEFAULT_TTL_S)
    return {
        "streamUrl": url,
        "clearKey":  src.get("clearkey_token"),
        "drmType":   src.get("drm_type", "clearkey"),
        "expiresAt": exp,
    }


async def _konde_ensure_session(client: httpx.AsyncClient) -> None:
    global konde_aes, konde_kid
    if not konde_aes:
        await _konde_handshake(client)


async def konde_refresh_all() -> None:
    if not konde_session["token"] or not konde_session["device_id"]:
        logger.warning("Konde: no session credentials — set KONDE_SESSION_TOKEN + KONDE_DEVICE_ID")
        return

    logger.info("🔄 Konde: refreshing stale channels...")
    now = time.time()
    stale = [cid for cid, v in konde_cache.items()
             if v.get("expiresAt", 0) - now < KONDE_REFRESH_BEFORE_S]

    if not stale:
        return

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(15.0, connect=8.0)) as client:
            await _konde_ensure_session(client)
            for cid in stale:
                try:
                    result = await _konde_fetch_channel(client, cid)
                    if result:
                        konde_cache[cid] = {**konde_cache.get(cid, {}), **result}
                        logger.info(f"  ✅ Konde ch{cid} refreshed")
                    await asyncio.sleep(0.1)
                except Exception as e:
                    logger.error(f"  ❌ Konde ch{cid} refresh error: {e}")
    except Exception as e:
        logger.error(f"Konde refresh fatal: {e}")


async def konde_refresh_loop() -> None:
    while True:
        await konde_refresh_all()
        await asyncio.sleep(600)  # check every 10 minutes


@app.on_event("startup")
async def startup():
    asyncio.create_task(konde_refresh_loop())


# ── Azam / dizzertv routes ────────────────────────────────────────────────────

@app.get("/")
async def root():
    return {"status": "ok", "channels": list(CHANNELS.keys())}


@app.get("/dizzertv/{channel}")
async def dizzertv(channel: str):
    if channel not in CHANNELS:
        raise HTTPException(404, f"Unknown channel: {channel}")
    url = CHANNELS[channel]
    async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
        resp = await client.get(url, headers=HEADERS)
    if resp.status_code != 200:
        raise HTTPException(502, f"Upstream returned {resp.status_code}")
    try:
        data = resp.json()
        if data.get("streamUrl"):
            return {"channel": channel, "streamUrl": data["streamUrl"], "clearKey": data.get("clearKey")}
    except Exception:
        pass
    parsed = parse(resp.text)
    if not parsed:
        raise HTTPException(502, "No stream found in response")
    return {"channel": channel, **parsed}


# ── Konde routes ──────────────────────────────────────────────────────────────

@app.get("/konde/channels")
async def konde_channels():
    return {
        "channels": [
            {"channelId": cid, "name": v.get("name", ""), "ok": bool(v.get("streamUrl")),
             "expiresIn_h": round((v.get("expiresAt", 0) - time.time()) / 3600, 1)}
            for cid, v in sorted(konde_cache.items())
        ],
        "total": len(konde_cache),
    }


@app.get("/konde/{channel_id}")
async def konde_channel(channel_id: int):
    cached = konde_cache.get(channel_id)
    now    = time.time()

    # Return cached if still fresh (more than 4h before expiry)
    if cached and cached.get("streamUrl") and cached.get("expiresAt", 0) - now > KONDE_REFRESH_BEFORE_S:
        return {
            "channelId": channel_id,
            "streamUrl": cached["streamUrl"],
            "clearKey":  cached.get("clearKey"),
            "drmType":   cached.get("drmType", "clearkey"),
            "name":      cached.get("name", ""),
            "cached":    True,
        }

    # On-demand fetch
    if not konde_session["token"] or not konde_session["device_id"]:
        raise HTTPException(503, "Konde credentials not configured")

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(12.0, connect=6.0)) as client:
            await _konde_ensure_session(client)
            result = await _konde_fetch_channel(client, channel_id)
    except Exception as e:
        logger.error(f"Konde on-demand ch{channel_id}: {e}")
        # Return stale cache if available
        if cached and cached.get("streamUrl"):
            logger.warning(f"Returning stale cache for ch{channel_id}")
            return {"channelId": channel_id, **cached, "cached": True, "stale": True}
        raise HTTPException(503, f"Konde ch{channel_id} unavailable: {e}")

    if not result:
        if cached and cached.get("streamUrl"):
            return {"channelId": channel_id, **cached, "cached": True, "stale": True}
        raise HTTPException(404, f"No sources for Konde channel {channel_id}")

    # Update cache
    konde_cache[channel_id] = {**(cached or {}), **result}
    logger.info(f"✅ Konde ch{channel_id} fetched on-demand")

    return {
        "channelId": channel_id,
        "streamUrl": result["streamUrl"],
        "clearKey":  result.get("clearKey"),
        "drmType":   result.get("drmType", "clearkey"),
        "name":      (cached or {}).get("name", ""),
        "cached":    False,
    }


@app.get("/health")
async def health():
    return {"status": "ok", "konde_channels_cached": len(konde_cache)}


# ── NUR v5 fetch proxy ────────────────────────────────────────────────────────

NUR_FETCH_ALLOWED_HOSTS = {"nur.mpilalivetv.com", "mpilalivetv.com"}

@app.get("/nur-fetch")
async def nur_fetch(url: str):
    """
    Fetch a NUR/mpilalivetv page from Railway IPs (not blocked by NUR v5).
    Used by VPS backends whose IPs are blocked.
    Only fetches from allowed NUR domains.
    """
    from urllib.parse import urlparse as _up
    parsed = _up(url)
    host = parsed.netloc.lower().lstrip("www.")
    if host not in NUR_FETCH_ALLOWED_HOSTS:
        raise HTTPException(403, f"Host not allowed: {parsed.netloc}")

    headers = {
        "User-Agent": "Mozilla/5.0 (Linux; Android 11; Pixel 5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/90.0.4430.91 Mobile Safari/537.36",
        "Referer": "https://www.mpilalivetv.com/",
        "Origin": "https://www.mpilalivetv.com",
        "X-Package-Name": "com.nurhd.tv",
        "X-Requested-With": "com.nurhd.tv",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
    async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
        resp = await client.get(url, headers=headers)
    if resp.status_code != 200:
        raise HTTPException(resp.status_code, f"Upstream returned {resp.status_code}")
    return {"html": resp.text, "final_url": str(resp.url)}
