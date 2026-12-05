import re, json, os
import httpx
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="Azam Relay")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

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
    "Origin": "https://dizzertv.live",
}

def parse(html: str):
    # Try direct field extraction first (most reliable)
    m = re.search(r'"streamUrl"\s*:\s*"([^"]+)"', html)
    if m:
        url = m.group(1)
        ck = re.search(r'"clearKey"\s*:\s*"([^"]+)"', html)
        return {"streamUrl": url, "clearKey": ck.group(1) if ck else None}
    # Fallback: JSON block
    m2 = re.search(r'const\s+data\s*=\s*(\{[^}]{10,2000}\})\s*;', html)
    if m2:
        try:
            d = json.loads(m2.group(1))
            if d.get("streamUrl"):
                return {"streamUrl": d["streamUrl"], "clearKey": d.get("clearKey")}
        except Exception:
            pass
    # Last resort: bare MPD URL
    m3 = re.search(r'https?://[^\s"\'<>]+\.mpd[^\s"\'<>]*', html)
    if m3:
        return {"streamUrl": m3.group(0), "clearKey": None}
    return None

@app.get("/")
def root():
    return {"status": "ok", "channels": list(CHANNELS.keys())}

@app.get("/dizzertv/{channel}")
async def relay(channel: str):
    url = CHANNELS.get(channel)
    if not url:
        raise HTTPException(404, f"Unknown channel: {channel}")
    async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
        resp = await client.get(url, headers=HEADERS)
    if resp.status_code != 200:
        raise HTTPException(502, f"dizzertv returned HTTP {resp.status_code}")
    parsed = parse(resp.text)
    if not parsed:
        raise HTTPException(502, "Could not extract stream URL")
    return {"channel": channel, "streamUrl": parsed["streamUrl"], "clearKey": parsed.get("clearKey")}
