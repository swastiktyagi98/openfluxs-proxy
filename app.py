"""
Personal openfluxs proxy API — POST /generate

Wraps https://www.openfluxs.com/api/v1/t2i/generate behind a single private
endpoint, routed through a Tor SOCKS proxy running inside this same
container. On a rate-limit / guest-quota response it rotates the Tor exit
circuit and retries, same logic as the local `openfluxs` CLI skill.

Protected by a shared API key (X-API-Key header) so the deployed URL isn't an
open public resource — for personal use only, don't share the key.
"""
import os
import re
import json
import time
import subprocess
import requests
from flask import Flask, request, jsonify, Response

API_URL = "https://www.openfluxs.com/api/v1/t2i/generate"
I2I_URL = "https://www.openfluxs.com/api/v1/i2i/generate"
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36")
SOCKS = "socks5h://127.0.0.1:9050"
API_KEY = os.environ.get("APP_API_KEY", "")
OPENFLUXS_TOKEN = os.environ.get("OPENFLUXS_TOKEN", "")  # your own account's Bearer JWT, expires ~24h after issue
MAX_ROTATIONS = 4

app = Flask(__name__)
_tor_proc = None


def _socks_session():
    s = requests.Session()
    s.proxies = {"http": SOCKS, "https": SOCKS}
    return s


def tor_ip():
    try:
        r = _socks_session().get("https://check.torproject.org/api/ip", timeout=10)
        d = r.json()
        return d.get("IP") if d.get("IsTor") else None
    except Exception:
        return None


def start_tor():
    global _tor_proc
    if _tor_proc and _tor_proc.poll() is None:
        _tor_proc.terminate()
        _tor_proc.wait(timeout=10)
    _tor_proc = subprocess.Popen(
        ["tor", "--SocksPort", "9050", "--DataDirectory", "/tmp/tor-data"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    for _ in range(30):
        time.sleep(1)
        if tor_ip():
            return
    raise RuntimeError("tor did not bootstrap in time")


def rotate_tor():
    before = tor_ip()
    start_tor()
    after = tor_ip()
    app.logger.info(f"[tor] rotated {before} -> {after}")


def require_key():
    if not API_KEY:
        return None  # no key configured, auth disabled (not recommended)
    if request.headers.get("X-API-Key") != API_KEY:
        return jsonify({"error": "missing or wrong X-API-Key header"}), 401
    return None


@app.get("/health")
def health():
    return jsonify({"ok": True, "tor_ip": tor_ip()})


@app.post("/generate")
def generate():
    auth = require_key()
    if auth:
        return auth

    body = request.get_json(force=True, silent=True) or {}
    prompt = body.get("prompt")
    width = int(body.get("width", 768))
    height = int(body.get("height", 1344))
    return_image = bool(body.get("return_image", False))

    if not prompt:
        return jsonify({"error": "missing 'prompt'"}), 400

    rotations = 0
    while True:
        try:
            r = _socks_session().post(
                API_URL,
                headers={
                    "content-type": "application/json",
                    "origin": "https://www.openfluxs.com",
                    "referer": "https://www.openfluxs.com/t2i/",
                    "user-agent": UA,
                },
                data=json.dumps({"prompt": prompt, "model": "agnes-image-2.1-flash",
                                 "width": width, "height": height}),
                timeout=60,
            )
            resp = r.json()
        except Exception as e:
            return jsonify({"error": f"request failed: {e}"}), 502

        code = resp.get("code")
        msg = resp.get("message", "")

        if code == 0:
            image_url = resp["data"]["image_url"]
            if not return_image:
                return jsonify(resp)
            img = _socks_session().get(
                image_url, headers={"referer": "https://www.openfluxs.com/", "user-agent": UA}, timeout=90
            )
            return Response(img.content, mimetype="image/png")

        if "restricted content" in msg.lower():
            if re.search(r"\b(boy|girl|child|children|kid|toddler|infant|baby|minor)s?\b", prompt, re.I):
                return jsonify({"error": msg,
                                "note": "blocked — prompt names a minor; this is a blanket safety "
                                        "block, not retried with a reworded prompt"}), 400
            return jsonify({"error": msg}), 400

        if "rate limit exceeded" in msg.lower() or "LIMIT_REACHED" in msg:
            rotations += 1
            if rotations > MAX_ROTATIONS:
                return jsonify({"error": msg, "note": f"still failing after {MAX_ROTATIONS} Tor rotations"}), 429
            rotate_tor()
            continue

        return jsonify({"error": resp}), 502


@app.post("/i2i/generate")
def i2i_generate():
    """Image-to-image. Account-based (not IP-quota'd like t2i), so this goes
    direct (no Tor) using your own account's Bearer token — sending a logged-in
    session through Tor exits can get it flagged as suspicious by anti-fraud
    systems. The token is set via the OPENFLUXS_TOKEN env var (never committed
    to the repo) and expires ~24h after it was issued; replace it when calls
    start failing with an auth error."""
    auth = require_key()
    if auth:
        return auth
    if not OPENFLUXS_TOKEN:
        return jsonify({"error": "OPENFLUXS_TOKEN is not set on the server"}), 500

    body = request.get_json(force=True, silent=True) or {}
    prompt = body.get("prompt")
    image_b64 = body.get("image")  # raw base64, no data: prefix
    width = int(body.get("width", 1024))
    height = int(body.get("height", 1024))
    return_image = bool(body.get("return_image", False))

    if not prompt or not image_b64:
        return jsonify({"error": "missing 'prompt' or 'image' (base64, no data: prefix)"}), 400

    try:
        r = requests.post(
            I2I_URL,
            headers={
                "accept": "*/*",
                "content-type": "application/json",
                "authorization": f"Bearer {OPENFLUXS_TOKEN}",
                "origin": "https://www.openfluxs.com",
                "referer": "https://www.openfluxs.com/i2i/",
                "user-agent": UA,
            },
            json={"prompt": prompt, "model": "agnes-image-2.1-flash",
                  "image": image_b64, "width": width, "height": height},
            timeout=90,
        )
        resp = r.json()
    except Exception as e:
        return jsonify({"error": f"request failed: {e}"}), 502

    if r.status_code == 401 or "token" in str(resp.get("message", "")).lower():
        return jsonify({"error": resp, "note": "OPENFLUXS_TOKEN has likely expired (~24h lifetime) — "
                                                "log in on openfluxs.com and set a fresh one"}), 401

    if r.status_code != 200:
        return jsonify({"error": resp}), r.status_code

    if not return_image:
        return jsonify(resp)

    image_url = resp.get("webp_url") or resp.get("image_url")
    if not image_url:
        return jsonify({"error": "no image_url in response", "raw": resp}), 502
    if not image_url.startswith("http"):
        image_url = "https://www.openfluxs.com/static" + (
            image_url if image_url.startswith("/") else "/" + image_url)
    img = requests.get(image_url, headers={"referer": "https://www.openfluxs.com/", "user-agent": UA}, timeout=90)
    return Response(img.content, mimetype="image/png")


if __name__ == "__main__":
    os.makedirs("/tmp/tor-data", exist_ok=True)
    start_tor()
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8080)))
