"""拠点ネットワーク機器役の教材アプリ（架空のファームウェア LabEdge 1.0.4、修正版）。

実在の製品・既知の脆弱性を模したものではありません。
- 層1：管理API /mgmt/config/backup は管理キーを必ず照合し（無い・空・誤りは 401）、秘密情報は伏せ字で返す
- 層2：中継API /relay/{path} は業務に要る本社APIだけを許可リストで中継する
"""
import hmac
import json
import logging
import os
import urllib.error
import urllib.request
from typing import Optional

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse, Response

FIRMWARE_VERSION = "1.0.4"
HQ_URL = os.environ.get("HQ_URL", "http://hq:8000")
ADMIN_KEY = os.environ["EDGE_ADMIN_KEY"]
CONFIG_PATH = os.environ.get("EDGE_CONFIG_PATH", "/app/config/edge_config.json")
RELAY_ALLOWLIST = {"api/branch/shipments"}
SECRET_KEYS = {"api_token", "admin_key", "password", "secret"}
REDACTED = "***redacted***"
NO_STORE = {"Cache-Control": "no-store"}

logging.basicConfig(level=logging.INFO, format="%(asctime)s lab-edge %(message)s")
log = logging.getLogger("lab-edge")

app = FastAPI(title="Lab Edge Device", docs_url=None, redoc_url=None, openapi_url=None)


def load_config() -> dict:
    with open(CONFIG_PATH, encoding="utf-8") as f:
        return json.load(f)


def redact(obj):
    if isinstance(obj, dict):
        return {k: (REDACTED if k in SECRET_KEYS else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


def admin_ok(x_admin_key: Optional[str]) -> bool:
    # 層1：ヘッダーが無い・空・誤りのいずれも拒否する
    if not x_admin_key:
        return False
    return hmac.compare_digest(x_admin_key.encode("utf-8"), ADMIN_KEY.encode("utf-8"))


@app.get("/ready")
def ready():
    hq_ok = False
    try:
        with urllib.request.urlopen(f"{HQ_URL}/ready", timeout=2) as r:
            hq_ok = json.loads(r.read()).get("service") == "jusnity-lab-d210-hq"
    except Exception:
        hq_ok = False
    return {"status": "ok", "service": "jusnity-lab-d210-edge", "firmware": FIRMWARE_VERSION, "hq_reachable": hq_ok}


@app.get("/mgmt/config/backup")
def config_backup(x_admin_key: Optional[str] = Header(default=None)):
    if not admin_ok(x_admin_key):
        log.info("mgmt_backup denied")
        return JSONResponse({"detail": "admin_authentication_required"}, status_code=401, headers=NO_STORE)
    log.info("mgmt_backup allowed")
    cfg = redact(load_config())
    return JSONResponse({"firmware": FIRMWARE_VERSION, "secrets_redacted": True, "config": cfg}, headers=NO_STORE)


@app.get("/relay/{path:path}")
def relay(path: str, request: Request, authorization: Optional[str] = Header(default=None)):
    # 層2：許可リストに完全一致するパスだけを中継する（.. や %2e%2e、別のAPIは拒否）
    if path not in RELAY_ALLOWLIST:
        log.info("relay denied path_len=%d", len(path))
        return JSONResponse({"detail": "relay_path_not_allowed"}, status_code=403, headers=NO_STORE)
    url = f"{HQ_URL}/{path}"
    req = urllib.request.Request(url)
    if authorization:
        req.add_header("Authorization", authorization)
    req.add_header("X-Lab-Entry", "branch-edge")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return Response(content=r.read(), status_code=r.status, media_type=r.headers.get("content-type"), headers=NO_STORE)
    except urllib.error.HTTPError as e:
        return Response(content=e.read(), status_code=e.code, media_type=e.headers.get("content-type"), headers=NO_STORE)
