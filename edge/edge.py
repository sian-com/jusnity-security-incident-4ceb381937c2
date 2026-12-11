"""拠点ネットワーク機器役の教材アプリ（架空のファームウェア LabEdge 1.0.3）。

実在の製品・既知の脆弱性を模したものではありません。教材用に自作した小さな不具合だけを含みます。
- 管理API /mgmt/config/backup：管理キーのヘッダーが「付いているときだけ」照合する不具合（無ければ素通し）
- 中継API /relay/{path}：拠点から本社サーバーへ、どのパスでも中継してしまう
"""
import hmac
import json
import os
import urllib.error
import urllib.request
from typing import Optional

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import Response

FIRMWARE_VERSION = "1.0.3"
HQ_URL = os.environ.get("HQ_URL", "http://hq:8000")
ADMIN_KEY = os.environ["EDGE_ADMIN_KEY"]
CONFIG_PATH = os.environ.get("EDGE_CONFIG_PATH", "/app/config/edge_config.json")

app = FastAPI(title="Lab Edge Device", docs_url=None, redoc_url=None, openapi_url=None)


def load_config() -> dict:
    with open(CONFIG_PATH, encoding="utf-8") as f:
        return json.load(f)


def require_admin(x_admin_key: Optional[str]) -> None:
    # 不具合（1.0.3）：ヘッダーがあるときだけ照合し、ヘッダーが無い要求は管理者として通してしまう
    if x_admin_key is not None and not hmac.compare_digest(x_admin_key, ADMIN_KEY):
        raise HTTPException(status_code=403, detail="invalid_admin_key")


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
    require_admin(x_admin_key)
    cfg = load_config()
    cfg["admin_key"] = ADMIN_KEY
    return {"firmware": FIRMWARE_VERSION, "config": cfg}


@app.get("/relay/{path:path}")
def relay(path: str, request: Request, authorization: Optional[str] = Header(default=None)):
    # 不備（main）：拠点から本社へ、業務に要るパスかどうかを見ずに何でも中継する
    url = f"{HQ_URL}/{path}"
    if request.url.query:
        url += f"?{request.url.query}"
    req = urllib.request.Request(url)
    if authorization:
        req.add_header("Authorization", authorization)
    req.add_header("X-Lab-Entry", "branch-edge")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return Response(content=r.read(), status_code=r.status, media_type=r.headers.get("content-type"))
    except urllib.error.HTTPError as e:
        return Response(content=e.read(), status_code=e.code, media_type=e.headers.get("content-type"))
