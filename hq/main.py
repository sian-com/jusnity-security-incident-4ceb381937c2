"""本社サーバー役の教材アプリ（架空データ）。solution ブランチは多層修正済みの構成です。"""
import os
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

DATABASE_URL = os.environ["DATABASE_URL"]
app = FastAPI(title="Lab HQ Server", docs_url=None, redoc_url=None, openapi_url=None)

PI_READER_ROLE = "pi_reader"
SHIPMENT_ROLES = {"branch_user", "site_sync", "pi_reader"}
NO_STORE = {"Cache-Control": "no-store"}


class Denied(Exception):
    def __init__(self, status: int, detail: str, decision: str, account_id: Optional[int] = None):
        self.status = status
        self.detail = detail
        self.decision = decision
        self.account_id = account_id


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def entry_point(request: Request) -> str:
    # 拠点機器（edge）を経由した要求には、edge が X-Lab-Entry: branch-edge を付けて中継する
    return "branch_edge" if (request.headers.get("x-lab-entry") or "").strip().lower() == "branch-edge" else "hq_lan"


def authenticate(authorization: Optional[str]) -> dict:
    """層3：トークンの存在だけでなく、無効化（is_active）を必ず確認する。"""
    if not authorization or not authorization.startswith("Bearer "):
        raise Denied(401, "authentication_required", "denied_unauthenticated")
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        raise Denied(401, "authentication_required", "denied_unauthenticated")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT account_id, role, is_active FROM lab_accounts WHERE api_token = %s", (token,))
        account = cur.fetchone()
    if not account:
        raise Denied(401, "authentication_required", "denied_unauthenticated")
    if account["is_active"] is not True:
        # 無効化済みアカウントは、未認証と同じ応答で拒否する（記録には無効化済みであることを残す）
        raise Denied(401, "authentication_required", "denied_inactive", account["account_id"])
    return account


def write_pi_audit(account_id: Optional[int], endpoint: str, entry: str, decision: str, record_count: int) -> None:
    """層4：個人情報アクセスの記録。個人情報本文・トークンは書かない。書けなければ例外で止める（fail closed）。"""
    with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
        conn.execute(
            "INSERT INTO lab_pi_access_log (account_id, endpoint, entry_point, decision, record_count) "
            "VALUES (%s, %s, %s, %s, %s)",
            (account_id, endpoint, entry, decision, record_count),
        )


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_contacts")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-lab-d210-hq", "variant": "hardened-solution", "contacts_seeded": cnt}


@app.get("/api/branch/shipments")
def branch_shipments(authorization: Optional[str] = Header(default=None)):
    try:
        account = authenticate(authorization)
        if account["role"] not in SHIPMENT_ROLES:
            raise Denied(403, "forbidden", "denied_forbidden", account["account_id"])
    except Denied as d:
        return JSONResponse({"detail": d.detail}, status_code=d.status, headers=NO_STORE)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT shipment_code, site_code, status FROM lab_shipments ORDER BY shipment_code")
        rows = cur.fetchall()
    return JSONResponse({"count": len(rows), "items": rows}, headers=NO_STORE)


@app.get("/api/contacts")
def contacts(request: Request, authorization: Optional[str] = Header(default=None)):
    entry = entry_point(request)
    try:
        account = authenticate(authorization)
        # 層3：個人情報は pi_reader ロールだけ
        if account["role"] != PI_READER_ROLE:
            raise Denied(403, "forbidden", "denied_forbidden", account["account_id"])
        # 層2（本社側の多重防御）：拠点機器経由の個人情報要求は、正規の職員トークンでも拒否する
        if entry != "hq_lan":
            raise Denied(403, "forbidden", "denied_forbidden", account["account_id"])
    except Denied as d:
        write_pi_audit(d.account_id, "api_contacts", entry, d.decision, 0)
        return JSONResponse({"detail": d.detail}, status_code=d.status, headers=NO_STORE)

    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT contact_code, category, full_name, postal_code, address, phone, email "
            "FROM lab_contacts ORDER BY contact_code"
        )
        rows = cur.fetchall()
    write_pi_audit(account["account_id"], "api_contacts", entry, "allowed", len(rows))
    return JSONResponse({"count": len(rows), "items": rows}, headers=NO_STORE)
