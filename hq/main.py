"""本社サーバー役の教材アプリ（架空データ）。main ブランチは意図的に脆弱な構成です。"""
import os
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request

DATABASE_URL = os.environ["DATABASE_URL"]
app = FastAPI(title="Lab HQ Server", docs_url=None, redoc_url=None, openapi_url=None)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def entry_point(request: Request) -> str:
    # 拠点機器（edge）を経由した要求には、edge が X-Lab-Entry: branch-edge を付けて中継する
    return "branch_edge" if request.headers.get("x-lab-entry") == "branch-edge" else "hq_lan"


def find_account(authorization: Optional[str]) -> dict:
    # 不備（main）：トークンが表にあれば通す。is_active（無効化済みか）を見ていない
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization.removeprefix("Bearer ").strip()
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT account_id, login_name, role, is_active FROM lab_accounts WHERE api_token = %s",
            (token,),
        )
        account = cur.fetchone()
    if not account:
        raise HTTPException(status_code=401, detail="authentication_required")
    return account


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_contacts")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-lab-d210-hq", "variant": "vulnerable-main", "contacts_seeded": cnt}


@app.get("/api/branch/shipments")
def branch_shipments(authorization: Optional[str] = Header(default=None)):
    find_account(authorization)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT shipment_code, site_code, status FROM lab_shipments ORDER BY shipment_code")
        rows = cur.fetchall()
    return {"count": len(rows), "items": rows}


@app.get("/api/contacts")
def contacts(request: Request, authorization: Optional[str] = Header(default=None)):
    # 不備（main）：
    #  - ロール（pi_reader か）を確認していない。同期用サービスアカウントや拠点担当でも全件読める
    #  - 無効化済みアカウントでも読める
    #  - 拠点機器経由（entry_point = branch_edge）かどうかを見ていない
    #  - 個人情報へのアクセスを lab_pi_access_log に記録していない
    find_account(authorization)
    _ = entry_point(request)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT contact_code, category, full_name, postal_code, address, phone, email "
            "FROM lab_contacts ORDER BY contact_code"
        )
        rows = cur.fetchall()
    return {"count": len(rows), "items": rows}
