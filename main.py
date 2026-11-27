"""
Bookshop Kenya – FastAPI backend (PostgreSQL + SQLAlchemy + Paystack Kenya).
"""
import hashlib
import hmac
import logging
import math
import os
import re
import secrets
import sys
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, String, create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

load_dotenv()
logging.basicConfig(level=logging.INFO)
log = logging.getLogger("bookshop")

# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #
PAYSTACK_SECRET_KEY = os.getenv("PAYSTACK_SECRET_KEY", "")
PAYSTACK_PUBLIC_KEY = os.getenv("PAYSTACK_PUBLIC_KEY", "")
SESSION_SECRET = os.getenv("SESSION_SECRET") or PAYSTACK_SECRET_KEY or "dev-secret-change-me"
COOKIE_NAME = "bookshop_session"

VERCEL_URL = os.getenv("VERCEL_URL", "")
DEFAULT_CALLBACK_URL = f"https://{VERCEL_URL}/" if VERCEL_URL else "http://127.0.0"
FRONTEND_CALLBACK_URL = os.getenv("FRONTEND_CALLBACK_URL", DEFAULT_CALLBACK_URL)
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql+psycopg://" + DATABASE_URL[len("postgres://"):]
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = "postgresql+psycopg://" + DATABASE_URL[len("postgresql://"):]
if not DATABASE_URL and not os.getenv("VERCEL"):
    DATABASE_URL = "sqlite:///./bookshop.db"
PAYSTACK_BASE = "https://paystack.co"

MIN_DEPOSIT_KES = 50
CHANNELS = {
    "ALL": ["mobile_money", "card", "apple_pay"],
    "MOBILE_MONEY": ["mobile_money"],
    "CARD": ["card", "apple_pay"],
}
EST_FEE_RATE = {"ALL": 0.038, "MOBILE_MONEY": 0.015, "CARD": 0.038}

# --------------------------------------------------------------------------- #
# Database
# --------------------------------------------------------------------------- #
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {},
) if DATABASE_URL else None
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False) if engine else None
Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    balance_kes = Column(Float, nullable=False, default=0.0)


class Transaction(Base):
    __tablename__ = "transactions"
    id = Column(Integer, primary_key=True, index=True)
    reference = Column(String, unique=True, index=True, nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    tx_type = Column(String, nullable=False)  # DEPOSIT | TRANSFER_OUT | TRANSFER_IN | WITHDRAWAL
    amount_kes = Column(Float, nullable=False)
    fee_kes = Column(Float, nullable=False, default=0.0)
    status = Column(String, nullable=False, default="PENDING")  # PENDING | COMPLETED | FAILED | REVERSED
    note = Column(String, default="")
    created_at = Column(DateTime, default=utcnow, nullable=False)


def get_db():
    if SessionLocal is None:
        raise HTTPException(503, "Database is not configured. Set DATABASE_URL to a persistent PostgreSQL database.")
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    if engine is None or SessionLocal is None:
        raise RuntimeError("Cannot initialize the database without DATABASE_URL.")
    Base.metadata.create_all(bind=engine)


@asynccontextmanager
async def lifespan(app: FastAPI):
    if engine is None:
        log.error("DATABASE_URL is not set.")
    else:
        init_db()
    if not PAYSTACK_SECRET_KEY:
        log.warning("PAYSTACK_SECRET_KEY is not set.")
    yield


app = FastAPI(title="Bookshop Kenya API", version="1.0.0", lifespan=lifespan)

# --------------------------------------------------------------------------- #
# CORS
# --------------------------------------------------------------------------- #
def _origin(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""


allowed_origins = {
    "http://127.0.0.1:5500", "http://localhost:5500",
    "http://127.0.0.1:8000", "http://localhost:8000",
    "http://127.0.0.1:8001", "http://localhost:8001",
    _origin(FRONTEND_CALLBACK_URL),
}
allowed_origins |= {o.strip() for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip()}
allowed_origins.discard("")

app.add_middleware(
    CORSMiddleware,
    allow_origins=sorted(allowed_origins),
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

# --------------------------------------------------------------------------- #
# Auth & Password Helpers
# --------------------------------------------------------------------------- #
def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, expected = stored_hash.split("$", 1)
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return hmac.compare_digest(dk.hex(), expected)


def sign_session(user_id: int) -> str:
    payload = str(user_id)
    sig = hmac.new(SESSION_SECRET.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def read_session(token: str | None) -> int | None:
    if not token or "." not in token:
        return None
    payload, sig = token.rsplit(".", 1)
    expected = hmac.new(SESSION_SECRET.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    return int(payload) if payload.isdigit() else None


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    user_id = read_session(request.cookies.get(COOKIE_NAME))
    if not user_id:
        raise HTTPException(401, "Please log in or create an account first.")
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(401, "Session expired. Please log in again.")
    return user


def set_auth_cookie(response: Response, user_id: int) -> None:
    response.set_cookie(
        key=COOKIE_NAME,
        value=sign_session(user_id),
        httponly=True,
        secure=bool(os.getenv("VERCEL")),
        samesite="lax",
        max_age=60 * 60 * 24 * 14,
    )

# --------------------------------------------------------------------------- #
# Paystack & DB Helpers
# --------------------------------------------------------------------------- #
class PaystackError(Exception):
    def __init__(self, message: str, ambiguous: bool = False):
        super().__init__(message)
        self.ambiguous = ambiguous


def paystack(method: str, path: str, payload: Optional[dict] = None) -> dict:
    if not PAYSTACK_SECRET_KEY:
        raise HTTPException(500, "Server is missing PAYSTACK_SECRET_KEY.")
    try:
        r = requests.request(
            method, PAYSTACK_BASE + path, json=payload, timeout=30,
            headers={"Authorization": f"Bearer {PAYSTACK_SECRET_KEY}", "Content-Type": "application/json"},
        )
    except requests.RequestException as e:
        log.error("Paystack network error on %s: %s", path, e)
        raise PaystackError("Could not reach Paystack.", ambiguous=True)
    try:
        data = r.json()
    except ValueError:
        raise PaystackError(f"Unexpected response from Paystack (HTTP {r.status_code}).", ambiguous=True)
    if r.status_code >= 500:
        raise PaystackError(data.get("message") or "Paystack had a server error.", ambiguous=True)
    if not r.ok or not data.get("status"):
        raise PaystackError(data.get("message") or f"Paystack rejected the request (HTTP {r.status_code}).")
    return data["data"]


def new_ref(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def subunits(kes: float) -> int:
    return int(round(kes * 100))


def credit(db: Session, user_id: int, amount: float):
    db.query(User).filter(User.id == user_id).update(
        {User.balance_kes: User.balance_kes + amount}, synchronize_session=False)


def debit_if_enough(db: Session, user_id: int, amount: float) -> bool:
    rows = db.query(User).filter(User.id == user_id, User.balance_kes >= amount).update(
        {User.balance_kes: User.balance_kes - amount}, synchronize_session=False)
    return rows == 1


def serialize_user(u: User) -> dict:
    return {"id": u.id, "name": u.name, "email": u.email, "balance_kes": round(u.balance_kes, 2)}


def serialize_txs(db: Session, txs: list) -> list:
    sibling_refs = []
    for t in txs:
        if t.tx_type in ("TRANSFER_OUT", "TRANSFER_IN"):
            base = t.reference.rsplit("_", 1)[0]
            sibling_refs.append(base + ("_in" if t.tx_type == "TRANSFER_OUT" else "_out"))
    siblings = {}
    if sibling_refs:
        siblings = {s.reference: s.user_id for s in db.query(Transaction).filter(Transaction.reference.in_(sibling_refs))}
    out = []
    for t in txs:
        d = {
            "id": t.id,
            "reference": t.reference,
            "user_id": t.user_id,
            "tx_type": t.tx_type,
            "type": "TRANSFER" if t.tx_type.startswith("TRANSFER") else t.tx_type,
            "amount_kes": round(t.amount_kes, 2),
            "fee_kes": round(t.fee_kes, 2),
            "status": t.status,
            "note": t.note or "",
            "created_at": t.created_at.isoformat() + "Z",
        }
        if t.tx_type in ("TRANSFER_OUT", "TRANSFER_IN"):
            base = t.reference.rsplit("_", 1)[0]
            other = siblings.get(base + ("_in" if t.tx_type == "TRANSFER_OUT" else "_out"))
            d["sender_id"] = t.user_id if t.tx_type == "TRANSFER_OUT" else other
            d["recipient_id"] = other if t.tx_type == "TRANSFER_OUT" else t.user_id
        out.append(d)
    return out


# Schemas


class RegisterIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    email: str = Field(min_length=5, max_length=160)
    password: str = Field(min_length=6, max_length=128)


class LoginIn(BaseModel):
    email: str
    password: str


class DepositIn(BaseModel):
    amount_kes: float = Field(ge=MIN_DEPOSIT_KES)
    item_name: str = Field(min_length=1, max_length=120)
    payment_channel: Literal["ALL", "MOBILE_MONEY", "CARD"] = "ALL"
    pass_fee_to_payer: bool = False

    @field_validator("amount_kes")
    @classmethod
    def amount_must_be_finite(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("amount_kes must be a finite number")
        return value


class TransferIn(BaseModel):
    recipient_email: str
    amount_kes: float = Field(gt=0)
    note: str = Field(default="", max_length=80)

    @field_validator("amount_kes")
    @classmethod
    def amount_must_be_finite(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("amount_kes must be a finite number")
        return value


# 1. Auth & Current User


@app.post("/api/auth/register")
def register_user(body: RegisterIn, response: Response, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(422, "Enter a valid email address.")
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(400, "An account with this email already exists.")
    user = User(
        name=body.name.strip(),
        email=email,
        password_hash=hash_password(body.password),
        balance_kes=0.0,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    set_auth_cookie(response, user.id)
    return serialize_user(user)


@app.post("/api/auth/login")
def login_user(body: LoginIn, response: Response, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    user = db.query(User).filter(User.email == email).first()
    if not user or not verify_password(body.password, user.password_hash):
        raise HTTPException(401, "Incorrect email or password.")
    set_auth_cookie(response, user.id)
    return serialize_user(user)


@app.post("/api/auth/logout")
def logout_user(response: Response):
    response.delete_cookie(COOKIE_NAME)
    return {"status": "ok"}


@app.get("/api/me")
def get_me(user: User = Depends(get_current_user)):
    return serialize_user(user)


# 2. Transactions


@app.get("/api/transactions")
def list_transactions(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    txs = (
        db.query(Transaction)
        .filter(Transaction.user_id == user.id)
        .order_by(Transaction.created_at.desc(), Transaction.id.desc())
        .all()
    )
    return serialize_txs(db, txs)


# 3. Deposit (Paystack initialize)


@app.post("/api/deposit/initialize")
def initialize_deposit(body: DepositIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    amount = round(body.amount_kes, 2)
    charge = amount
    if body.pass_fee_to_payer:
        charge = round(amount / (1 - EST_FEE_RATE[body.payment_channel]), 2)
    reference = new_ref("dep")
    try:
        data = paystack("POST", "/transaction/initialize", {
            "email": user.email,
            "amount": subunits(charge),
            "currency": "KES",
            "reference": reference,
            "channels": CHANNELS[body.payment_channel],
            "callback_url": FRONTEND_CALLBACK_URL,
            "metadata": {
                "user_id": user.id,
                "item_name": body.item_name,
                "payment_channel": body.payment_channel,
                "fee_passed_to_payer": body.pass_fee_to_payer,
            },
        })
    except PaystackError as e:
        raise HTTPException(502, f"Paystack error: {e}")
    db.add(Transaction(
        reference=reference,
        user_id=user.id,
        tx_type="DEPOSIT",
        amount_kes=amount,
        fee_kes=0.0,
        status="PENDING",
        note=body.item_name,
    ))
    db.commit()
    return {"authorization_url": data["authorization_url"], "reference": reference}


# 4. Paystack webhook


def process_paystack_event(event: dict):
    kind, data = event.get("event"), event.get("data") or {}
    reference = data.get("reference")
    if not reference:
        return
    with SessionLocal() as db:
        if kind == "charge.success":
            if data.get("currency") != "KES":
                log.warning("Ignoring non-KES charge %s", reference)
                return
            tx = db.query(Transaction).filter(
                Transaction.reference == reference,
                Transaction.tx_type == "DEPOSIT",
            ).first()
            if not tx:
                log.warning("charge.success for unknown reference %s", reference)
                return
            paid = round((data.get("amount") or 0) / 100, 2)
            fee = round((data.get("fees") or 0) / 100, 2)
            net = round(paid - fee, 2)
            rows = db.query(Transaction).filter(
                Transaction.id == tx.id,
                Transaction.status == "PENDING",
            ).update(
                {
                    Transaction.status: "COMPLETED",
                    Transaction.amount_kes: paid,
                    Transaction.fee_kes: fee,
                },
                synchronize_session=False,
            )
            if rows == 1:
                credit(db, tx.user_id, net)
                log.info("Credited KES %.2f to user %s (ref %s, fee %.2f)", net, tx.user_id, reference, fee)
            db.commit()


@app.post("/api/webhooks/paystack")
async def paystack_webhook(request: Request):
    raw = await request.body()
    signature = request.headers.get("x-paystack-signature", "")
    expected = hmac.new(PAYSTACK_SECRET_KEY.encode(), raw, hashlib.sha512).hexdigest()
    if not PAYSTACK_SECRET_KEY or not hmac.compare_digest(expected, signature):
        raise HTTPException(401, "Invalid signature.")
    if SessionLocal is None:
        raise HTTPException(503, "Database is not configured.")
    try:
        event = await request.json()
    except ValueError:
        raise HTTPException(400, "Invalid JSON.")
    await run_in_threadpool(process_paystack_event, event)
    return {"status": "ok"}


# 5. Member-to-member transfer (by recipient email, authenticated)


@app.post("/api/transfer")
def transfer(body: TransferIn, sender: User = Depends(get_current_user), db: Session = Depends(get_db)):
    recipient_email = body.recipient_email.strip().lower()
    if sender.email == recipient_email:
        raise HTTPException(400, "You cannot send money to yourself.")
    recipient = db.query(User).filter(User.email == recipient_email).first()
    if not recipient:
        raise HTTPException(404, "No member found with that email address.")
    amount = round(body.amount_kes, 2)
    try:
        if not debit_if_enough(db, sender.id, amount):
            db.rollback()
            raise HTTPException(400, "Insufficient balance.")
        credit(db, recipient.id, amount)
        base = new_ref("trf")
        note = body.note.strip()
        db.add(Transaction(
            reference=f"{base}_out",
            user_id=sender.id,
            tx_type="TRANSFER_OUT",
            amount_kes=amount,
            fee_kes=0.0,
            status="COMPLETED",
            note=note or f"To {recipient.name}",
        ))
        db.add(Transaction(
            reference=f"{base}_in",
            user_id=recipient.id,
            tx_type="TRANSFER_IN",
            amount_kes=amount,
            fee_kes=0.0,
            status="COMPLETED",
            note=note or f"From {sender.name}",
        ))
        db.commit()
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        log.exception("Transfer failed")
        raise HTTPException(500, "Transfer failed. Nothing was deducted.")
    return {"status": "COMPLETED", "reference": base, "amount_kes": amount}


# 6. Withdrawals disabled for customer safety


@app.post("/api/withdraw")
def withdraw_disabled():
    raise HTTPException(403, "Withdrawals are disabled on this storefront.")


@app.get("/api/deposit/verify/{reference}")
def verify_deposit(reference: str):
    try:
        data = paystack("GET", f"/transaction/verify/{reference}")
    except PaystackError as e:
        raise HTTPException(502, f"Paystack error: {e}")
    if data.get("status") == "success":
        process_paystack_event({"event": "charge.success", "data": data})
    return {"reference": reference, "status": data.get("status")}


@app.get("/api/health")
def health():
    return {"app": "Bookshop Kenya API", "status": "ok"}


@app.get('/', include_in_schema=False)
def serve_ui():
    return HTMLResponse('<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="UTF-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>Bookshop Kenya – Books & Study Guides</title>\n<script src="https://cdn.tailwindcss.com"></script>\n<link rel="preconnect" href="https://fonts.googleapis.com">\n<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>\n<link href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:wght@500;700;800&family=DM+Sans:wght@400;500;700&display=swap" rel="stylesheet">\n<script>\ntailwind.config = { theme: { extend: {\n  fontFamily: { display: [\'"Bricolage Grotesque"\', \'sans-serif\'], sans: [\'"DM Sans"\', \'system-ui\', \'sans-serif\'] },\n  colors: { forest: { 50:\'#eef5f0\', 100:\'#d9e9de\', 600:\'#1f6b4a\', 700:\'#17543a\', 800:\'#12402d\', 900:\'#0c2b1f\' }, saffron: { 400:\'#f5b82e\', 500:\'#e8a508\' }, paper:\'#f7f8f4\' }\n}}}\n</script>\n<style>\n  body { background:#f7f8f4; color:#16231c; }\n  .spine { border-left: 10px solid var(--c); }\n  .spinner { width:18px; height:18px; border:2px solid currentColor; border-right-color:transparent; border-radius:50%; animation:spin .7s linear infinite; display:inline-block; }\n  @keyframes spin { to { transform:rotate(360deg) } }\n  @keyframes toastIn { from { opacity:0; transform:translateX(16px) } to { opacity:1; transform:none } }\n  .toast { animation: toastIn .25s ease-out; }\n  @media (prefers-reduced-motion: reduce) { .spinner, .toast { animation-duration:1.5s } }\n  :focus-visible { outline:3px solid #e8a508; outline-offset:2px; }\n  .field { width:100%; border:1px solid #c9d3cc; border-radius:.5rem; padding:.6rem .75rem; background:#fff; }\n  .field:focus { border-color:#1f6b4a; outline:none; box-shadow:0 0 0 3px #d9e9de; }\n  label.lbl { display:block; font-size:.85rem; font-weight:700; margin-bottom:.25rem; }\n</style>\n</head>\n<body class="font-sans antialiased">\n\n<!-- Toasts & global loader -->\n<div id="toasts" class="fixed top-4 right-4 z-[100] flex flex-col gap-2 w-[calc(100%-2rem)] max-w-sm" role="status" aria-live="polite"></div>\n<div id="loader" class="hidden fixed inset-0 z-[90] bg-forest-900/40 items-center justify-center">\n  <div class="bg-white rounded-xl px-5 py-4 flex items-center gap-3 text-forest-800 font-medium shadow-xl"><span class="spinner"></span><span id="loaderText">Working…</span></div>\n</div>\n\n<!-- Header -->\n<header class="bg-forest-800 text-white sticky top-0 z-40">\n  <div class="max-w-6xl mx-auto px-4 py-3 flex flex-wrap items-center gap-x-6 gap-y-2">\n    <a href="#top" class="flex items-center gap-2 font-display font-extrabold text-2xl">\n      <svg class="w-8 h-8 text-saffron-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V3H6.5A2.5 2.5 0 0 0 4 5.5v14Z"/><path d="M8 7h8M8 11h5"/><path d="M6.5 17H20v4H6.5a2.5 2.5 0 0 1 0-4Z"/></svg>\n      Bookshop\n    </a>\n    <nav class="flex gap-5 text-sm font-medium order-3 md:order-none w-full md:w-auto">\n      <a class="hover:text-saffron-400" href="#catalog">Catalog</a>\n      <a class="hover:text-saffron-400" href="#wallet">Member Wallet</a>\n      <a class="hover:text-saffron-400" href="#guide">Payment Guide</a>\n    </nav>\n    <div class="ml-auto flex items-center gap-2 text-sm">\n      <label for="memberSelect" class="hidden sm:block text-forest-100">Shopping as</label>\n      <select id="memberSelect" class="text-forest-900 rounded-md px-3 py-1.5 font-medium min-w-[9rem]"><option>Loading…</option></select>\n    </div>\n  </div>\n</header>\n\n<!-- Payment confirmation banner -->\n<div id="payBanner" class="hidden bg-saffron-400 text-forest-900">\n  <div class="max-w-6xl mx-auto px-4 py-3 flex items-start gap-3">\n    <div class="flex-1"><strong>Payment received by Paystack.</strong> <span id="payBannerText"></span></div>\n    <button id="payBannerClose" class="font-bold px-2" aria-label="Dismiss">✕</button>\n  </div>\n</div>\n\n<main id="top">\n  <!-- Hero -->\n  <section class="bg-forest-900 text-white">\n    <div class="max-w-6xl mx-auto px-4 py-12 md:py-16 grid md:grid-cols-5 gap-8 items-center">\n      <div class="md:col-span-3">\n        <h1 class="font-display font-extrabold text-4xl md:text-5xl leading-tight">Books and study guides, paid for the way you already pay.</h1>\n        <p class="mt-4 text-forest-100 max-w-xl text-lg">Buy with M-Pesa, Airtel Money or card. Top up your wallet, send money to other members free, and withdraw to your phone.</p>\n        <div class="mt-6 flex flex-wrap gap-3">\n          <a href="#catalog" class="bg-saffron-400 text-forest-900 font-bold px-5 py-2.5 rounded-lg hover:bg-saffron-500">Browse the catalog</a>\n          <a href="#wallet" class="border border-forest-100/40 px-5 py-2.5 rounded-lg hover:bg-white/10">Open my wallet</a>\n        </div>\n      </div>\n      <div class="md:col-span-2 hidden md:flex justify-end" aria-hidden="true">\n        <div class="flex items-end gap-2 h-44">\n          <div class="w-10 h-40 rounded-sm bg-saffron-400"></div><div class="w-12 h-44 rounded-sm bg-forest-600"></div>\n          <div class="w-9 h-36 rounded-sm bg-white"></div><div class="w-11 h-44 rounded-sm bg-[#b4442f]"></div><div class="w-10 h-32 rounded-sm bg-forest-100"></div>\n        </div>\n      </div>\n    </div>\n  </section>\n\n  <!-- Catalog -->\n  <section id="catalog" class="max-w-6xl mx-auto px-4 py-12 scroll-mt-16">\n    <h2 class="font-display font-bold text-3xl">Catalog</h2>\n    <p class="text-slate-600 mt-1">Prices in Kenyan shillings. Digital copies are delivered after payment is confirmed.</p>\n    <div id="catalogGrid" class="mt-6 grid gap-5 sm:grid-cols-2 lg:grid-cols-4"></div>\n  </section>\n\n  <!-- Wallet -->\n  <section id="wallet" class="bg-white border-y border-slate-200 scroll-mt-16">\n    <div class="max-w-6xl mx-auto px-4 py-12">\n      <div class="flex flex-wrap items-end justify-between gap-4">\n        <div>\n          <h2 class="font-display font-bold text-3xl">Member wallet</h2>\n          <p class="text-slate-600 mt-1">Signed in as <strong id="walletName">…</strong></p>\n        </div>\n        <div class="bg-forest-800 text-white rounded-xl px-6 py-4 min-w-[15rem]">\n          <div class="text-sm text-forest-100">Available balance</div>\n          <div class="font-display font-extrabold text-4xl" id="balance">KES —</div>\n        </div>\n      </div>\n\n      <div class="mt-8 grid lg:grid-cols-2 gap-6">\n        <!-- Transfer -->\n        <form id="transferForm" class="border border-slate-200 rounded-xl p-5 bg-paper" novalidate>\n          <h3 class="font-display font-bold text-xl">Send to member</h3>\n          <p class="text-sm text-slate-600 mb-4">Instant and free between Bookshop members.</p>\n          <div class="space-y-3">\n            <div><label class="lbl" for="tRecipient">Recipient</label><select id="tRecipient" class="field"></select></div>\n            <div><label class="lbl" for="tAmount">Amount (KES)</label><input id="tAmount" type="number" min="1" step="1" class="field" placeholder="e.g. 500"></div>\n            <div><label class="lbl" for="tNote">Note</label><input id="tNote" type="text" maxlength="80" class="field" placeholder="Shared study guide"></div>\n          </div>\n          <button class="mt-4 w-full bg-forest-700 hover:bg-forest-800 text-white font-bold py-2.5 rounded-lg flex items-center justify-center gap-2" id="tBtn">Send money</button>\n        </form>\n\n        <!-- Withdraw -->\n        <form id="withdrawForm" class="border border-slate-200 rounded-xl p-5 bg-paper" novalidate>\n          <h3 class="font-display font-bold text-xl">Withdraw to M-Pesa or Airtel Money</h3>\n          <p class="text-sm text-slate-600 mb-4">Paystack charges a flat payout fee on top of your amount.</p>\n          <div class="space-y-3">\n            <div class="grid grid-cols-2 gap-3">\n              <div><label class="lbl" for="wProvider">Send to</label><select id="wProvider" class="field"><option value="MPESA">M-Pesa</option><option value="AIRTEL">Airtel Money</option></select></div>\n              <div><label class="lbl" for="wAmount">Amount (KES)</label><input id="wAmount" type="number" min="51" step="1" class="field" placeholder="Min 51"></div>\n            </div>\n            <div><label class="lbl" for="wPhone">Phone number</label><input id="wPhone" type="tel" inputmode="tel" class="field" placeholder="07XXXXXXXX or 2547XXXXXXXX"></div>\n          </div>\n          <dl class="mt-4 text-sm bg-white border border-slate-200 rounded-lg p-3 space-y-1">\n            <div class="flex justify-between"><dt>Payout fee</dt><dd id="wFee" class="font-medium">KES 0</dd></div>\n            <div class="flex justify-between border-t pt-1"><dt class="font-bold">Total deducted from wallet</dt><dd id="wTotal" class="font-bold">KES 0</dd></div>\n          </dl>\n          <p class="text-xs text-slate-500 mt-2">Fee: KES 20 for amounts up to 1,500; KES 40 above that.</p>\n          <button class="mt-3 w-full bg-saffron-400 hover:bg-saffron-500 text-forest-900 font-bold py-2.5 rounded-lg flex items-center justify-center gap-2" id="wBtn">Withdraw</button>\n        </form>\n      </div>\n\n      <!-- History -->\n      <div class="mt-10">\n        <div class="flex flex-wrap items-center justify-between gap-3">\n          <h3 class="font-display font-bold text-xl">Transaction history</h3>\n          <div id="filters" class="flex gap-1 text-sm" role="group" aria-label="Filter transactions"></div>\n        </div>\n        <div class="mt-3 overflow-x-auto border border-slate-200 rounded-xl">\n          <table class="w-full text-sm min-w-[640px]">\n            <thead class="bg-forest-50 text-left"><tr><th class="p-3">Date</th><th class="p-3">Type</th><th class="p-3">Details</th><th class="p-3 text-right">Amount</th><th class="p-3">Status</th></tr></thead>\n            <tbody id="txBody"></tbody>\n          </table>\n        </div>\n      </div>\n    </div>\n  </section>\n\n  <!-- Payment guide -->\n  <section id="guide" class="max-w-6xl mx-auto px-4 py-12 scroll-mt-16">\n    <h2 class="font-display font-bold text-3xl">Payment guide</h2>\n    <div class="mt-6 grid md:grid-cols-3 gap-5">\n      <div class="border-l-4 border-forest-600 bg-white p-5 rounded-r-xl"><h3 class="font-bold">M-Pesa or Airtel prompt</h3><p class="text-sm mt-2 text-slate-700">Choose Mobile Money, enter your number on Paystack, and approve the prompt on your phone.</p></div>\n      <div class="border-l-4 border-saffron-500 bg-white p-5 rounded-r-xl"><h3 class="font-bold">No SIM in your phone? (Kenya)</h3><p class="text-sm mt-2 text-slate-700">Choose Mobile Money, then use the Paybill and Account Number on the next screen inside your M-Pesa or MyAirtel app over Wi-Fi.</p></div>\n      <div class="border-l-4 border-[#b4442f] bg-white p-5 rounded-r-xl"><h3 class="font-bold">Outside Kenya</h3><p class="text-sm mt-2 text-slate-700">Choose Card. Pay with a bank card, Apple Pay, Google Pay, or a free virtual Visa/Mastercard from your MTN MoMo or Orange Money app.</p></div>\n    </div>\n  </section>\n</main>\n\n<!-- Footer -->\n<footer class="bg-forest-900 text-forest-100">\n  <div class="max-w-6xl mx-auto px-4 py-10 grid md:grid-cols-3 gap-8">\n    <div>\n      <div class="font-display font-extrabold text-xl text-white">Bookshop Kenya</div>\n      <p class="mt-2 text-sm">Made in Nairobi for readers, founders and builders across Africa and beyond. Questions? hello@bookshop.co.ke</p>\n    </div>\n    <div class="text-sm">\n      <div class="font-bold text-white mb-2">Legal</div>\n      <ul class="space-y-1">\n        <li><button data-legal="terms" class="hover:text-saffron-400 underline-offset-2 hover:underline">Terms of Service</button></li>\n        <li><button data-legal="privacy" class="hover:text-saffron-400 underline-offset-2 hover:underline">Privacy Policy</button></li>\n        <li><button data-legal="refund" class="hover:text-saffron-400 underline-offset-2 hover:underline">Refund Policy</button></li>\n      </ul>\n    </div>\n    <div class="text-sm"><div class="font-bold text-white mb-2">Payments</div><p>Secured by Paystack. We never see or store your card or M-Pesa PIN.</p></div>\n  </div>\n  <div class="border-t border-white/10 text-center text-xs py-4">© <span id="year"></span> Bookshop Kenya. All rights reserved.</div>\n</footer>\n\n<!-- Modal shell -->\n<div id="modal" class="hidden fixed inset-0 z-[80] bg-forest-900/60 items-center justify-center p-4" role="dialog" aria-modal="true">\n  <div class="bg-white rounded-2xl w-full max-w-lg max-h-[90vh] overflow-y-auto shadow-2xl">\n    <div class="flex items-center justify-between p-5 border-b sticky top-0 bg-white">\n      <h3 id="modalTitle" class="font-display font-bold text-xl"></h3>\n      <button id="modalClose" class="text-2xl leading-none px-2" aria-label="Close">×</button>\n    </div>\n    <div id="modalBody" class="p-5"></div>\n  </div>\n</div>\n\n<script>\n/* ============ CONFIG ============ */\nconst API_BASE = ["localhost", "127.0.0.1"].includes(location.hostname) ? "http://127.0.0.1:8001" : "";\nconst KES_PER_USD = 129;\nconst MIN_CUSTOM = 50;\nconst FEE_RATE = { MOBILE_MONEY: 0.015, CARD: 0.038 };\n\nconst BOOKS = [\n  { id:"startup", title:"Kenyan Business Startup Guide", blurb:"Register, fund and grow a company in Kenya, from KRA PIN to your first hire.", price:1000, color:"#1f6b4a" },\n  { id:"web", title:"Modern Web Development Handbook", blurb:"HTML, CSS, JavaScript and APIs with projects you can ship.", price:2000, color:"#e8a508" },\n  { id:"finance", title:"Personal Finance & Budgeting", blurb:"Budget on a variable income, save in SACCOs and money market funds.", price:500, color:"#b4442f" },\n  { id:"custom", title:"Custom Book Order / Gift Voucher", blurb:"Choose your own amount for a special order or a gift.", price:null, color:"#12402d" },\n];\n\n/* ============ STATE & HELPERS ============ */\nconst $ = (s, r = document) => r.querySelector(s);\nconst state = { user: null, txs: [], filter: "ALL" };\nconst kes = n => "KES " + Number(n || 0).toLocaleString("en-KE", { maximumFractionDigits: 2 });\nconst esc = s => String(s ?? "").replace(/[&<>"\']/g, c => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", \'"\':"&quot;", "\'":"\'" }[c]));\nconst bal = u => u ? (u.balance_kes ?? u.balance ?? 0) : 0;\nconst me = () => state.user;\nconst spinnerHTML = \'<span class="spinner"></span>\';\n\nfunction toast(msg, type = "success") {\n  const el = document.createElement("div");\n  const color = type === "error" ? "bg-[#fdeceb] border-[#b4442f] text-[#7a2314]" : type === "info" ? "bg-white border-slate-300" : "bg-forest-50 border-forest-600 text-forest-900";\n  el.className = `toast border-l-4 rounded-md shadow-lg px-4 py-3 text-sm ${color}`;\n  el.textContent = msg;\n  $("#toasts").appendChild(el);\n  setTimeout(() => el.remove(), type === "error" ? 7000 : 4500);\n}\nfunction showLoader(text) { $("#loaderText").textContent = text || "Working…"; $("#loader").classList.replace("hidden", "flex"); }\nfunction hideLoader() { $("#loader").classList.replace("flex", "hidden"); }\n\nasync function api(path, options = {}) {\n  let res;\n  try {\n    res = await fetch(API_BASE + path, {\n      credentials: "include",\n      headers: { "Content-Type": "application/json" },\n      ...options,\n    });\n  } catch (e) {\n    throw new Error("Cannot reach the server. Check your internet connection.");\n  }\n  let data = null;\n  try { data = await res.json(); } catch (_) {}\n  if (!res.ok) {\n    let d = data && (data.detail ?? data.message ?? data.error);\n    if (Array.isArray(d)) d = d.map(x => (x.loc ? x.loc.slice(1).join(".") + ": " : "") + x.msg).join("; ");\n    throw new Error(d || `Request failed (${res.status})`);\n  }\n  return data;\n}\nasync function withButton(btn, label, fn) {\n  const orig = btn.innerHTML; btn.disabled = true; btn.classList.add("opacity-70");\n  btn.innerHTML = `${spinnerHTML}<span>${label}</span>`;\n  try { return await fn(); } finally { btn.disabled = false; btn.classList.remove("opacity-70"); btn.innerHTML = orig; }\n}\n\n/* ============ MODAL ============ */\nfunction openModal(title, html) {\n  $("#modalTitle").textContent = title; $("#modalBody").innerHTML = html;\n  $("#modal").classList.replace("hidden", "flex"); document.body.style.overflow = "hidden";\n}\nfunction closeModal() { $("#modal").classList.replace("flex", "hidden"); document.body.style.overflow = ""; }\n$("#modalClose").onclick = closeModal;\n$("#modal").addEventListener("click", e => { if (e.target.id === "modal") closeModal(); });\ndocument.addEventListener("keydown", e => { if (e.key === "Escape") closeModal(); });\n\n/* ============ AUTH UI (SIGN UP / LOG IN) ============ */\nfunction setupSafeWalletUI() {\n  const wForm = $("#withdrawForm");\n  if (wForm) wForm.classList.add("hidden");\n\n  const tRec = $("#tRecipient");\n  if (tRec && tRec.tagName === "SELECT") {\n    const inp = document.createElement("input");\n    inp.id = "tRecipientEmail";\n    inp.type = "email";\n    inp.className = "field";\n    inp.placeholder = "friend@example.com";\n    tRec.replaceWith(inp);\n  }\n}\n\nfunction renderAuthHeader() {\n  const u = me();\n  const sel = $("#memberSelect");\n  const container = sel ? sel.parentElement : null;\n  if (!container) return;\n\n  if (u) {\n    container.innerHTML = `\n      <span class="text-forest-100 hidden sm:inline">Hi, <strong>${esc(u.name)}</strong></span>\n      <button id="logoutBtn" class="bg-white/10 hover:bg-white/20 text-white px-3 py-1.5 rounded-md font-medium">Log out</button>\n    `;\n    $("#logoutBtn").onclick = async () => {\n      await api("/api/auth/logout", { method: "POST" }).catch(() => {});\n      state.user = null;\n      state.txs = [];\n      renderAuthHeader();\n      renderWallet();\n      renderTx();\n      toast("Logged out.", "info");\n    };\n  } else {\n    container.innerHTML = `\n      <button id="loginOpenBtn" class="bg-white/10 hover:bg-white/20 text-white px-3 py-1.5 rounded-md font-medium">Log in</button>\n      <button id="signupOpenBtn" class="bg-saffron-400 hover:bg-saffron-500 text-forest-900 px-3 py-1.5 rounded-md font-bold">Sign up</button>\n    `;\n    $("#loginOpenBtn").onclick = () => openAuthModal("login");\n    $("#signupOpenBtn").onclick = () => openAuthModal("register");\n  }\n}\n\nfunction openAuthModal(defaultTab = "login", afterAuth = null) {\n  const isReg = defaultTab === "register";\n  openModal(isReg ? "Create your account" : "Log in to your wallet", `\n    <div class="flex gap-2 mb-4 border-b border-slate-200 pb-3">\n      <button id="tabLogin" class="px-3 py-1.5 rounded-md text-sm font-bold ${!isReg ? "bg-forest-700 text-white" : "bg-slate-100 text-slate-700"}">Log in</button>\n      <button id="tabRegister" class="px-3 py-1.5 rounded-md text-sm font-bold ${isReg ? "bg-forest-700 text-white" : "bg-slate-100 text-slate-700"}">Sign up</button>\n    </div>\n    <form id="authForm" class="space-y-3" novalidate>\n      <div id="nameWrap" class="${isReg ? "" : "hidden"}">\n        <label class="lbl" for="authName">Full name</label>\n        <input id="authName" type="text" class="field" placeholder="e.g. Jane Wanjiku">\n      </div>\n      <div>\n        <label class="lbl" for="authEmail">Email address</label>\n        <input id="authEmail" type="email" class="field" placeholder="you@example.com" required>\n      </div>\n      <div>\n        <label class="lbl" for="authPass">Password</label>\n        <input id="authPass" type="password" class="field" placeholder="At least 6 characters" required>\n      </div>\n      <button id="authSubmit" class="w-full bg-forest-700 hover:bg-forest-800 text-white font-bold py-2.5 rounded-lg flex items-center justify-center gap-2">\n        ${isReg ? "Create account" : "Log in"}\n      </button>\n    </form>\n  `);\n\n  let mode = defaultTab;\n  $("#tabLogin").onclick = () => openAuthModal("login", afterAuth);\n  $("#tabRegister").onclick = () => openAuthModal("register", afterAuth);\n\n  $("#authForm").onsubmit = async e => {\n    e.preventDefault();\n    const name = $("#authName").value.trim();\n    const email = $("#authEmail").value.trim();\n    const password = $("#authPass").value;\n    if (mode === "register" && name.length < 2) return toast("Enter your full name.", "error");\n    if (!email.includes("@")) return toast("Enter a valid email address.", "error");\n    if (password.length < 6) return toast("Password must be at least 6 characters.", "error");\n\n    await withButton($("#authSubmit"), mode === "register" ? "Creating account…" : "Logging in…", async () => {\n      try {\n        const endpoint = mode === "register" ? "/api/auth/register" : "/api/auth/login";\n        const payload = mode === "register" ? { name, email, password } : { email, password };\n        state.user = await api(endpoint, { method: "POST", body: JSON.stringify(payload) });\n        closeModal();\n        renderAuthHeader();\n        renderWallet();\n        await loadTransactions();\n        toast(mode === "register" ? `Welcome, ${state.user.name}!` : `Welcome back, ${state.user.name}!`);\n        if (typeof afterAuth === "function") afterAuth();\n      } catch (err) {\n        toast(err.message, "error");\n      }\n    });\n  };\n}\n\nfunction renderWallet() {\n  const u = me();\n  $("#walletName").textContent = u ? `${u.name} (${u.email})` : "Not logged in — Log in or Sign up to view your wallet";\n  $("#balance").textContent = u ? kes(bal(u)) : "KES 0";\n}\n\nasync function loadCurrentUser() {\n  try {\n    state.user = await api("/api/me");\n  } catch (_) {\n    state.user = null;\n  }\n  renderAuthHeader();\n  renderWallet();\n}\n\n/* ============ TRANSACTIONS ============ */\nconst FILTERS = [["ALL","All"],["DEPOSIT","Deposits"],["TRANSFER","Transfers"]];\nfunction renderFilters() {\n  if (!$("#filters")) return;\n  $("#filters").innerHTML = FILTERS.map(([k, l]) => `<button data-f="${k}" class="px-3 py-1.5 rounded-full border ${state.filter === k ? "bg-forest-700 text-white border-forest-700" : "bg-white border-slate-300 hover:bg-forest-50"}">${l}</button>`).join("");\n}\nif ($("#filters")) {\n  $("#filters").addEventListener("click", e => { const b = e.target.closest("[data-f]"); if (b) { state.filter = b.dataset.f; renderFilters(); renderTx(); } });\n}\n\nfunction normType(t) {\n  const s = String(t.type || t.transaction_type || "").toUpperCase();\n  if (s.includes("DEPOSIT")) return "DEPOSIT";\n  if (s.includes("TRANSFER")) return "TRANSFER";\n  return s || "OTHER";\n}\nfunction badge(status) {\n  const s = String(status || "").toUpperCase();\n  const cls = /SUCCESS|COMPLETED|PAID/.test(s) ? "bg-forest-100 text-forest-800" : /PEND|PROCESS/.test(s) ? "bg-[#fdf1cf] text-[#7a5600]" : /FAIL|REVERS|ABANDON/.test(s) ? "bg-[#fdeceb] text-[#7a2314]" : "bg-slate-100 text-slate-700";\n  return `<span class="px-2 py-0.5 rounded-full text-xs font-bold ${cls}">${esc(s || "—")}</span>`;\n}\nfunction renderTx() {\n  if (!$("#txBody")) return;\n  if (!me()) {\n    $("#txBody").innerHTML = `<tr><td colspan="5" class="p-6 text-center text-slate-500">Log in or create a free account to see your private wallet history.</td></tr>`;\n    return;\n  }\n  const rows = state.txs.filter(t => state.filter === "ALL" || normType(t) === state.filter);\n  if (!rows.length) {\n    $("#txBody").innerHTML = `<tr><td colspan="5" class="p-6 text-center text-slate-500">No transactions yet. Buy a book or add funds to get started.</td></tr>`;\n    return;\n  }\n  $("#txBody").innerHTML = rows.map(t => {\n    const type = normType(t), uid = String(me().id);\n    const outgoing = type === "TRANSFER" && String(t.sender_id) === uid;\n    const sign = type === "DEPOSIT" || (type === "TRANSFER" && !outgoing) ? "+" : "−";\n    const detail = t.note || t.description || t.item_name || t.reference || "";\n    const d = t.created_at || t.date || t.timestamp;\n    return `<tr>\n      <td class="p-3">${d ? new Date(d).toLocaleString("en-KE", { dateStyle: "medium", timeStyle: "short" }) : "—"}</td>\n      <td class="p-3">${type === "TRANSFER" ? "Member transfer" : type === "DEPOSIT" ? "Deposit" : esc(type)}</td>\n      <td class="p-3">${esc(detail)}</td>\n      <td class="p-3 text-right font-bold">${sign}${kes(t.amount_kes ?? t.amount)}</td>\n      <td class="p-3">${badge(t.status)}</td>\n    </tr>`;\n  }).join("");\n}\n\nasync function loadTransactions() {\n  if (!me()) { state.txs = []; renderTx(); return; }\n  if ($("#txBody")) $("#txBody").innerHTML = `<tr><td colspan="5" class="p-6 text-center text-forest-700"><span class="spinner"></span> Loading history…</td></tr>`;\n  try {\n    const data = await api("/api/transactions");\n    state.txs = Array.isArray(data) ? data : (data.transactions || []);\n    renderTx();\n  } catch (e) {\n    if ($("#txBody")) $("#txBody").innerHTML = `<tr><td colspan="5" class="p-6 text-center text-[#b4442f]">${esc(e.message)}</td></tr>`;\n  }\n}\nasync function refreshAll() { await loadCurrentUser(); await loadTransactions(); }\n\n/* ============ CATALOG ============ */\nfunction renderCatalog() {\n  $("#catalogGrid").innerHTML = BOOKS.map(b => `<article class="spine bg-white border border-slate-200 rounded-xl p-5 flex flex-col" style="--c:${b.color}">\n    <h3 class="font-display font-bold text-xl">${esc(b.title)}</h3>\n    <p class="mt-2 text-sm text-slate-600 flex-1">${esc(b.blurb)}</p>\n    ${b.price ? `<div class="mt-4 font-display font-extrabold text-2xl">${kes(b.price)}</div>\n      <div class="text-xs text-slate-500">≈ $${(b.price / KES_PER_USD).toFixed(2)} USD</div>` :\n      `<label class="lbl mt-4" for="customAmt">Amount (KES, min ${MIN_CUSTOM})</label>\n      <input id="customAmt" type="number" min="${MIN_CUSTOM}" step="1" class="field" placeholder="e.g. 750">\n      <div id="customUsd" class="text-xs text-slate-500 mt-1">≈ $0.00 USD (~1 USD = ${KES_PER_USD} KES)</div>`}\n    <button data-buy="${b.id}" class="mt-4 w-full bg-forest-700 hover:bg-forest-800 text-white font-bold py-2.5 rounded-lg">Buy / Add Funds</button>\n  </article>`).join("");\n\n  const customAmt = $("#customAmt");\n  if (customAmt) {\n    customAmt.addEventListener("input", e => {\n      $("#customUsd").textContent = `≈ $${((+e.target.value || 0) / KES_PER_USD).toFixed(2)} USD (~1 USD = ${KES_PER_USD} KES)`;\n    });\n  }\n\n  $("#catalogGrid").addEventListener("click", e => {\n    const btn = e.target.closest("[data-buy]");\n    if (!btn) return;\n    const b = BOOKS.find(x => x.id === btn.dataset.buy);\n    let amount = b.price;\n    if (!amount) {\n      amount = parseFloat($("#customAmt").value);\n      if (!amount || amount < MIN_CUSTOM) {\n        toast(`Enter an amount of at least KES ${MIN_CUSTOM}.`, "error");\n        $("#customAmt").focus();\n        return;\n      }\n    }\n    if (!me()) {\n      toast("Please log in or create an account to continue.", "info");\n      return openAuthModal("register", () => openCheckout(b.title, amount));\n    }\n    openCheckout(b.title, amount);\n  });\n}\n\n/* ============ CHECKOUT ============ */\nfunction openCheckout(item, amount) {\n  if (!me()) return openAuthModal("login", () => openCheckout(item, amount));\n  openModal("Checkout", `<div class="bg-forest-50 rounded-lg p-4 mb-4">\n    <div class="text-sm text-slate-600">${esc(item)}</div>\n    <div class="font-display font-extrabold text-3xl">${kes(amount)}</div>\n    <div class="text-xs text-slate-500">Paying as ${esc(me().name)} (${esc(me().email)}) · ≈ $${(amount / KES_PER_USD).toFixed(2)} USD</div>\n  </div>\n  <fieldset class="mb-4"><legend class="lbl">Payment channel</legend>\n    <div class="grid grid-cols-3 gap-2 text-sm">\n      ${[["ALL","All options"],["MOBILE_MONEY","Mobile Money"],["CARD","Card"]].map(([v, l], i) =>\n        `<label class="border rounded-lg p-3 flex items-center gap-2 cursor-pointer"><input type="radio" name="chan" value="${v}" ${i === 0 ? "checked" : ""}> ${l}</label>`\n      ).join("")}\n    </div>\n  </fieldset>\n  <dl class="text-sm bg-white border border-slate-200 rounded-lg p-3 space-y-2">\n    <div class="flex justify-between"><dt>Estimated processing fee</dt><dd id="cFee" class="font-medium"></dd></div>\n    <div class="flex justify-between border-t pt-2"><dt id="cTotalLbl" class="font-bold">Total you pay</dt><dd id="cTotal" class="font-bold"></dd></div>\n  </dl>\n  <label class="flex items-start gap-2 text-sm mt-3"><input id="cPass" type="checkbox"><span>Pass the fee on to the payer (otherwise it is absorbed from the amount).</span></label>\n  <div class="mt-4 border-t pt-4 text-sm text-slate-700">\n    <h4 class="font-bold">Paying Without a SIM Prompt? (Virtual Card & App Guide)</h4>\n    <p class="mt-2"><strong>In Kenya (M-Pesa / Airtel App without SIM):</strong> Select Mobile Money and use the manual Paybill + Account Number shown on the next screen inside your M-Pesa or MyAirtel App over Wi-Fi.</p>\n    <p class="mt-2"><strong>Outside Kenya (MTN MoMo, Airtel Africa, Orange Money, or Abroad):</strong> Select Card and pay using a bank card, Apple/Google Pay, or a free Virtual Visa/Mastercard generated inside your MTN MoMo or Orange Money app. No physical SIM card or phone prompt required.</p>\n  </div>\n  <button id="cGo" class="mt-4 w-full bg-forest-700 hover:bg-forest-800 text-white font-bold py-2.5 rounded-lg">Proceed to Paystack</button>`);\n\n  const chan = () => $(\'input[name="chan"]:checked\').value;\n  const calc = () => {\n    const c = chan(), pass = $("#cPass").checked;\n    const lo = FEE_RATE[c] ?? FEE_RATE.MOBILE_MONEY, hi = FEE_RATE[c] ?? FEE_RATE.CARD;\n    $("#cFee").textContent = c === "ALL" ? `${kes(amount * lo)} – ${kes(amount * hi)} (~1.5% M-Pesa, ~3.8% card)` : `~${kes(amount * lo)} (~${(lo * 100).toFixed(1)}%)`;\n    $("#cTotalLbl").textContent = pass ? "Total you pay (amount + fee)" : "Total you pay";\n    $("#cTotal").textContent = pass ? (c === "ALL" ? `${kes(amount * (1 + lo))} – ${kes(amount * (1 + hi))}` : kes(amount * (1 + lo))) : kes(amount);\n  };\n  document.querySelectorAll(\'input[name="chan"], #cPass\').forEach(i => i.addEventListener("change", calc));\n  calc();\n  $("#cGo").onclick = () => withButton($("#cGo"), "Connecting to Paystack…", async () => {\n    try {\n      const data = await api("/api/deposit/initialize", { method: "POST", body: JSON.stringify({\n        amount_kes: amount, item_name: item, payment_channel: chan(),\n        pass_fee_to_payer: $("#cPass").checked\n      })});\n      if (!data.authorization_url) throw new Error("No payment link was returned by the server.");\n      toast("Redirecting to Paystack…", "info");\n      window.location.href = data.authorization_url;\n    } catch (e) { toast(e.message, "error"); throw e; }\n  }).catch(() => {});\n}\n\n/* ============ TRANSFER ============ */\n$("#transferForm").addEventListener("submit", async e => {\n  e.preventDefault();\n  if (!me()) return openAuthModal("login");\n  const recipient_email = ($("#tRecipientEmail")?.value || "").trim();\n  const amount = parseFloat($("#tAmount").value);\n  const note = $("#tNote").value.trim();\n  if (!recipient_email || !recipient_email.includes("@")) return toast("Enter the recipient\'s email address.", "error");\n  if (!amount || amount <= 0) return toast("Enter an amount greater than zero.", "error");\n  if (amount > bal(me())) return toast("That is more than your available balance.", "error");\n  await withButton($("#tBtn"), "Sending…", async () => {\n    try {\n      await api("/api/transfer", { method: "POST", body: JSON.stringify({ recipient_email, amount_kes: amount, note }) });\n      toast(`Sent ${kes(amount)} to ${recipient_email}.`);\n      e.target.reset(); await refreshAll();\n    } catch (err) { toast(err.message, "error"); }\n  });\n});\n\n/* ============ LEGAL ============ */\nconst LEGAL = {\n  terms: ["Terms of Service", `By using Bookshop Kenya you agree to these terms.\nAccounts. Each member is responsible for activity under their name and wallet.\nPurchases. Prices are in Kenyan shillings (KES). A purchase is complete once Paystack confirms your payment. Digital books are for your personal use and may not be resold or shared publicly.\nWallet. Transfers between members are free and instant.\nConduct. Do not use Bookshop for fraud, money laundering or anything unlawful. We may suspend accounts that do.\nGoverning law. These terms follow the laws of Kenya.`],\n  privacy: ["Privacy Policy", `We collect only what we need to run your account.\nWhat we keep: your name, email address, wallet balance, and transaction history.\nPayments: card and mobile money details are handled by Paystack. We never see or store your card number or M-Pesa PIN.\nSharing: we share data with Paystack to process payments, and with authorities when the law requires. We do not sell your data.\nYour rights: under the Kenya Data Protection Act, 2019 you may ask to see, correct or delete your data. Email hello@bookshop.co.ke.`],\n  refund: ["Refund Policy", `Digital books: if a file is corrupted or not what was described, tell us within 7 days and we will replace it or refund you.\nWrong or duplicate payment: email us your Paystack reference within 14 days and we will credit your wallet or return the money to your original payment method.\nNot eligible: downloaded books you simply changed your mind about.\nTiming: approved wallet credits are instant. Refunds to M-Pesa or cards can take up to 7 working days.`],\n};\ndocument.addEventListener("click", e => {\n  const b = e.target.closest("[data-legal]"); if (!b) return;\n  const [t, body] = LEGAL[b.dataset.legal];\n  openModal(t, `<div class="space-y-3 text-sm text-slate-700 leading-relaxed">${body}</div>`);\n});\n\n/* ============ PAYSTACK RETURN ============ */\nfunction handlePaystackReturn() {\n  const p = new URLSearchParams(location.search);\n  const ref = p.get("reference") || p.get("trxref");\n  if (!ref) return;\n  $("#payBannerText").textContent = `Reference ${ref}. We are updating your wallet balance now.`;\n  $("#payBanner").classList.remove("hidden");\n  history.replaceState({}, "", location.pathname + "#wallet");\n  toast("Payment confirmed. Refreshing your balance…", "info");\n  api(`/api/deposit/verify/${encodeURIComponent(ref)}`)\n    .then(() => refreshAll())\n    .catch(e => { toast(e.message, "error"); refreshAll().catch(() => {}); });\n}\n$("#payBannerClose").onclick = () => $("#payBanner").classList.add("hidden");\n\n/* ============ INIT ============ */\n(async function init() {\n  if ($("#year")) $("#year").textContent = new Date().getFullYear();\n  setupSafeWalletUI();\n  renderCatalog(); renderFilters();\n  handlePaystackReturn();\n  showLoader("Loading Bookshop…");\n  try { await refreshAll(); }\n  catch (e) { toast(e.message, "error"); }\n  finally { hideLoader(); }\n})();')
