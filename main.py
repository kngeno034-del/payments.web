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


@app.get("/", include_in_schema=False)
def serve_ui():
    return HTMLResponse(Path(__file__).resolve().parent.joinpath("static", "index.html").read_text("utf-8"))
