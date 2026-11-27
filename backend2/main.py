"""
Bookshop Kenya – FastAPI backend (Postgres/SQLite + Paystack Kenya + customer login).
Works locally and on Vercel. Run instructions are at the bottom of this file.
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, String, create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, declarative_base, sessionmaker

_HERE = Path(__file__).resolve().parent
load_dotenv(_HERE / ".env", override=True)
load_dotenv(_HERE / "backend2" / ".env", override=True)   # so your existing backend2/.env keeps working locally
logging.basicConfig(level=logging.INFO)
log = logging.getLogger("bookshop")

# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #
PAYSTACK_SECRET_KEY = os.getenv("PAYSTACK_SECRET_KEY", "")
PAYSTACK_PUBLIC_KEY = os.getenv("PAYSTACK_PUBLIC_KEY", "")
VERCEL_URL = os.getenv("VERCEL_URL", "")
DEFAULT_CALLBACK_URL = f"https://{VERCEL_URL}/" if VERCEL_URL else "http://127.0.0.1:8001/"
FRONTEND_CALLBACK_URL = os.getenv("FRONTEND_CALLBACK_URL", DEFAULT_CALLBACK_URL)
AUTH_SECRET = os.getenv("AUTH_SECRET") or PAYSTACK_SECRET_KEY   # signs login tokens; set AUTH_SECRET to use a separate secret
TOKEN_TTL_SECONDS = 7 * 24 * 3600

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql+psycopg://" + DATABASE_URL[len("postgres://"):]
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = "postgresql+psycopg://" + DATABASE_URL[len("postgresql://"):]
if not DATABASE_URL and not os.getenv("VERCEL"):
    DATABASE_URL = "sqlite:///./bookshop.db"
PAYSTACK_BASE = "https://api.paystack.co"

MIN_DEPOSIT_KES = 50
MIN_WITHDRAW_KES = 51
CHANNELS = {
    "ALL": ["mobile_money", "card", "apple_pay"],
    "MOBILE_MONEY": ["mobile_money"],
    "CARD": ["card", "apple_pay"],
}
EST_FEE_RATE = {"ALL": 0.038, "MOBILE_MONEY": 0.015, "CARD": 0.038}
BANK_CODES = {"MPESA": "MPESA", "AIRTEL": "ATLKE"}

# --------------------------------------------------------------------------- #
# Database
# --------------------------------------------------------------------------- #
if DATABASE_URL:
    engine = create_engine(
        DATABASE_URL, pool_pre_ping=True,
        connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {},
    )
    SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
else:
    engine = None
    SessionLocal = None
Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    email = Column(String, unique=True, nullable=False)
    balance_kes = Column(Float, nullable=False, default=0.0)


class Account(Base):
    """Login credentials, kept in their own table so the existing users table never needs a migration."""
    __tablename__ = "accounts"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)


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


_db_ready = False


def ensure_db():
    """Create tables once per process (serverless-safe: no reliance on startup hooks)."""
    global _db_ready
    if _db_ready:
        return
    if engine is None:
        raise HTTPException(503, "Database is not configured. Set DATABASE_URL to a persistent PostgreSQL database.")
    Base.metadata.create_all(bind=engine)
    _db_ready = True


def get_db():
    ensure_db()
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    if engine is not None:
        ensure_db()
    if not PAYSTACK_SECRET_KEY:
        log.warning("PAYSTACK_SECRET_KEY is not set – payments and logins will fail until you add it")
    yield


app = FastAPI(title="Bookshop Kenya API", version="2.0.0", lifespan=lifespan)

# --------------------------------------------------------------------------- #
# CORS
# --------------------------------------------------------------------------- #
def _origin(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""


allowed_origins = {
    "http://127.0.0.1:5500", "http://localhost:5500",
    "http://127.0.0.1:8001", "http://localhost:8001",
    _origin(FRONTEND_CALLBACK_URL),
}
allowed_origins |= {o.strip() for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip()}
allowed_origins.discard("")
app.add_middleware(CORSMiddleware, allow_origins=sorted(allowed_origins), allow_credentials=False,
                   allow_methods=["GET", "POST", "OPTIONS"], allow_headers=["*"])

# --------------------------------------------------------------------------- #
# Auth helpers (stdlib only: PBKDF2 password hashes + HMAC-signed tokens)
# --------------------------------------------------------------------------- #
PBKDF2_ROUNDS = 200_000
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)
    return f"pbkdf2${PBKDF2_ROUNDS}${_b64(salt)}${_b64(digest)}"


def check_password(password: str, stored: str) -> bool:
    try:
        _, rounds, salt, digest = stored.split("$")
        test = hashlib.pbkdf2_hmac("sha256", password.encode(), _unb64(salt), int(rounds))
        return hmac.compare_digest(test, _unb64(digest))
    except Exception:
        return False


def _secret() -> bytes:
    if not AUTH_SECRET:
        raise HTTPException(500, "Server is missing PAYSTACK_SECRET_KEY (or AUTH_SECRET), so logins are disabled.")
    return ("bookshop-auth:" + AUTH_SECRET).encode()


def make_token(user_id: int) -> str:
    body = _b64(json.dumps({"uid": user_id, "exp": int(time.time()) + TOKEN_TTL_SECONDS}, separators=(",", ":")).encode())
    sig = _b64(hmac.new(_secret(), body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}"


def read_token(token: str) -> Optional[int]:
    try:
        body, sig = token.split(".")
        good = _b64(hmac.new(_secret(), body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, good):
            return None
        data = json.loads(_unb64(body))
        return int(data["uid"]) if data["exp"] > time.time() else None
    except HTTPException:
        raise
    except Exception:
        return None


def clean_email(raw: str) -> str:
    email = (raw or "").strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(422, "Enter a valid email address.")
    return email


def current_user(authorization: Optional[str] = Header(None), db: Session = Depends(get_db)) -> User:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Please log in to continue.")
    uid = read_token(authorization[7:].strip())
    user = db.get(User, uid) if uid else None
    if not user:
        raise HTTPException(401, "Your session has expired. Please log in again.")
    return user

# --------------------------------------------------------------------------- #
# Paystack + money helpers
# --------------------------------------------------------------------------- #
class PaystackError(Exception):
    """`ambiguous=True` means we can't tell whether Paystack acted (timeout, 5xx, bad JSON)."""
    def __init__(self, message: str, ambiguous: bool = False):
        super().__init__(message)
        self.ambiguous = ambiguous


def paystack(method: str, path: str, payload: Optional[dict] = None) -> dict:
    if not PAYSTACK_SECRET_KEY:
        raise HTTPException(500, "Server is missing PAYSTACK_SECRET_KEY.")
    try:
        r = requests.request(method, PAYSTACK_BASE + path, json=payload, timeout=30,
                             headers={"Authorization": f"Bearer {PAYSTACK_SECRET_KEY}", "Content-Type": "application/json"})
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


def payout_fee(amount: float) -> float:
    return 20.0 if amount <= 1500 else 40.0


def normalize_phone(raw: str) -> str:
    p = re.sub(r"[\s+\-()]", "", raw or "")
    if p.startswith("254"):
        p = "0" + p[3:]
    if not re.fullmatch(r"0[17]\d{8}", p):
        raise HTTPException(422, "Enter a valid Kenyan number like 07XXXXXXXX or 2547XXXXXXXX.")
    return p


def credit(db: Session, user_id: int, amount: float):
    db.query(User).filter(User.id == user_id).update({User.balance_kes: User.balance_kes + amount}, synchronize_session=False)


def debit_if_enough(db: Session, user_id: int, amount: float) -> bool:
    rows = db.query(User).filter(User.id == user_id, User.balance_kes >= amount).update(
        {User.balance_kes: User.balance_kes - amount}, synchronize_session=False)
    return rows == 1


def refund_withdrawal(db: Session, reference: str, from_statuses=("PENDING",), new_status="FAILED") -> bool:
    tx = db.query(Transaction).filter(Transaction.reference == reference, Transaction.tx_type == "WITHDRAWAL").first()
    if not tx:
        return False
    rows = db.query(Transaction).filter(Transaction.id == tx.id, Transaction.status.in_(from_statuses)).update(
        {Transaction.status: new_status}, synchronize_session=False)
    if rows == 1:
        credit(db, tx.user_id, round(tx.amount_kes + tx.fee_kes, 2))
    db.commit()
    return rows == 1


def serialize_user(u: User) -> dict:
    return {"id": u.id, "name": u.name, "email": u.email, "balance_kes": round(u.balance_kes, 2)}


def serialize_txs(db: Session, txs: list) -> list:
    sib_refs = []
    for t in txs:
        if t.tx_type in ("TRANSFER_OUT", "TRANSFER_IN"):
            sib_refs.append(t.reference.rsplit("_", 1)[0] + ("_in" if t.tx_type == "TRANSFER_OUT" else "_out"))
    names = {}
    if sib_refs:
        rows = db.query(Transaction.reference, User.name).join(User, User.id == Transaction.user_id) \
            .filter(Transaction.reference.in_(sib_refs)).all()
        names = {ref: name for ref, name in rows}
    out = []
    for t in txs:
        d = {"id": t.id, "reference": t.reference, "user_id": t.user_id, "tx_type": t.tx_type,
             "type": "TRANSFER" if t.tx_type.startswith("TRANSFER") else t.tx_type,
             "amount_kes": round(t.amount_kes, 2), "fee_kes": round(t.fee_kes, 2), "status": t.status,
             "note": t.note or "", "created_at": t.created_at.isoformat() + "Z"}
        if t.tx_type in ("TRANSFER_OUT", "TRANSFER_IN"):
            d["counterparty_name"] = names.get(t.reference.rsplit("_", 1)[0] + ("_in" if t.tx_type == "TRANSFER_OUT" else "_out"), "")
        out.append(d)
    return out

# --------------------------------------------------------------------------- #
# Schemas
# --------------------------------------------------------------------------- #
class RegisterIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    email: str = Field(max_length=120)
    password: str = Field(min_length=8, max_length=128)


class LoginIn(BaseModel):
    email: str = Field(max_length=120)
    password: str = Field(max_length=128)


class DepositIn(BaseModel):
    amount_kes: float = Field(ge=MIN_DEPOSIT_KES)
    item_name: str = Field(min_length=1, max_length=120)
    payment_channel: Literal["ALL", "MOBILE_MONEY", "CARD"] = "ALL"
    pass_fee_to_payer: bool = False


class TransferIn(BaseModel):
    recipient_email: str = Field(max_length=120)
    amount_kes: float = Field(gt=0)
    note: str = Field(default="", max_length=80)


class WithdrawIn(BaseModel):
    amount_kes: float = Field(ge=MIN_WITHDRAW_KES)
    phone_number: str
    provider: Literal["MPESA", "AIRTEL"]

# --------------------------------------------------------------------------- #
# Auth endpoints
# --------------------------------------------------------------------------- #
@app.post("/api/auth/register")
def register(body: RegisterIn, db: Session = Depends(get_db)):
    email = clean_email(body.email)
    if db.query(User).filter(User.email == email).first() or db.query(Account).filter(Account.email == email).first():
        raise HTTPException(409, "An account with that email already exists. Try logging in.")
    try:
        user = User(name=body.name.strip(), email=email, balance_kes=0.0)
        db.add(user)
        db.flush()
        db.add(Account(user_id=user.id, email=email, password_hash=hash_password(body.password)))
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "An account with that email already exists. Try logging in.")
    return {"token": make_token(user.id), "user": serialize_user(user)}


@app.post("/api/auth/login")
def login(body: LoginIn, db: Session = Depends(get_db)):
    email = (body.email or "").strip().lower()
    acct = db.query(Account).filter(Account.email == email).first()
    if not acct or not check_password(body.password, acct.password_hash):
        raise HTTPException(401, "Incorrect email or password.")
    return {"token": make_token(acct.user_id), "user": serialize_user(db.get(User, acct.user_id))}


@app.get("/api/me")
def me(user: User = Depends(current_user)):
    return serialize_user(user)


@app.get("/api/users")
def list_users(user: User = Depends(current_user)):
    """Only the logged-in customer is returned. Other customers are never listed."""
    return [serialize_user(user)]

# --------------------------------------------------------------------------- #
# Transactions
# --------------------------------------------------------------------------- #
@app.get("/api/transactions/{user_id}")
def list_transactions(user_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if user_id != user.id:
        raise HTTPException(403, "You can only view your own transactions.")
    txs = db.query(Transaction).filter(Transaction.user_id == user.id) \
        .order_by(Transaction.created_at.desc(), Transaction.id.desc()).all()
    return serialize_txs(db, txs)

# --------------------------------------------------------------------------- #
# Deposit (Paystack initialize) + verify
# --------------------------------------------------------------------------- #
@app.post("/api/deposit/initialize")
def initialize_deposit(body: DepositIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    amount = round(body.amount_kes, 2)
    charge = round(amount / (1 - EST_FEE_RATE[body.payment_channel]), 2) if body.pass_fee_to_payer else amount
    reference = new_ref("dep")
    try:
        data = paystack("POST", "/transaction/initialize", {
            "email": user.email, "amount": subunits(charge), "currency": "KES", "reference": reference,
            "channels": CHANNELS[body.payment_channel], "callback_url": FRONTEND_CALLBACK_URL,
            "metadata": {"user_id": user.id, "item_name": body.item_name, "payment_channel": body.payment_channel,
                         "fee_passed_to_payer": body.pass_fee_to_payer},
        })
    except PaystackError as e:
        raise HTTPException(502, f"Paystack error: {e}")
    db.add(Transaction(reference=reference, user_id=user.id, tx_type="DEPOSIT", amount_kes=amount,
                       fee_kes=0.0, status="PENDING", note=body.item_name))
    db.commit()
    return {"authorization_url": data["authorization_url"], "reference": reference}


def process_paystack_event(event: dict):
    kind, data = event.get("event"), event.get("data") or {}
    reference = data.get("reference")
    if not reference:
        return
    ensure_db()
    with SessionLocal() as db:
        if kind == "charge.success":
            if data.get("currency") != "KES":
                return
            tx = db.query(Transaction).filter(Transaction.reference == reference, Transaction.tx_type == "DEPOSIT").first()
            if not tx:
                log.warning("charge.success for unknown reference %s", reference)
                return
            paid = round((data.get("amount") or 0) / 100, 2)
            fee = round((data.get("fees") or 0) / 100, 2)
            # The status flip is the idempotency lock: only the first caller gets rows == 1.
            rows = db.query(Transaction).filter(Transaction.id == tx.id, Transaction.status == "PENDING").update(
                {Transaction.status: "COMPLETED", Transaction.amount_kes: paid, Transaction.fee_kes: fee},
                synchronize_session=False)
            if rows == 1:
                credit(db, tx.user_id, round(paid - fee, 2))
            db.commit()
        elif kind == "transfer.success":
            db.query(Transaction).filter(Transaction.reference == reference, Transaction.tx_type == "WITHDRAWAL",
                                         Transaction.status == "PENDING").update({Transaction.status: "COMPLETED"}, synchronize_session=False)
            db.commit()
        elif kind == "transfer.failed":
            refund_withdrawal(db, reference, ("PENDING",), "FAILED")
        elif kind == "transfer.reversed":
            refund_withdrawal(db, reference, ("PENDING", "COMPLETED"), "REVERSED")


@app.get("/api/deposit/verify/{reference}")
def verify_deposit(reference: str):
    """Public on purpose: it only credits a payment Paystack itself confirms, and only once."""
    try:
        data = paystack("GET", f"/transaction/verify/{reference}")
    except PaystackError as e:
        raise HTTPException(502, f"Paystack error: {e}")
    if data.get("status") == "success":
        process_paystack_event({"event": "charge.success", "data": data})
    return {"reference": reference, "status": data.get("status")}


@app.post("/api/webhooks/paystack")
async def paystack_webhook(request: Request):
    raw = await request.body()
    signature = request.headers.get("x-paystack-signature", "")
    expected = hmac.new(PAYSTACK_SECRET_KEY.encode(), raw, hashlib.sha512).hexdigest()
    if not PAYSTACK_SECRET_KEY or not hmac.compare_digest(expected, signature):
        raise HTTPException(401, "Invalid signature.")
    try:
        event = await request.json()
    except ValueError:
        raise HTTPException(400, "Invalid JSON.")
    await run_in_threadpool(process_paystack_event, event)
    return {"status": "ok"}

# --------------------------------------------------------------------------- #
# Transfer between customers (by email, zero fee, atomic)
# --------------------------------------------------------------------------- #
@app.post("/api/transfer")
def transfer(body: TransferIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    email = clean_email(body.recipient_email)
    recipient = db.query(User).join(Account, Account.user_id == User.id).filter(Account.email == email).first()
    if not recipient:
        raise HTTPException(404, "No Bookshop account was found for that email.")
    if recipient.id == user.id:
        raise HTTPException(400, "You cannot send money to yourself.")
    amount = round(body.amount_kes, 2)
    note = body.note.strip()
    base = new_ref("trf")
    try:
        if not debit_if_enough(db, user.id, amount):
            db.rollback()
            raise HTTPException(400, "Insufficient balance.")
        credit(db, recipient.id, amount)
        db.add(Transaction(reference=f"{base}_out", user_id=user.id, tx_type="TRANSFER_OUT", amount_kes=amount,
                           fee_kes=0.0, status="COMPLETED", note=note))
        db.add(Transaction(reference=f"{base}_in", user_id=recipient.id, tx_type="TRANSFER_IN", amount_kes=amount,
                           fee_kes=0.0, status="COMPLETED", note=note))
        db.commit()
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        log.exception("Transfer failed")
        raise HTTPException(500, "Transfer failed. Nothing was deducted.")
    return {"status": "COMPLETED", "reference": base, "amount_kes": amount, "recipient_name": recipient.name}

# --------------------------------------------------------------------------- #
# Withdraw to M-Pesa / Airtel Money
# --------------------------------------------------------------------------- #
@app.post("/api/withdraw")
def withdraw(body: WithdrawIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    phone = normalize_phone(body.phone_number)
    amount = round(body.amount_kes, 2)
    fee = payout_fee(amount)
    total = round(amount + fee, 2)
    reference = new_ref("wd")

    if not debit_if_enough(db, user.id, total):   # deduct FIRST, atomically, so the same money can't be spent twice
        db.rollback()
        raise HTTPException(400, f"Insufficient balance. You need KES {total:,.2f} (amount + KES {fee:.0f} fee).")
    db.add(Transaction(reference=reference, user_id=user.id, tx_type="WITHDRAWAL", amount_kes=amount, fee_kes=fee,
                       status="PENDING", note=f"{'M-Pesa' if body.provider == 'MPESA' else 'Airtel Money'} {phone}"))
    db.commit()

    try:
        recipient = paystack("POST", "/transferrecipient", {"type": "mobile_money", "name": user.name, "account_number": phone,
                                                             "bank_code": BANK_CODES[body.provider], "currency": "KES"})
    except PaystackError as e:
        refund_withdrawal(db, reference)
        raise HTTPException(502, f"Payout rejected: {e}. Your balance was restored.")
    except HTTPException:
        refund_withdrawal(db, reference)
        raise

    try:
        result = paystack("POST", "/transfer", {"source": "balance", "amount": subunits(amount), "recipient": recipient["recipient_code"],
                                                 "reason": f"Bookshop wallet withdrawal ({user.name})", "reference": reference, "currency": "KES"})
    except PaystackError as e:
        if e.ambiguous:
            log.error("Ambiguous payout result for %s: %s", reference, e)
            return {"status": "PENDING", "reference": reference, "message": "Your withdrawal is being confirmed. Check your history shortly."}
        refund_withdrawal(db, reference)
        raise HTTPException(502, f"Payout rejected: {e}. Your balance was restored.")

    status = (result.get("status") or "").lower()
    if status == "otp":
        refund_withdrawal(db, reference)
        raise HTTPException(502, "Payout needs OTP approval. Disable OTP for transfers in your Paystack dashboard. Your balance was restored.")
    if status == "success":
        db.query(Transaction).filter(Transaction.reference == reference, Transaction.status == "PENDING").update(
            {Transaction.status: "COMPLETED"}, synchronize_session=False)
        db.commit()
    elif status in ("failed", "reversed"):
        refund_withdrawal(db, reference)
        raise HTTPException(502, "Payout failed. Your balance was restored.")
    return {"status": "COMPLETED" if status == "success" else "PENDING", "reference": reference,
            "amount_kes": amount, "fee_kes": fee, "total_deducted_kes": total}

# --------------------------------------------------------------------------- #
# Health + home page
# --------------------------------------------------------------------------- #
@app.get("/api/health")
def health():
    return {"app": "Bookshop Kenya API", "status": "ok"}


PAGE = next((p for p in (_HERE / "static" / "index.html", _HERE / "public" / "index.html") if p.exists()), None)

try:
    from page_html import HTML as PAGE_HTML   # the page embedded in Python, so Vercel always bundles it
except ImportError:
    PAGE_HTML = None


@app.get("/", include_in_schema=False)
def home():
    if PAGE:
        return FileResponse(PAGE)
    if PAGE_HTML:
        return HTMLResponse(PAGE_HTML)
    return {"app": "Bookshop Kenya API", "status": "ok"}

# =========================================================================== #
#  RUN LOCALLY (from C:\PAYMENTS2, the project root)
#     python -m uvicorn main:app --reload --port 8001
#     then open http://127.0.0.1:8001/
#  Keys come from .env (root) or backend2/.env. Set FRONTEND_CALLBACK_URL=http://127.0.0.1:8001/
# =========================================================================== #
