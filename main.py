"""
Bookshop Kenya – FastAPI backend (SQLite + SQLAlchemy + Paystack Kenya).

Run instructions are at the bottom of this file.
"""
import hashlib
import hmac
import logging
import math
import os
import re
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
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
VERCEL_URL = os.getenv("VERCEL_URL", "")
DEFAULT_CALLBACK_URL = f"https://{VERCEL_URL}/" if VERCEL_URL else "http://127.0.0.1:5500/frontend2/index.html"
FRONTEND_CALLBACK_URL = os.getenv("FRONTEND_CALLBACK_URL", DEFAULT_CALLBACK_URL)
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
# Used only to "gross up" the charge when the buyer chooses to pay the fee.
EST_FEE_RATE = {"ALL": 0.038, "MOBILE_MONEY": 0.015, "CARD": 0.038}
BANK_CODES = {"MPESA": "MPESA", "AIRTEL": "ATLKE"}
SEED_MEMBERS = ["Alex", "Brian", "Chloe", "David", "Eva", "Faith"]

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
    email = Column(String, unique=True, nullable=False)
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
    with SessionLocal() as db:
        if db.query(User).count() == 0:
            for name in SEED_MEMBERS:
                db.add(User(name=name, email=f"{name.lower()}@bookshop.co.ke", balance_kes=0.0))
            db.commit()
            log.info("Seeded %d members", len(SEED_MEMBERS))


@asynccontextmanager
async def lifespan(app: FastAPI):
    if engine is None:
        log.error("DATABASE_URL is not set. Wallet and payment API routes will be unavailable.")
    else:
        init_db()
    if not PAYSTACK_SECRET_KEY:
        log.warning("PAYSTACK_SECRET_KEY is not set – payments and withdrawals will fail until you add it to .env")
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
    _origin(FRONTEND_CALLBACK_URL),
}
allowed_origins |= {o.strip() for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip()}
allowed_origins.discard("")

app.add_middleware(
    CORSMiddleware,
    allow_origins=sorted(allowed_origins),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
class PaystackError(Exception):
    """`ambiguous=True` means we can't tell whether Paystack acted (timeout, 5xx, bad JSON)."""
    def __init__(self, message: str, ambiguous: bool = False):
        super().__init__(message)
        self.ambiguous = ambiguous


def paystack(method: str, path: str, payload: Optional[dict] = None) -> dict:
    if not PAYSTACK_SECRET_KEY:
        raise HTTPException(500, "Server is missing PAYSTACK_SECRET_KEY. Add it to backend2/.env and restart.")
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
    # Paystack references: lowercase letters, digits, "-", "_" ; 16-50 chars.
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


def get_user_or_404(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, f"Member {user_id} not found.")
    return user


def credit(db: Session, user_id: int, amount: float):
    db.query(User).filter(User.id == user_id).update(
        {User.balance_kes: User.balance_kes + amount}, synchronize_session=False)


def debit_if_enough(db: Session, user_id: int, amount: float) -> bool:
    """Atomic single-statement debit: succeeds only if the balance covers `amount`."""
    rows = db.query(User).filter(User.id == user_id, User.balance_kes >= amount).update(
        {User.balance_kes: User.balance_kes - amount}, synchronize_session=False)
    return rows == 1


def refund_withdrawal(db: Session, reference: str, from_statuses=("PENDING",), new_status="FAILED") -> bool:
    """Idempotently return amount + fee to the user. Only the first caller wins the status flip."""
    tx = db.query(Transaction).filter(Transaction.reference == reference, Transaction.tx_type == "WITHDRAWAL").first()
    if not tx:
        return False
    rows = db.query(Transaction).filter(
        Transaction.id == tx.id, Transaction.status.in_(from_statuses)
    ).update({Transaction.status: new_status}, synchronize_session=False)
    if rows == 1:
        credit(db, tx.user_id, round(tx.amount_kes + tx.fee_kes, 2))
    db.commit()
    return rows == 1


def serialize_user(u: User) -> dict:
    return {"id": u.id, "name": u.name, "email": u.email, "balance_kes": round(u.balance_kes, 2)}


def serialize_txs(db: Session, txs: list) -> list:
    # Find the other side of each member transfer so the UI can show "To X" / "From X".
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
            "id": t.id, "reference": t.reference, "user_id": t.user_id, "tx_type": t.tx_type,
            "type": "TRANSFER" if t.tx_type.startswith("TRANSFER") else t.tx_type,  # what the frontend filters on
            "amount_kes": round(t.amount_kes, 2), "fee_kes": round(t.fee_kes, 2),
            "status": t.status, "note": t.note or "",
            "created_at": t.created_at.isoformat() + "Z",
        }
        if t.tx_type in ("TRANSFER_OUT", "TRANSFER_IN"):
            base = t.reference.rsplit("_", 1)[0]
            other = siblings.get(base + ("_in" if t.tx_type == "TRANSFER_OUT" else "_out"))
            d["sender_id"] = t.user_id if t.tx_type == "TRANSFER_OUT" else other
            d["recipient_id"] = other if t.tx_type == "TRANSFER_OUT" else t.user_id
        out.append(d)
    return out

# --------------------------------------------------------------------------- #
# Schemas
# --------------------------------------------------------------------------- #
class DepositIn(BaseModel):
    user_id: int
    amount_kes: float = Field(ge=MIN_DEPOSIT_KES)
    item_name: str = Field(min_length=1, max_length=120)
    payment_channel: Literal["ALL", "MOBILE_MONEY", "CARD"] = "ALL"
    pass_fee_to_payer: bool = False  # optional: buyer pays the processing fee on top

    @field_validator("amount_kes")
    @classmethod
    def amount_must_be_finite(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("amount_kes must be a finite number")
        return value


class TransferIn(BaseModel):
    sender_id: int
    recipient_id: int
    amount_kes: float = Field(gt=0)
    note: str = Field(default="", max_length=80)

    @field_validator("amount_kes")
    @classmethod
    def amount_must_be_finite(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("amount_kes must be a finite number")
        return value


class WithdrawIn(BaseModel):
    user_id: int
    amount_kes: float = Field(ge=MIN_WITHDRAW_KES)
    phone_number: str
    provider: Literal["MPESA", "AIRTEL"]

    @field_validator("amount_kes")
    @classmethod
    def amount_must_be_finite(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("amount_kes must be a finite number")
        return value

# --------------------------------------------------------------------------- #
# 1. Users
# --------------------------------------------------------------------------- #
@app.get("/api/users")
def list_users(db: Session = Depends(get_db)):
    return [serialize_user(u) for u in db.query(User).order_by(User.id).all()]

# --------------------------------------------------------------------------- #
# 2. Transactions
# --------------------------------------------------------------------------- #
@app.get("/api/transactions/{user_id}")
def list_transactions(user_id: int, db: Session = Depends(get_db)):
    get_user_or_404(db, user_id)
    txs = db.query(Transaction).filter(Transaction.user_id == user_id) \
        .order_by(Transaction.created_at.desc(), Transaction.id.desc()).all()
    return serialize_txs(db, txs)

# --------------------------------------------------------------------------- #
# 3. Deposit (Paystack initialize)
# --------------------------------------------------------------------------- #
@app.post("/api/deposit/initialize")
def initialize_deposit(body: DepositIn, db: Session = Depends(get_db)):
    user = get_user_or_404(db, body.user_id)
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
            "metadata": {"user_id": user.id, "item_name": body.item_name,
                         "payment_channel": body.payment_channel, "fee_passed_to_payer": body.pass_fee_to_payer},
        })
    except PaystackError as e:
        raise HTTPException(502, f"Paystack error: {e}")
    db.add(Transaction(reference=reference, user_id=user.id, tx_type="DEPOSIT", amount_kes=amount,
                       fee_kes=0.0, status="PENDING", note=body.item_name))
    db.commit()
    return {"authorization_url": data["authorization_url"], "reference": reference}

# --------------------------------------------------------------------------- #
# 4. Paystack webhook
# --------------------------------------------------------------------------- #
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
            tx = db.query(Transaction).filter(Transaction.reference == reference, Transaction.tx_type == "DEPOSIT").first()
            if not tx:
                log.warning("charge.success for unknown reference %s", reference)
                return
            paid = round((data.get("amount") or 0) / 100, 2)
            fee = round((data.get("fees") or 0) / 100, 2)
            net = round(paid - fee, 2)
            # The status flip is the idempotency lock: only the first webhook gets rows == 1.
            rows = db.query(Transaction).filter(Transaction.id == tx.id, Transaction.status == "PENDING").update(
                {Transaction.status: "COMPLETED", Transaction.amount_kes: paid, Transaction.fee_kes: fee},
                synchronize_session=False)
            if rows == 1:
                credit(db, tx.user_id, net)
                log.info("Credited KES %.2f to user %s (ref %s, fee %.2f)", net, tx.user_id, reference, fee)
            db.commit()

        elif kind == "transfer.success":
            db.query(Transaction).filter(Transaction.reference == reference, Transaction.tx_type == "WITHDRAWAL",
                                         Transaction.status == "PENDING").update(
                {Transaction.status: "COMPLETED"}, synchronize_session=False)
            db.commit()

        elif kind == "transfer.failed":
            refund_withdrawal(db, reference, ("PENDING",), "FAILED")

        elif kind == "transfer.reversed":
            refund_withdrawal(db, reference, ("PENDING", "COMPLETED"), "REVERSED")


@app.post("/api/webhooks/paystack")
async def paystack_webhook(request: Request):
    raw = await request.body()
    signature = request.headers.get("x-paystack-signature", "")
    expected = hmac.new(PAYSTACK_SECRET_KEY.encode(), raw, hashlib.sha512).hexdigest()
    if not PAYSTACK_SECRET_KEY or not hmac.compare_digest(expected, signature):
        raise HTTPException(401, "Invalid signature.")
    if SessionLocal is None:
        raise HTTPException(503, "Database is not configured. Set DATABASE_URL to a persistent PostgreSQL database.")
    try:
        event = await request.json()
    except ValueError:
        raise HTTPException(400, "Invalid JSON.")
    await run_in_threadpool(process_paystack_event, event)
    return {"status": "ok"}

# --------------------------------------------------------------------------- #
# 5. Member-to-member transfer (zero fee, atomic)
# --------------------------------------------------------------------------- #
@app.post("/api/transfer")
def transfer(body: TransferIn, db: Session = Depends(get_db)):
    if body.sender_id == body.recipient_id:
        raise HTTPException(400, "You cannot send money to yourself.")
    sender = get_user_or_404(db, body.sender_id)
    recipient = get_user_or_404(db, body.recipient_id)
    amount = round(body.amount_kes, 2)
    try:
        if not debit_if_enough(db, sender.id, amount):
            db.rollback()
            raise HTTPException(400, "Insufficient balance.")
        credit(db, recipient.id, amount)
        base = new_ref("trf")
        note = body.note.strip()
        db.add(Transaction(reference=f"{base}_out", user_id=sender.id, tx_type="TRANSFER_OUT", amount_kes=amount,
                           fee_kes=0.0, status="COMPLETED", note=note or f"To {recipient.name}"))
        db.add(Transaction(reference=f"{base}_in", user_id=recipient.id, tx_type="TRANSFER_IN", amount_kes=amount,
                           fee_kes=0.0, status="COMPLETED", note=note or f"From {sender.name}"))
        db.commit()  # debit, credit and both records land together or not at all
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        log.exception("Transfer failed")
        raise HTTPException(500, "Transfer failed. Nothing was deducted.")
    return {"status": "COMPLETED", "reference": base, "amount_kes": amount}

# --------------------------------------------------------------------------- #
# 6. Withdraw to M-Pesa / Airtel Money
# --------------------------------------------------------------------------- #
@app.post("/api/withdraw")
def withdraw(body: WithdrawIn, db: Session = Depends(get_db)):
    user = get_user_or_404(db, body.user_id)
    phone = normalize_phone(body.phone_number)
    amount = round(body.amount_kes, 2)
    fee = payout_fee(amount)
    total = round(amount + fee, 2)
    reference = new_ref("wd")

    # Deduct FIRST (atomic, conditional) so concurrent requests can't spend the same money twice.
    if not debit_if_enough(db, user.id, total):
        db.rollback()
        raise HTTPException(400, f"Insufficient balance. You need KES {total:,.2f} (amount + KES {fee:.0f} fee).")
    db.add(Transaction(reference=reference, user_id=user.id, tx_type="WITHDRAWAL", amount_kes=amount, fee_kes=fee,
                       status="PENDING", note=f"{'M-Pesa' if body.provider == 'MPESA' else 'Airtel Money'} {phone}"))
    db.commit()

    # Step 1: create recipient. No money has moved yet, so any failure is safe to refund.
    try:
        recipient = paystack("POST", "/transferrecipient", {
            "type": "mobile_money", "name": user.name, "account_number": phone,
            "bank_code": BANK_CODES[body.provider], "currency": "KES",
        })
    except PaystackError as e:
        refund_withdrawal(db, reference)
        raise HTTPException(502, f"Payout rejected: {e}. Your balance was restored.")
    except HTTPException:
        refund_withdrawal(db, reference)
        raise

    # Step 2: initiate transfer.
    try:
        result = paystack("POST", "/transfer", {
            "source": "balance", "amount": subunits(amount), "recipient": recipient["recipient_code"],
            "reason": f"Bookshop wallet withdrawal ({user.name})", "reference": reference, "currency": "KES",
        })
    except PaystackError as e:
        if e.ambiguous:
            # We can't tell if Paystack sent the money. Don't refund; the webhook will settle it.
            log.error("Ambiguous payout result for %s: %s", reference, e)
            return {"status": "PENDING", "reference": reference,
                    "message": "Your withdrawal is being confirmed. Check your history shortly."}
        refund_withdrawal(db, reference)
        raise HTTPException(502, f"Payout rejected: {e}. Your balance was restored.")

    status = (result.get("status") or "").lower()
    if status == "otp":
        # Paystack is waiting for an OTP that will never be entered, so the payout won't run.
        refund_withdrawal(db, reference)
        raise HTTPException(502, "Payout needs OTP approval. Disable OTP for transfers in your Paystack dashboard. Your balance was restored.")
    if status == "success":
        db.query(Transaction).filter(Transaction.reference == reference, Transaction.status == "PENDING").update(
            {Transaction.status: "COMPLETED"}, synchronize_session=False)
        db.commit()
    elif status in ("failed", "reversed"):
        refund_withdrawal(db, reference)
        raise HTTPException(502, "Payout failed. Your balance was restored.")
    # "pending"/"received": stays PENDING until the transfer.success / transfer.failed webhook arrives.

    return {"status": "COMPLETED" if status == "success" else "PENDING", "reference": reference,
            "amount_kes": amount, "fee_kes": fee, "total_deducted_kes": total}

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


from pathlib import Path
from fastapi.responses import FileResponse

_HERE = Path(__file__).resolve().parent
PAGE = next(
    (p for p in (
        _HERE / "static" / "index.html",
        _HERE.parent / "static" / "index.html",
        _HERE / "public" / "index.html",
        _HERE.parent / "public" / "index.html",
    ) if p.exists()),
    None,
)

from fastapi.responses import HTMLResponse

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from page_html import HTML as PAGE_HTML
except Exception:
    PAGE_HTML = None


@app.get("/", include_in_schema=False)
def home():
    if PAGE_HTML:
        return HTMLResponse(PAGE_HTML)
    if PAGE:
        return FileResponse(PAGE)
    return {"app": "Bookshop Kenya API", "status": "ok"}

# =========================================================================== #
#  HOW TO RUN (from the project root, next to frontend2/ and backend2/)
# =========================================================================== #
#  1. Install dependencies
#       cd backend2
#       python -m venv .venv
#       source .venv/bin/activate          # Windows: .venv\Scripts\activate
#       pip install -r requirements.txt
#
#  2. Configure keys
#       copy env.example .env               # Windows
#       # edit .env and paste your Paystack TEST keys
#
#  3. Start the API  (docs at http://127.0.0.1:8000/docs)
#       uvicorn main:app --reload --host 127.0.0.1 --port 8000
#
#  4. Serve the frontend from the PROJECT ROOT so the callback URL in .env works
#       cd ..
#       python -m http.server 5500
#       # open http://127.0.0.1:5500/frontend2/index.html
#
#  5. Expose the webhook so Paystack can reach your laptop (needed to credit balances)
#       ngrok http 8000
#       # copy the https URL, e.g. https://abcd-1234.ngrok-free.app
#       # Paystack Dashboard > Settings > API Keys & Webhooks > Test Webhook URL:
#       #   https://abcd-1234.ngrok-free.app/api/webhooks/paystack
#
#  Notes
#   - Payouts: turn OFF "Confirm transfers before sending" (OTP) under Settings > Preferences,
#     and make sure your Paystack Kenya balance can cover the transfer.
#   - Going live: swap in live keys, set FRONTEND_CALLBACK_URL and ALLOWED_ORIGINS to your
#     real domain, and set the Live Webhook URL to https://your-domain/api/webhooks/paystack.
# =========================================================================== #

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
