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

@app.get('/', include_in_schema=False)
def serve_ui():
    return HTMLResponse('<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="UTF-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>Bookshop Kenya – Books & Study Guides</title>\n<script src="https://cdn.tailwindcss.com"></script>\n<link rel="preconnect" href="https://fonts.googleapis.com">\n<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>\n<link href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:wght@500;700;800&family=DM+Sans:wght@400;500;700&display=swap" rel="stylesheet">\n<script>\ntailwind.config = { theme: { extend: {\n  fontFamily: { display: [\'"Bricolage Grotesque"\', \'sans-serif\'], sans: [\'"DM Sans"\', \'system-ui\', \'sans-serif\'] },\n  colors: { forest: { 50:\'#eef5f0\', 100:\'#d9e9de\', 600:\'#1f6b4a\', 700:\'#17543a\', 800:\'#12402d\', 900:\'#0c2b1f\' }, saffron: { 400:\'#f5b82e\', 500:\'#e8a508\' }, paper:\'#f7f8f4\' }\n}}}\n</script>\n<style>\n  body { background:#f7f8f4; color:#16231c; }\n  .spine { border-left: 10px solid var(--c); }\n  .spinner { width:18px; height:18px; border:2px solid currentColor; border-right-color:transparent; border-radius:50%; animation:spin .7s linear infinite; display:inline-block; }\n  @keyframes spin { to { transform:rotate(360deg) } }\n  @keyframes toastIn { from { opacity:0; transform:translateX(16px) } to { opacity:1; transform:none } }\n  .toast { animation: toastIn .25s ease-out; }\n  @media (prefers-reduced-motion: reduce) { .spinner, .toast { animation-duration:1.5s } }\n  :focus-visible { outline:3px solid #e8a508; outline-offset:2px; }\n  .field { width:100%; border:1px solid #c9d3cc; border-radius:.5rem; padding:.6rem .75rem; background:#fff; }\n  .field:focus { border-color:#1f6b4a; outline:none; box-shadow:0 0 0 3px #d9e9de; }\n  label.lbl { display:block; font-size:.85rem; font-weight:700; margin-bottom:.25rem; }\n</style>\n</head>\n<body class="font-sans antialiased">\n\n<!-- Toasts & global loader -->\n<div id="toasts" class="fixed top-4 right-4 z-[100] flex flex-col gap-2 w-[calc(100%-2rem)] max-w-sm" role="status" aria-live="polite"></div>\n<div id="loader" class="hidden fixed inset-0 z-[90] bg-forest-900/40 items-center justify-center">\n  <div class="bg-white rounded-xl px-5 py-4 flex items-center gap-3 text-forest-800 font-medium shadow-xl"><span class="spinner"></span><span id="loaderText">Working…</span></div>\n</div>\n\n<!-- Header -->\n<header class="bg-forest-800 text-white sticky top-0 z-40">\n  <div class="max-w-6xl mx-auto px-4 py-3 flex flex-wrap items-center gap-x-6 gap-y-2">\n    <a href="#top" class="flex items-center gap-2 font-display font-extrabold text-2xl">\n      <svg class="w-8 h-8 text-saffron-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V3H6.5A2.5 2.5 0 0 0 4 5.5v14Z"/><path d="M8 7h8M8 11h5"/><path d="M6.5 17H20v4H6.5a2.5 2.5 0 0 1 0-4Z"/></svg>\n      Bookshop\n    </a>\n    <nav class="flex gap-5 text-sm font-medium order-3 md:order-none w-full md:w-auto">\n      <a class="hover:text-saffron-400" href="#catalog">Catalog</a>\n      <a class="hover:text-saffron-400" href="#wallet">Member Wallet</a>\n      <a class="hover:text-saffron-400" href="#guide">Payment Guide</a>\n    </nav>\n    <div class="ml-auto flex items-center gap-2 text-sm">\n      <label for="memberSelect" class="hidden sm:block text-forest-100">Shopping as</label>\n      <select id="memberSelect" class="text-forest-900 rounded-md px-3 py-1.5 font-medium min-w-[9rem]"><option>Loading…</option></select>\n    </div>\n  </div>\n</header>\n\n<!-- Payment confirmation banner -->\n<div id="payBanner" class="hidden bg-saffron-400 text-forest-900">\n  <div class="max-w-6xl mx-auto px-4 py-3 flex items-start gap-3">\n    <div class="flex-1"><strong>Payment received by Paystack.</strong> <span id="payBannerText"></span></div>\n    <button id="payBannerClose" class="font-bold px-2" aria-label="Dismiss">✕</button>\n  </div>\n</div>\n\n<main id="top">\n  <!-- Hero -->\n  <section class="bg-forest-900 text-white">\n    <div class="max-w-6xl mx-auto px-4 py-12 md:py-16 grid md:grid-cols-5 gap-8 items-center">\n      <div class="md:col-span-3">\n        <h1 class="font-display font-extrabold text-4xl md:text-5xl leading-tight">Books and study guides, paid for the way you already pay.</h1>\n        <p class="mt-4 text-forest-100 max-w-xl text-lg">Buy with M-Pesa, Airtel Money or card. Top up your wallet, send money to other members free, and withdraw to your phone.</p>\n        <div class="mt-6 flex flex-wrap gap-3">\n          <a href="#catalog" class="bg-saffron-400 text-forest-900 font-bold px-5 py-2.5 rounded-lg hover:bg-saffron-500">Browse the catalog</a>\n          <a href="#wallet" class="border border-forest-100/40 px-5 py-2.5 rounded-lg hover:bg-white/10">Open my wallet</a>\n        </div>\n      </div>\n      <div class="md:col-span-2 hidden md:flex justify-end" aria-hidden="true">\n        <div class="flex items-end gap-2 h-44">\n          <div class="w-10 h-40 rounded-sm bg-saffron-400"></div><div class="w-12 h-44 rounded-sm bg-forest-600"></div>\n          <div class="w-9 h-36 rounded-sm bg-white"></div><div class="w-11 h-44 rounded-sm bg-[#b4442f]"></div><div class="w-10 h-32 rounded-sm bg-forest-100"></div>\n        </div>\n      </div>\n    </div>\n  </section>\n\n  <!-- Catalog -->\n  <section id="catalog" class="max-w-6xl mx-auto px-4 py-12 scroll-mt-16">\n    <h2 class="font-display font-bold text-3xl">Catalog</h2>\n    <p class="text-slate-600 mt-1">Prices in Kenyan shillings. Digital copies are delivered after payment is confirmed.</p>\n    <div id="catalogGrid" class="mt-6 grid gap-5 sm:grid-cols-2 lg:grid-cols-4"></div>\n  </section>\n\n  <!-- Wallet -->\n  <section id="wallet" class="bg-white border-y border-slate-200 scroll-mt-16">\n    <div class="max-w-6xl mx-auto px-4 py-12">\n      <div class="flex flex-wrap items-end justify-between gap-4">\n        <div>\n          <h2 class="font-display font-bold text-3xl">Member wallet</h2>\n          <p class="text-slate-600 mt-1">Signed in as <strong id="walletName">…</strong></p>\n        </div>\n        <div class="bg-forest-800 text-white rounded-xl px-6 py-4 min-w-[15rem]">\n          <div class="text-sm text-forest-100">Available balance</div>\n          <div class="font-display font-extrabold text-4xl" id="balance">KES —</div>\n        </div>\n      </div>\n\n      <div class="mt-8 grid lg:grid-cols-2 gap-6">\n        <!-- Transfer -->\n        <form id="transferForm" class="border border-slate-200 rounded-xl p-5 bg-paper" novalidate>\n          <h3 class="font-display font-bold text-xl">Send to member</h3>\n          <p class="text-sm text-slate-600 mb-4">Instant and free between Bookshop members.</p>\n          <div class="space-y-3">\n            <div><label class="lbl" for="tRecipient">Recipient</label><select id="tRecipient" class="field"></select></div>\n            <div><label class="lbl" for="tAmount">Amount (KES)</label><input id="tAmount" type="number" min="1" step="1" class="field" placeholder="e.g. 500"></div>\n            <div><label class="lbl" for="tNote">Note</label><input id="tNote" type="text" maxlength="80" class="field" placeholder="Shared study guide"></div>\n          </div>\n          <button class="mt-4 w-full bg-forest-700 hover:bg-forest-800 text-white font-bold py-2.5 rounded-lg flex items-center justify-center gap-2" id="tBtn">Send money</button>\n        </form>\n\n        <!-- Withdraw -->\n        <form id="withdrawForm" class="border border-slate-200 rounded-xl p-5 bg-paper" novalidate>\n          <h3 class="font-display font-bold text-xl">Withdraw to M-Pesa or Airtel Money</h3>\n          <p class="text-sm text-slate-600 mb-4">Paystack charges a flat payout fee on top of your amount.</p>\n          <div class="space-y-3">\n            <div class="grid grid-cols-2 gap-3">\n              <div><label class="lbl" for="wProvider">Send to</label><select id="wProvider" class="field"><option value="MPESA">M-Pesa</option><option value="AIRTEL">Airtel Money</option></select></div>\n              <div><label class="lbl" for="wAmount">Amount (KES)</label><input id="wAmount" type="number" min="51" step="1" class="field" placeholder="Min 51"></div>\n            </div>\n            <div><label class="lbl" for="wPhone">Phone number</label><input id="wPhone" type="tel" inputmode="tel" class="field" placeholder="07XXXXXXXX or 2547XXXXXXXX"></div>\n          </div>\n          <dl class="mt-4 text-sm bg-white border border-slate-200 rounded-lg p-3 space-y-1">\n            <div class="flex justify-between"><dt>Payout fee</dt><dd id="wFee" class="font-medium">KES 0</dd></div>\n            <div class="flex justify-between border-t pt-1"><dt class="font-bold">Total deducted from wallet</dt><dd id="wTotal" class="font-bold">KES 0</dd></div>\n          </dl>\n          <p class="text-xs text-slate-500 mt-2">Fee: KES 20 for amounts up to 1,500; KES 40 above that.</p>\n          <button class="mt-3 w-full bg-saffron-400 hover:bg-saffron-500 text-forest-900 font-bold py-2.5 rounded-lg flex items-center justify-center gap-2" id="wBtn">Withdraw</button>\n        </form>\n      </div>\n\n      <!-- History -->\n      <div class="mt-10">\n        <div class="flex flex-wrap items-center justify-between gap-3">\n          <h3 class="font-display font-bold text-xl">Transaction history</h3>\n          <div id="filters" class="flex gap-1 text-sm" role="group" aria-label="Filter transactions"></div>\n        </div>\n        <div class="mt-3 overflow-x-auto border border-slate-200 rounded-xl">\n          <table class="w-full text-sm min-w-[640px]">\n            <thead class="bg-forest-50 text-left"><tr><th class="p-3">Date</th><th class="p-3">Type</th><th class="p-3">Details</th><th class="p-3 text-right">Amount</th><th class="p-3">Status</th></tr></thead>\n            <tbody id="txBody"></tbody>\n          </table>\n        </div>\n      </div>\n    </div>\n  </section>\n\n  <!-- Payment guide -->\n  <section id="guide" class="max-w-6xl mx-auto px-4 py-12 scroll-mt-16">\n    <h2 class="font-display font-bold text-3xl">Payment guide</h2>\n    <div class="mt-6 grid md:grid-cols-3 gap-5">\n      <div class="border-l-4 border-forest-600 bg-white p-5 rounded-r-xl"><h3 class="font-bold">M-Pesa or Airtel prompt</h3><p class="text-sm mt-2 text-slate-700">Choose Mobile Money, enter your number on Paystack, and approve the prompt on your phone.</p></div>\n      <div class="border-l-4 border-saffron-500 bg-white p-5 rounded-r-xl"><h3 class="font-bold">No SIM in your phone? (Kenya)</h3><p class="text-sm mt-2 text-slate-700">Choose Mobile Money, then use the Paybill and Account Number on the next screen inside your M-Pesa or MyAirtel app over Wi-Fi.</p></div>\n      <div class="border-l-4 border-[#b4442f] bg-white p-5 rounded-r-xl"><h3 class="font-bold">Outside Kenya</h3><p class="text-sm mt-2 text-slate-700">Choose Card. Pay with a bank card, Apple Pay, Google Pay, or a free virtual Visa/Mastercard from your MTN MoMo or Orange Money app.</p></div>\n    </div>\n  </section>\n</main>\n\n<!-- Footer -->\n<footer class="bg-forest-900 text-forest-100">\n  <div class="max-w-6xl mx-auto px-4 py-10 grid md:grid-cols-3 gap-8">\n    <div>\n      <div class="font-display font-extrabold text-xl text-white">Bookshop Kenya</div>\n      <p class="mt-2 text-sm">Made in Nairobi for readers, founders and builders across Africa and beyond. Questions? hello@bookshop.co.ke</p>\n    </div>\n    <div class="text-sm">\n      <div class="font-bold text-white mb-2">Legal</div>\n      <ul class="space-y-1">\n        <li><button data-legal="terms" class="hover:text-saffron-400 underline-offset-2 hover:underline">Terms of Service</button></li>\n        <li><button data-legal="privacy" class="hover:text-saffron-400 underline-offset-2 hover:underline">Privacy Policy</button></li>\n        <li><button data-legal="refund" class="hover:text-saffron-400 underline-offset-2 hover:underline">Refund Policy</button></li>\n      </ul>\n    </div>\n    <div class="text-sm"><div class="font-bold text-white mb-2">Payments</div><p>Secured by Paystack. We never see or store your card or M-Pesa PIN.</p></div>\n  </div>\n  <div class="border-t border-white/10 text-center text-xs py-4">© <span id="year"></span> Bookshop Kenya. All rights reserved.</div>\n</footer>\n\n<!-- Modal shell -->\n<div id="modal" class="hidden fixed inset-0 z-[80] bg-forest-900/60 items-center justify-center p-4" role="dialog" aria-modal="true">\n  <div class="bg-white rounded-2xl w-full max-w-lg max-h-[90vh] overflow-y-auto shadow-2xl">\n    <div class="flex items-center justify-between p-5 border-b sticky top-0 bg-white">\n      <h3 id="modalTitle" class="font-display font-bold text-xl"></h3>\n      <button id="modalClose" class="text-2xl leading-none px-2" aria-label="Close">×</button>\n    </div>\n    <div id="modalBody" class="p-5"></div>\n  </div>\n</div>\n\n<script>\n/* ============ CONFIG ============ */\nconst API_BASE = ["localhost", "127.0.0.1"].includes(location.hostname) ? "http://127.0.0.1:8001" : "";\nconst KES_PER_USD = 129;\nconst MIN_CUSTOM = 50, MIN_WITHDRAW = 51;\nconst FEE_RATE = { MOBILE_MONEY: 0.015, CARD: 0.038 };\n\nconst BOOKS = [\n  { id:"startup", title:"Kenyan Business Startup Guide", blurb:"Register, fund and grow a company in Kenya, from KRA PIN to your first hire.", price:1000, color:"#1f6b4a" },\n  { id:"web", title:"Modern Web Development Handbook", blurb:"HTML, CSS, JavaScript and APIs with projects you can ship.", price:2000, color:"#e8a508" },\n  { id:"finance", title:"Personal Finance & Budgeting", blurb:"Budget on a variable income, save in SACCOs and money market funds.", price:500, color:"#b4442f" },\n  { id:"custom", title:"Custom Book Order / Gift Voucher", blurb:"Choose your own amount for a special order or a gift.", price:null, color:"#12402d" },\n];\n\n/* ============ STATE & HELPERS ============ */\nconst $ = (s, r = document) => r.querySelector(s);\nconst state = { users: [], userId: sessionStorage.getItem("bookshop_user_id"), txs: [], filter: "ALL" };\nconst kes = n => "KES " + Number(n || 0).toLocaleString("en-KE", { maximumFractionDigits: 2 });\nconst esc = s => String(s ?? "").replace(/[&<>"\']/g, c => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", \'"\':"&quot;", "\'":"&#39;" }[c]));\nconst bal = u => u ? (u.balance_kes ?? u.balance ?? 0) : 0;\nconst me = () => state.users.find(u => String(u.id) === String(state.userId));\nconst spinnerHTML = \'<span class="spinner"></span>\';\n\nfunction toast(msg, type = "success") {\n  const el = document.createElement("div");\n  const color = type === "error" ? "bg-[#fdeceb] border-[#b4442f] text-[#7a2314]" : type === "info" ? "bg-white border-slate-300" : "bg-forest-50 border-forest-600 text-forest-900";\n  el.className = `toast border-l-4 rounded-md shadow-lg px-4 py-3 text-sm ${color}`;\n  el.textContent = msg;\n  $("#toasts").appendChild(el);\n  setTimeout(() => el.remove(), type === "error" ? 7000 : 4500);\n}\nfunction showLoader(text) { $("#loaderText").textContent = text || "Working…"; $("#loader").classList.replace("hidden", "flex"); }\nfunction hideLoader() { $("#loader").classList.replace("flex", "hidden"); }\n\nasync function api(path, options = {}) {\n  let res;\n  try {\n    res = await fetch(API_BASE + path, { headers: { "Content-Type": "application/json" }, ...options });\n  } catch (e) {\n    throw new Error("Cannot reach the server. Check that the backend is running at " + API_BASE);\n  }\n  let data = null;\n  try { data = await res.json(); } catch (_) {}\n  if (!res.ok) {\n    let d = data && (data.detail ?? data.message ?? data.error);\n    if (Array.isArray(d)) d = d.map(x => (x.loc ? x.loc.slice(1).join(".") + ": " : "") + x.msg).join("; ");\n    throw new Error(d || `Request failed (${res.status})`);\n  }\n  return data;\n}\nasync function withButton(btn, label, fn) {\n  const orig = btn.innerHTML; btn.disabled = true; btn.classList.add("opacity-70");\n  btn.innerHTML = `${spinnerHTML}<span>${label}</span>`;\n  try { return await fn(); } finally { btn.disabled = false; btn.classList.remove("opacity-70"); btn.innerHTML = orig; }\n}\n\n/* ============ MODAL ============ */\nfunction openModal(title, html) {\n  $("#modalTitle").textContent = title; $("#modalBody").innerHTML = html;\n  $("#modal").classList.replace("hidden", "flex"); document.body.style.overflow = "hidden";\n}\nfunction closeModal() { $("#modal").classList.replace("flex", "hidden"); document.body.style.overflow = ""; }\n$("#modalClose").onclick = closeModal;\n$("#modal").addEventListener("click", e => { if (e.target.id === "modal") closeModal(); });\ndocument.addEventListener("keydown", e => { if (e.key === "Escape") closeModal(); });\n\n/* ============ USERS & SWITCHER ============ */\nasync function loadUsers() {\n  const data = await api("/api/users");\n  state.users = Array.isArray(data) ? data : (data.users || []);\n  if (!me() && state.users.length) { state.userId = String(state.users[0].id); sessionStorage.setItem("bookshop_user_id", state.userId); }\n  renderUsers();\n}\nfunction renderUsers() {\n  $("#memberSelect").innerHTML = state.users.map(u => `<option value="${esc(u.id)}" ${String(u.id) === String(state.userId) ? "selected" : ""}>${esc(u.name)}</option>`).join("");\n  const u = me();\n  $("#walletName").textContent = u ? u.name : "…";\n  $("#balance").textContent = u ? kes(bal(u)) : "KES —";\n  $("#tRecipient").innerHTML = state.users.filter(x => String(x.id) !== String(state.userId)).map(x => `<option value="${esc(x.id)}">${esc(x.name)}</option>`).join("");\n}\n$("#memberSelect").addEventListener("change", async e => {\n  state.userId = e.target.value; sessionStorage.setItem("bookshop_user_id", state.userId);\n  renderUsers(); toast(`Switched to ${me()?.name}`, "info"); await loadTransactions();\n});\n\n/* ============ TRANSACTIONS ============ */\nconst FILTERS = [["ALL","All"],["DEPOSIT","Deposits"],["TRANSFER","Transfers"],["WITHDRAWAL","Withdrawals"]];\nfunction renderFilters() {\n  $("#filters").innerHTML = FILTERS.map(([k, l]) => `<button data-f="${k}" class="px-3 py-1.5 rounded-full border ${state.filter === k ? "bg-forest-700 text-white border-forest-700" : "bg-white border-slate-300 hover:bg-forest-50"}">${l}</button>`).join("");\n}\n$("#filters").addEventListener("click", e => { const b = e.target.closest("[data-f]"); if (b) { state.filter = b.dataset.f; renderFilters(); renderTx(); } });\n\nfunction normType(t) {\n  const s = String(t.type || t.transaction_type || "").toUpperCase();\n  if (s.includes("DEPOSIT")) return "DEPOSIT";\n  if (s.includes("WITHDRAW")) return "WITHDRAWAL";\n  if (s.includes("TRANSFER")) return "TRANSFER";\n  return s || "OTHER";\n}\nfunction badge(status) {\n  const s = String(status || "").toUpperCase();\n  const cls = /SUCCESS|COMPLETED|PAID/.test(s) ? "bg-forest-100 text-forest-800" : /PEND|PROCESS/.test(s) ? "bg-[#fdf1cf] text-[#7a5600]" : /FAIL|REVERS|ABANDON/.test(s) ? "bg-[#fdeceb] text-[#7a2314]" : "bg-slate-100 text-slate-700";\n  return `<span class="px-2 py-0.5 rounded-full text-xs font-bold ${cls}">${esc(s || "—")}</span>`;\n}\nfunction renderTx() {\n  const rows = state.txs.filter(t => state.filter === "ALL" || normType(t) === state.filter);\n  if (!rows.length) { $("#txBody").innerHTML = `<tr><td colspan="5" class="p-6 text-center text-slate-500">No transactions yet. Buy a book or add funds to get started.</td></tr>`; return; }\n  $("#txBody").innerHTML = rows.map(t => {\n    const type = normType(t), uid = String(state.userId);\n    const outgoing = type === "WITHDRAWAL" || (type === "TRANSFER" && String(t.sender_id) === uid);\n    const sign = type === "DEPOSIT" || (type === "TRANSFER" && !outgoing) ? "+" : "−";\n    const nameOf = id => state.users.find(u => String(u.id) === String(id))?.name || id;\n    let detail = t.note || t.description || t.item_name || t.reference || "";\n    if (type === "TRANSFER") detail = (outgoing ? "To " + nameOf(t.recipient_id) : "From " + nameOf(t.sender_id)) + (t.note ? " – " + t.note : "");\n    const d = t.created_at || t.date || t.timestamp;\n    return `<tr class="border-t border-slate-100">\n      <td class="p-3 whitespace-nowrap text-slate-600">${d ? new Date(d).toLocaleString("en-KE", { dateStyle: "medium", timeStyle: "short" }) : "—"}</td>\n      <td class="p-3 font-medium">${type === "TRANSFER" ? "Member transfer" : type === "DEPOSIT" ? "Deposit" : type === "WITHDRAWAL" ? "Withdrawal" : esc(type)}</td>\n      <td class="p-3 text-slate-700">${esc(detail)}</td>\n      <td class="p-3 text-right font-bold whitespace-nowrap ${sign === "+" ? "text-forest-700" : "text-[#b4442f]"}">${sign} ${kes(t.amount_kes ?? t.amount)}</td>\n      <td class="p-3">${badge(t.status)}</td></tr>`;\n  }).join("");\n}\nasync function loadTransactions() {\n  if (!state.userId) return;\n  $("#txBody").innerHTML = `<tr><td colspan="5" class="p-6 text-center text-forest-700"><span class="spinner"></span> Loading history…</td></tr>`;\n  try {\n    const data = await api(`/api/transactions/${encodeURIComponent(state.userId)}`);\n    state.txs = Array.isArray(data) ? data : (data.transactions || []);\n    renderTx();\n  } catch (e) { $("#txBody").innerHTML = `<tr><td colspan="5" class="p-6 text-center text-[#b4442f]">${esc(e.message)}</td></tr>`; toast(e.message, "error"); }\n}\nasync function refreshAll() { await loadUsers(); await loadTransactions(); }\n\n/* ============ CATALOG ============ */\nfunction renderCatalog() {\n  $("#catalogGrid").innerHTML = BOOKS.map(b => `\n    <article class="bg-white rounded-xl border border-slate-200 overflow-hidden flex flex-col spine" style="--c:${b.color}">\n      <div class="p-5 flex-1 flex flex-col">\n        <h3 class="font-display font-bold text-lg leading-snug">${b.title}</h3>\n        <p class="text-sm text-slate-600 mt-2 flex-1">${b.blurb}</p>\n        ${b.price ? `<div class="mt-4 font-display font-extrabold text-2xl">${kes(b.price)}</div>\n          <div class="text-xs text-slate-500">≈ $${(b.price / KES_PER_USD).toFixed(2)} USD</div>` :\n        `<label class="lbl mt-4" for="customAmt">Amount (KES, min ${MIN_CUSTOM})</label>\n         <input id="customAmt" type="number" min="${MIN_CUSTOM}" step="1" class="field" placeholder="e.g. 750">\n         <div id="customUsd" class="text-xs text-slate-500 mt-1">≈ $0.00 USD (~1 USD = ${KES_PER_USD} KES)</div>`}\n        <button data-buy="${b.id}" class="mt-4 bg-forest-700 hover:bg-forest-800 text-white font-bold py-2.5 rounded-lg">Buy / Add Funds</button>\n      </div>\n    </article>`).join("");\n  $("#customAmt").addEventListener("input", e => { $("#customUsd").textContent = `≈ $${((+e.target.value || 0) / KES_PER_USD).toFixed(2)} USD (~1 USD = ${KES_PER_USD} KES)`; });\n}\n$("#catalogGrid").addEventListener("click", e => {\n  const btn = e.target.closest("[data-buy]"); if (!btn) return;\n  const b = BOOKS.find(x => x.id === btn.dataset.buy); let amount = b.price;\n  if (!amount) {\n    amount = parseFloat($("#customAmt").value);\n    if (!amount || amount < MIN_CUSTOM) { toast(`Enter an amount of at least KES ${MIN_CUSTOM}.`, "error"); $("#customAmt").focus(); return; }\n  }\n  openCheckout(b.title, amount);\n});\n\n/* ============ CHECKOUT ============ */\nfunction openCheckout(item, amount) {\n  if (!me()) return toast("Pick a member first.", "error");\n  openModal("Checkout", `\n    <div class="bg-forest-50 rounded-lg p-4 mb-4">\n      <div class="text-sm text-slate-600">${esc(item)}</div>\n      <div class="font-display font-extrabold text-3xl">${kes(amount)}</div>\n      <div class="text-xs text-slate-500">Paying as ${esc(me().name)} · ≈ $${(amount / KES_PER_USD).toFixed(2)} USD</div>\n    </div>\n    <fieldset class="mb-4"><legend class="lbl">Payment channel</legend>\n      <div class="grid grid-cols-3 gap-2 text-sm">\n        ${[["ALL","All options"],["MOBILE_MONEY","Mobile Money"],["CARD","Card"]].map(([v, l], i) => `\n        <label class="border rounded-lg p-2 text-center cursor-pointer has-[:checked]:border-forest-600 has-[:checked]:bg-forest-50 has-[:checked]:font-bold">\n          <input type="radio" name="chan" value="${v}" class="sr-only" ${i === 0 ? "checked" : ""}>${l}</label>`).join("")}\n      </div>\n    </fieldset>\n    <div class="border border-slate-200 rounded-lg p-3 text-sm mb-4">\n      <div class="flex justify-between"><span>Estimated processing fee</span><strong id="cFee"></strong></div>\n      <div class="flex justify-between mt-1"><span id="cTotalLbl">Total you pay</span><strong id="cTotal"></strong></div>\n      <label class="flex items-start gap-2 mt-3 cursor-pointer"><input id="cPass" type="checkbox" class="mt-1"><span>Pass the fee on to the payer (otherwise it is absorbed from the amount).</span></label>\n    </div>\n    <div class="border-l-4 border-saffron-500 bg-[#fff8e5] rounded-r-lg p-4 text-sm mb-5">\n      <div class="font-bold mb-2">Paying Without a SIM Prompt? (Virtual Card & App Guide)</div>\n      <p class="mb-2"><strong>In Kenya (M-Pesa / Airtel App without SIM):</strong> Select Mobile Money and use the manual Paybill + Account Number shown on the next screen inside your M-Pesa or MyAirtel App over Wi-Fi.</p>\n      <p><strong>Outside Kenya (MTN MoMo, Airtel Africa, Orange Money, or Abroad):</strong> Select <strong>Card</strong> and pay using a bank card, Apple/Google Pay, or a free <strong>Virtual Visa/Mastercard</strong> generated inside your MTN MoMo or Orange Money app. No physical SIM card or phone prompt required.</p>\n    </div>\n    <button id="cGo" class="w-full bg-forest-700 hover:bg-forest-800 text-white font-bold py-3 rounded-lg flex items-center justify-center gap-2">Proceed to Paystack</button>`);\n\n  const chan = () => $(\'input[name="chan"]:checked\').value;\n  const calc = () => {\n    const c = chan(), pass = $("#cPass").checked;\n    const lo = FEE_RATE[c] ?? FEE_RATE.MOBILE_MONEY, hi = FEE_RATE[c] ?? FEE_RATE.CARD;\n    $("#cFee").textContent = c === "ALL" ? `${kes(amount * lo)} – ${kes(amount * hi)} (~1.5% M-Pesa, ~3.8% card)` : `~${kes(amount * lo)} (~${(lo * 100).toFixed(1)}%)`;\n    $("#cTotalLbl").textContent = pass ? "Total you pay (amount + fee)" : "Total you pay";\n    $("#cTotal").textContent = pass ? (c === "ALL" ? `${kes(amount * (1 + lo))} – ${kes(amount * (1 + hi))}` : kes(amount * (1 + lo))) : kes(amount);\n  };\n  document.querySelectorAll(\'input[name="chan"], #cPass\').forEach(i => i.addEventListener("change", calc)); calc();\n\n  $("#cGo").onclick = () => withButton($("#cGo"), "Connecting to Paystack…", async () => {\n    try {\n      const data = await api("/api/deposit/initialize", { method: "POST", body: JSON.stringify({\n        user_id: isNaN(state.userId) ? state.userId : Number(state.userId),\n        amount_kes: amount, item_name: item, payment_channel: chan(),\n        pass_fee_to_payer: $("#cPass").checked   // extra optional flag; remove if your model rejects it\n      })});\n      if (!data.authorization_url) throw new Error("No payment link was returned by the server.");\n      toast("Redirecting to Paystack…", "info");\n      window.location.href = data.authorization_url;\n    } catch (e) { toast(e.message, "error"); throw e; }\n  }).catch(() => {});\n}\n\n/* ============ TRANSFER ============ */\n$("#transferForm").addEventListener("submit", async e => {\n  e.preventDefault();\n  const recipient = $("#tRecipient").value, amount = parseFloat($("#tAmount").value), note = $("#tNote").value.trim();\n  if (!recipient) return toast("Choose a recipient.", "error");\n  if (!amount || amount <= 0) return toast("Enter an amount greater than zero.", "error");\n  if (amount > bal(me())) return toast("That is more than your available balance.", "error");\n  const num = v => isNaN(v) ? v : Number(v);\n  await withButton($("#tBtn"), "Sending…", async () => {\n    try {\n      await api("/api/transfer", { method: "POST", body: JSON.stringify({ sender_id: num(state.userId), recipient_id: num(recipient), amount_kes: amount, note }) });\n      toast(`Sent ${kes(amount)} to ${state.users.find(u => String(u.id) === recipient)?.name}.`);\n      e.target.reset(); await refreshAll();\n    } catch (err) { toast(err.message, "error"); }\n  });\n});\n\n/* ============ WITHDRAW ============ */\nconst payoutFee = a => (a > 1500 ? 40 : 20);\nfunction updateWithdrawPreview() {\n  const a = parseFloat($("#wAmount").value) || 0;\n  $("#wFee").textContent = a ? kes(payoutFee(a)) : "KES 0";\n  $("#wTotal").textContent = a ? kes(a + payoutFee(a)) : "KES 0";\n}\n$("#wAmount").addEventListener("input", updateWithdrawPreview);\n$("#withdrawForm").addEventListener("submit", async e => {\n  e.preventDefault();\n  const amount = parseFloat($("#wAmount").value), phone = $("#wPhone").value.replace(/[\\s+-]/g, ""), provider = $("#wProvider").value;\n  if (!amount || amount < MIN_WITHDRAW) return toast(`Minimum withdrawal is KES ${MIN_WITHDRAW}.`, "error");\n  if (!/^(0[17]\\d{8}|254[17]\\d{8})$/.test(phone)) return toast("Enter a Kenyan number like 07XXXXXXXX or 2547XXXXXXXX.", "error");\n  const total = amount + payoutFee(amount);\n  if (total > bal(me())) return toast(`You need ${kes(total)} (amount + fee) but have ${kes(bal(me()))}.`, "error");\n  await withButton($("#wBtn"), "Processing…", async () => {\n    try {\n      await api("/api/withdraw", { method: "POST", body: JSON.stringify({ user_id: isNaN(state.userId) ? state.userId : Number(state.userId), provider, phone_number: phone, amount_kes: amount }) });\n      toast(`Withdrawal of ${kes(amount)} to ${provider === "MPESA" ? "M-Pesa" : "Airtel Money"} started.`);\n      e.target.reset(); updateWithdrawPreview(); await refreshAll();\n    } catch (err) { toast(err.message, "error"); }\n  });\n});\n\n/* ============ LEGAL ============ */\nconst LEGAL = {\n  terms: ["Terms of Service", `<p>By using Bookshop Kenya you agree to these terms.</p>\n    <p><strong>Accounts.</strong> Each member is responsible for activity under their name and wallet.</p>\n    <p><strong>Purchases.</strong> Prices are in Kenyan shillings (KES). A purchase is complete once Paystack confirms your payment. Digital books are for your personal use and may not be resold or shared publicly.</p>\n    <p><strong>Wallet.</strong> Transfers between members are free and instant. Withdrawals to M-Pesa or Airtel Money include a flat payout fee shown before you confirm.</p>\n    <p><strong>Conduct.</strong> Do not use Bookshop for fraud, money laundering or anything unlawful. We may suspend accounts that do.</p>\n    <p><strong>Governing law.</strong> These terms follow the laws of Kenya.</p>`],\n  privacy: ["Privacy Policy", `<p>We collect only what we need to run your account.</p>\n    <p><strong>What we keep:</strong> your name, wallet balance, transaction history and the phone number you give us for withdrawals.</p>\n    <p><strong>Payments:</strong> card and mobile money details are handled by Paystack. We never see or store your card number or M-Pesa PIN.</p>\n    <p><strong>Sharing:</strong> we share data with Paystack to process payments, and with authorities when the law requires. We do not sell your data.</p>\n    <p><strong>Your rights:</strong> under the Kenya Data Protection Act, 2019 you may ask to see, correct or delete your data. Email hello@bookshop.co.ke.</p>`],\n  refund: ["Refund Policy", `<p><strong>Digital books:</strong> if a file is corrupted or not what was described, tell us within 7 days and we will replace it or refund you.</p>\n    <p><strong>Wrong or duplicate payment:</strong> email us your Paystack reference within 14 days and we will credit your wallet or return the money to your original payment method.</p>\n    <p><strong>Not eligible:</strong> downloaded books you simply changed your mind about, and withdrawal payout fees once a payout has been sent.</p>\n    <p><strong>Timing:</strong> approved wallet credits are instant. Refunds to M-Pesa or cards can take up to 7 working days.</p>`],\n};\ndocument.addEventListener("click", e => {\n  const b = e.target.closest("[data-legal]"); if (!b) return;\n  const [t, body] = LEGAL[b.dataset.legal];\n  openModal(t, `<div class="space-y-3 text-sm text-slate-700 leading-relaxed">${body}</div>`);\n});\n\n/* ============ PAYSTACK RETURN ============ */\nfunction handlePaystackReturn() {\n  const p = new URLSearchParams(location.search);\n  const ref = p.get("reference") || p.get("trxref");\n  if (!ref) return;\n  $("#payBannerText").textContent = `Reference ${ref}. We are updating your wallet balance now.`;\n  $("#payBanner").classList.remove("hidden");\n  history.replaceState({}, "", location.pathname + "#wallet");\n  toast("Payment confirmed. Refreshing your balance…", "info");\n    // Ask the server to confirm the payment with Paystack, then refresh the balance.\n  api(`/api/deposit/verify/${encodeURIComponent(ref)}`)\n    .then(() => refreshAll())\n    .catch(e => { toast(e.message, "error"); refreshAll().catch(() => {}); });\n  }\n$("#payBannerClose").onclick = () => $("#payBanner").classList.add("hidden");\n\n/* ============ INIT ============ */\n(async function init() {\n  $("#year").textContent = new Date().getFullYear();\n  renderCatalog(); renderFilters();\n  handlePaystackReturn();\n  showLoader("Loading Bookshop…");\n  try { await loadUsers(); await loadTransactions(); }\n  catch (e) { toast(e.message, "error"); $("#memberSelect").innerHTML = "<option>Server offline</option>"; }\n  finally { hideLoader(); }\n})();\n</script>\n</body>\n</html>\n')
