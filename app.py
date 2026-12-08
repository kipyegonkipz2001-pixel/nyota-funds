import os
import uuid
import requests
from flask import Flask, jsonify, request, send_from_directory

app = Flask(__name__, static_folder=".", static_url_path="")

ZETUPAY_SECRET_KEY = os.getenv("ZETUPAY_SECRET_KEY", "").strip()
ZETUPAY_PUBLISHABLE_KEY = os.getenv("ZETUPAY_PUBLISHABLE_KEY", "").strip()
ZETUPAY_BASE_URL = os.getenv("ZETUPAY_BASE_URL", "https://pay.zetupay.co.ke").rstrip("/")


def _auth_headers():
    return {
        "Authorization": f"Bearer {ZETUPAY_SECRET_KEY}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def _normalize_phone(phone: str) -> str:
    digits = "".join(ch for ch in (phone or "") if ch.isdigit())
    if digits.startswith("0") and len(digits) == 10:
        return "254" + digits[1:]
    if digits.startswith("7") or digits.startswith("1"):
        if len(digits) == 9:
            return "254" + digits
    return digits


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "online",
        "payment_gateway": "ZetuPay",
        "configured": bool(ZETUPAY_SECRET_KEY),
        "hasPublishableKey": bool(ZETUPAY_PUBLISHABLE_KEY),
    })


@app.route("/api/stk-push", methods=["POST"])
def stk_push():
    if not ZETUPAY_SECRET_KEY:
        return jsonify({"success": False, "error": "ZETUPAY_SECRET_KEY is not configured"}), 500

    data = request.get_json(silent=True) or {}
    phone = _normalize_phone(str(data.get("phone", "")))
    amount = data.get("amount")
    reference = str(data.get("reference") or f"ORDER-{uuid.uuid4().hex[:16].upper()}")
    idempotency_key = str(data.get("idempotencyKey") or f"pk_idem_{uuid.uuid4().hex}")

    try:
        amount_val = int(float(amount))
        if amount_val <= 0:
            raise ValueError("Amount must be positive")
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid amount"}), 400

    if not phone or not phone.startswith("254") or len(phone) != 12:
        return jsonify({"success": False, "error": "Invalid Safaricom phone number"}), 400

    payload = {
        "phoneNumber": phone,
        "amount": amount_val,
        "reference": reference,
    }

    try:
        resp = requests.post(
            f"{ZETUPAY_BASE_URL}/api/v1/payment/stk-push",
            json=payload,
            headers={**_auth_headers(), "Idempotency-Key": idempotency_key},
            timeout=30,
        )
        body = resp.json() if resp.content else {}
        return jsonify(body), resp.status_code
    except requests.RequestException as exc:
        return jsonify({"success": False, "error": str(exc)}), 502


@app.route("/api/verify/<payment_key>", methods=["GET"])
def verify_payment(payment_key: str):
    if not ZETUPAY_SECRET_KEY:
        return jsonify({"success": False, "error": "ZETUPAY_SECRET_KEY is not configured"}), 500

    try:
        resp = requests.get(
            f"{ZETUPAY_BASE_URL}/v1/payments/verify/{payment_key}",
            headers={**_auth_headers(), "Idempotency-Key": idempotency_key},
            timeout=30,
        )
        body = resp.json() if resp.content else {}
        return jsonify(body), resp.status_code
    except requests.RequestException as exc:
        return jsonify({"success": False, "error": str(exc)}), 502


@app.route("/", methods=["GET"])
def serve_index():
    return send_from_directory(".", "index.html")


@app.route("/<path:path>", methods=["GET"])
def serve_static(path: str):
    full_path = os.path.abspath(os.path.join(".", path))
    root_path = os.path.abspath(".")
    if full_path.startswith(root_path) and os.path.isfile(full_path):
        return send_from_directory(".", path)
    return send_from_directory(".", "index.html")


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    app.run(host="0.0.0.0", port=port)
