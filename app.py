import os
import re
import hmac
import uuid
import logging
import requests

from flask import Flask, jsonify, request

app = Flask(__name__)
logging.basicConfig(level=logging.INFO)

ZETUPAY_SECRET_KEY = os.getenv("ZETUPAY_SECRET_KEY", "").strip()
ZETUPAY_WEBHOOK_SECRET = os.getenv("ZETUPAY_WEBHOOK_SECRET", ZETUPAY_SECRET_KEY).strip()
ZETUPAY_PUBLISHABLE_KEY = os.getenv("ZETUPAY_PUBLISHABLE_KEY", "").strip()
ZETUPAY_API_URL = "https://pay.zetupay.co.ke/api/v1"

ALLOWED_FEES_BY_AMOUNT = {
    22000: 350,
    30000: 450,
    40000: 550,
    50000: 650,
    65000: 800,
    75000: 910,
    85000: 1050,
    110000: 1200,
    150000: 1500,
}


def normalize_kenya_phone(raw):
    digits = re.sub(r"\D", "", str(raw or ""))
    if digits.startswith("254") and len(digits) == 12:
        return digits
    if digits.startswith("0") and len(digits) == 10:
        return "254" + digits[1:]
    if len(digits) == 9 and digits[0] in ("7", "1"):
        return "254" + digits
    return None


def zetupay_headers():
    if not ZETUPAY_SECRET_KEY:
        raise ValueError("Missing ZETUPAY_SECRET_KEY")
    return {
        "Authorization": f"Bearer {ZETUPAY_SECRET_KEY}",
        "Content-Type": "application/json",
    }


def safe_json(response):
    try:
        return response.json()
    except ValueError:
        return {"message": response.text.strip() or "Invalid response from ZetuPay"}


@app.get("/api/health")
def health():
    return jsonify({
        "status": "online",
        "payment_gateway": "ZetuPay",
        "configured": bool(ZETUPAY_SECRET_KEY),
        "hasPublishableKey": bool(ZETUPAY_PUBLISHABLE_KEY),
    })


@app.post("/api/stk-push")
def stk_push():
    try:
        body = request.get_json(silent=True) or {}
        phone = normalize_kenya_phone(body.get("phone"))
        raw_amount = body.get("amount")
        selected_limit = body.get("selectedAmount")

        if not phone:
            return jsonify({"error": "Invalid Kenyan phone number"}), 400

        try:
            amount_num = float(raw_amount)
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid payment amount"}), 400

        if amount_num <= 0 or not amount_num.is_integer():
            return jsonify({"error": "Amount must be a positive whole KES amount"}), 400

        amount = int(amount_num)

        if selected_limit is not None and selected_limit != "":
            try:
                limit_int = int(float(selected_limit))
            except (TypeError, ValueError):
                return jsonify({"error": "Invalid selected loan amount"}), 400

            expected_fee = ALLOWED_FEES_BY_AMOUNT.get(limit_int)
            if expected_fee is None or amount != expected_fee:
                return jsonify({"error": "Processing fee does not match selected amount"}), 400

        if not ZETUPAY_SECRET_KEY:
            return jsonify({"error": "ZetuPay API key is not configured"}), 500

        reference = "ORDER-" + uuid.uuid4().hex[:16].upper()
        payload = {
            "amount": amount,
            "phoneNumber": phone,
            "reference": reference,
        }

        response = requests.post(
            f"{ZETUPAY_API_URL}/payment/stk-push",
            headers={
                **zetupay_headers(),
                "Idempotency-Key": reference,
            },
            json=payload,
            timeout=25,
        )

        result = safe_json(response)

        if not response.ok or result.get("success") is False:
            logging.error("ZetuPay initiation failed (%s): %s", response.status_code, result)
            status_code = response.status_code if 400 <= response.status_code < 600 else 502
            return jsonify({
                "error": result.get("message") or result.get("error") or "Payment initiation failed"
            }), status_code

        payment_data = result.get("data") if isinstance(result.get("data"), dict) else result

        return jsonify({
            "success": True,
            "reference": reference,
            "paymentKey": payment_data.get("paymentKey"),
            "CheckoutRequestID": payment_data.get("CheckoutRequestID") or payment_data.get("paymentKey") or reference,
            "status": payment_data.get("status", "pending"),
            "data": payment_data,
        }), 200

    except requests.RequestException:
        logging.exception("ZetuPay connection error")
        return jsonify({"error": "Unable to connect to ZetuPay"}), 502

    except Exception:
        logging.exception("STK Push error")
        return jsonify({"error": "Internal server error"}), 500


@app.get("/api/verify/<payment_key>")
def verify_transaction(payment_key):
    try:
        if not ZETUPAY_SECRET_KEY:
            return jsonify({"error": "Missing ZetuPay API key"}), 500

        if not re.fullmatch(r"[A-Za-z0-9_-]{1,150}", payment_key):
            return jsonify({"error": "Invalid payment key"}), 400

        response = requests.get(
            f"{ZETUPAY_API_URL}/payment/stk-push/{payment_key}",
            headers=zetupay_headers(),
            timeout=20,
        )

        result = safe_json(response)

        if not response.ok or result.get("success") is False:
            status_code = response.status_code if 400 <= response.status_code < 600 else 502
            return jsonify({
                "error": result.get("message") or result.get("error") or "Verification failed"
            }), status_code

        tx = result.get("data") if isinstance(result.get("data"), dict) else result

        return jsonify({
            "success": True,
            "paymentKey": tx.get("paymentKey"),
            "reference": tx.get("reference"),
            "status": tx.get("status"),
            "amount": tx.get("amount"),
            "receiptNumber": tx.get("receiptNumber"),
        }), 200

    except requests.RequestException:
        logging.exception("Payment verification connection error")
        return jsonify({"error": "Unable to verify payment"}), 502

    except Exception:
        logging.exception("Verification error")
        return jsonify({"error": "Internal server error"}), 500


@app.post("/api/zetupay-webhook")
def zetupay_webhook():
    try:
        if not ZETUPAY_WEBHOOK_SECRET:
            return "Server configuration error", 500

        supplied_secret = request.headers.get("x-zetupay-secret", "")

        if not hmac.compare_digest(supplied_secret, ZETUPAY_WEBHOOK_SECRET):
            return "Invalid webhook authentication", 401

        event = request.get_json(silent=True) or {}
        event_type = event.get("event")
        tx = event.get("data") if isinstance(event.get("data"), dict) else event

        if event_type == "payment.success" or tx.get("status") == "success":
            logging.info(
                "Verified ZetuPay payment notification: %s",
                {
                    "reference": tx.get("reference"),
                    "waveTransactionId": tx.get("waveTransactionId"),
                    "amount": tx.get("amount"),
                    "receiptNumber": tx.get("receiptNumber"),
                },
            )

        return "OK", 200

    except Exception:
        logging.exception("ZetuPay webhook processing error")
        return "Webhook processing error", 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=False)
