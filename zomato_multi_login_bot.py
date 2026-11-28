# zomato_multi_login_bot.py
# Python 3.10+, requires: curl_cffi, python-telegram-bot>=20, python-dotenv
# Runtime: any OS with network, Target: Telegram bot automating Zomato OAuth phone+OTP login with per-account fresh-device fingerprint

import os
import time
import json
import uuid
import secrets
import string
import hashlib
import base64
import urllib.parse
import logging
from typing import Literal, Dict, Optional

from curl_cffi import requests
from dotenv import load_dotenv
from telegram import Update
from telegram.ext import (
    Application, CommandHandler, MessageHandler, filters,
    ContextTypes, ConversationHandler,
)

load_dotenv()

BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
if not BOT_TOKEN:
    raise SystemExit("TELEGRAM_BOT_TOKEN missing in environment / .env")

STORE_PATH = os.getenv("ZOMATO_STORE", "accounts.json")
ALLOWED_USERS = {
    int(x) for x in os.getenv("TELEGRAM_ALLOWED_USERS", "").split(",") if x.strip().isdigit()
}
HTTP_TIMEOUT = float(os.getenv("ZOMATO_HTTP_TIMEOUT", "30"))

CLIENT_ID = "5276d7f1-910b-4243-92ea-d27e758ad02b"
REDIRECT_URI = "https://accounts.zomato.com/zoauth/callback"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger("zomato_bot")

PHONE, OTP = range(2)

accounts: Dict[str, dict] = {}
pending_logins: Dict[int, dict] = {}


def load_accounts() -> None:
    global accounts
    if not os.path.exists(STORE_PATH):
        accounts = {}
        return
    try:
        with open(STORE_PATH, "r", encoding="utf-8") as fh:
            accounts = json.load(fh)
    except (json.JSONDecodeError, OSError) as exc:
        log.warning("could not read %s: %s", STORE_PATH, exc)
        accounts = {}


def save_accounts() -> None:
    tmp = STORE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(accounts, fh, indent=2)
    os.replace(tmp, STORE_PATH)


def generate_state_string(length: int = 32) -> str:
    alphabet = string.ascii_uppercase + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(length))


def generate_fresh_device_headers() -> dict:
    android_id = secrets.token_hex(8)
    zomato_uuid = str(uuid.uuid4())
    app_session = str(uuid.uuid4())
    access_uuid = str(uuid.uuid4())
    appsflyer = f"{int(secrets.randbelow(10**13))}-{secrets.randbelow(10**19)}"
    firebase = secrets.token_hex(16)
    jumbo = f"{secrets.token_hex(4)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(6)}{secrets.randbelow(10**10)}"

    return {
        "Accept": "image/webp",
        "Accept-Encoding": "br, gzip",
        "Connection": "Keep-Alive",
        "User-Agent": "&source=android_market&version=10&device_manufacturer=Google&device_brand=google&device_model=Pixel+8&api_version=931&app_version=v19.3.1",
        "USER-BUCKET": "0",
        "USER-HIGH-PRIORITY": "0",
        "X-Access-UUID": access_uuid,
        "X-Accessibility-Dynamic-Text-Scale-Factor": "1.0",
        "X-Accessibility-Voice-Over-Enabled": "0",
        "X-Android-Id": android_id,
        "X-APP-APPEARANCE": "LIGHT",
        "X-App-Language": "&lang=en&android_language=en&android_country=",
        "X-App-Session-Id": app_session,
        "X-APP-THEME": "default",
        "X-Appsflyer-UID": appsflyer,
        "X-BLINKIT-INSTALLED": "false",
        "X-Bluetooth-On": "false",
        "X-City-Id": "-1",
        "X-Client-Id": "zomato_android_v2",
        "X-Device-Height": "2400",
        "X-Device-Language": "en",
        "X-Device-Pixel-Ratio": "2.75",
        "X-Device-Width": "1080",
        "X-DISTRICT-INSTALLED": "false",
        "X-FIREBASE-INSTANCE-ID": firebase,
        "X-Installer-Package-Name": "com.android.vending",
        "X-Jumbo-Session-Id": jumbo,
        "X-Network-Type": "wifi",
        "X-O2-City-Id": "-1",
        "x-perf-class": "PERFORMANCE_HIGH",
        "X-Present-Horizontal-Accuracy": "-1",
        "X-Present-Lat": "0.0",
        "X-Present-Long": "0.0",
        "X-Request-Id": str(uuid.uuid4()),
        "X-RIDER-INSTALLED": "false",
        "X-SYSTEM-APPEARANCE": "UNSPECIFIED",
        "X-User-Defined-Lat": "0.0",
        "X-User-Defined-Long": "0.0",
        "X-VPN-Active": "0",
        "X-Zomato-API-Key": "7749b19667964b87a3efc739e254ada2",
        "X-Zomato-App-Version": "931",
        "X-Zomato-App-Version-Code": "1710019310",
        "X-Zomato-Client-Id": CLIENT_ID,
        "X-Zomato-UUID": zomato_uuid,
    }


def build_session() -> requests.Session:
    return requests.Session(
        impersonate="chrome120",
        default_headers=False,
    )


def with_retry(fn, attempts: int = 3, base_delay: float = 1.0):
    last_exc: Optional[Exception] = None
    for attempt in range(attempts):
        try:
            return fn()
        except Exception as exc:
            last_exc = exc
            time.sleep(base_delay * (attempt + 1))
    raise last_exc  # type: ignore[misc]


def _json_or_none(resp) -> Optional[dict]:
    try:
        return resp.json()
    except Exception:
        return None


def url_authorize(session: requests.Session, code_challenge: str, headers: dict):
    url = "https://accounts.zomato.com/oauth2/auth"
    params = {
        "urlAuthorize": "https://accounts.zomato.com/oauth/auth",
        "approval_prompt": "auto",
        "scope": "offline openid",
        "response_type": "code",
        "code_challenge_method": "S256",
        "redirect_uri": REDIRECT_URI,
        "state": generate_state_string(),
        "client_id": CLIENT_ID,
        "code_challenge": code_challenge,
    }
    h = headers.copy()
    h["Host"] = "accounts.zomato.com"
    h["is-akamai-video-optimisation-enabled"] = "0"
    h["pragma"] = "akamai-x-get-request-id,akamai-x-cache-on, akamai-x-check-cacheable"
    return session.get(url, params=params, headers=h, timeout=HTTP_TIMEOUT)


def send_otp(session, phone, lc, otp_pref: Literal["sms", "whatsapp", "call"], headers):
    url = "https://accounts.zomato.com/login/phone"
    data = {
        "number": str(phone),
        "country_id": "1",
        "lc": lc,
        "type": "initiate",
        "verification_type": otp_pref,
        "package_name": "com.application.zomato",
        "message_uuid": "",
    }
    h = headers.copy()
    h["Content-Type"] = "application/x-www-form-urlencoded"
    h["Host"] = "accounts.zomato.com"
    return session.post(url, headers=h, data=data, timeout=HTTP_TIMEOUT)


def submit_otp(session, phone, otp, lc, headers):
    url = "https://accounts.zomato.com/login/phone"
    data = {
        "number": str(phone),
        "otp": str(otp),
        "country_id": "1",
        "lc": lc,
        "type": "verify",
        "trust_this_device": "true",
        "device_token": "",
    }
    h = headers.copy()
    h["Content-Type"] = "application/x-www-form-urlencoded"
    h["Host"] = "accounts.zomato.com"
    return session.post(url, headers=h, data=data, timeout=HTTP_TIMEOUT)


def post_consent(session, consent_challenge, headers):
    url = "https://accounts.zomato.com/consent"
    data = {"cc": consent_challenge}
    h = headers.copy()
    h["Content-Type"] = "application/x-www-form-urlencoded"
    h["Host"] = "accounts.zomato.com"
    return session.post(url, headers=h, data=data, timeout=HTTP_TIMEOUT)


def get_token(session, code, scope, state, code_verifier, headers):
    url = "https://accounts.zomato.com/token"
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "state": state,
        "scope": scope,
        "code_verifier": code_verifier,
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
    }
    h = headers.copy()
    h["Content-Type"] = "application/x-www-form-urlencoded"
    h["Accept"] = "application/json, text/plain, */*"
    h["Host"] = "accounts.zomato.com"
    return session.post(url, headers=h, data=data, timeout=HTTP_TIMEOUT)


def refresh_access_token(session, refresh_token, headers):
    url = "https://accounts.zomato.com/token"
    data = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": CLIENT_ID,
    }
    h = headers.copy()
    h["Content-Type"] = "application/x-www-form-urlencoded"
    h["Accept"] = "application/json, text/plain, */*"
    h["Host"] = "accounts.zomato.com"
    return session.post(url, headers=h, data=data, timeout=HTTP_TIMEOUT)


def is_allowed(update: Update) -> bool:
    if not ALLOWED_USERS:
        return True
    return update.effective_user is not None and update.effective_user.id in ALLOWED_USERS


async def deny_if_blocked(update: Update) -> bool:
    if is_allowed(update):
        return False
    await update.message.reply_text("Not authorized.")
    return True


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await deny_if_blocked(update):
        return
    await update.message.reply_text(
        "Zomato multi-account fresh-device login bot.\n"
        "/login <phone>       begin login (e.g. /login 9876543210)\n"
        "/accounts            list logged-in phones\n"
        "/status <phone>      show token tail + device id\n"
        "/refresh <phone>     rotate access token via refresh_token\n"
        "/logout <phone>      drop a stored account\n"
        "/cancel              abort in-flight login"
    )


async def login_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    if await deny_if_blocked(update):
        return ConversationHandler.END
    if not context.args:
        await update.message.reply_text("Usage: /login <phone_number>")
        return ConversationHandler.END

    phone = context.args[0].strip()
    if not phone.isdigit() or len(phone) < 10:
        await update.message.reply_text("Invalid phone. Use a 10+ digit number.")
        return ConversationHandler.END

    user_id = update.effective_user.id
    pending_logins[user_id] = {"phone": phone, "otp_pref": "sms"}

    session = build_session()
    code_verifier = secrets.token_urlsafe(32)
    digest = hashlib.sha256(code_verifier.encode()).digest()
    code_challenge = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    headers = generate_fresh_device_headers()

    session.cookies.set("zxcv", code_verifier, domain=".zomato.com")
    session.cookies.set("cid", CLIENT_ID, domain=".zomato.com")
    session.cookies.set("rurl", REDIRECT_URI, domain=".zomato.com")

    try:
        resp = with_retry(lambda: url_authorize(session, code_challenge, headers))
        if resp.status_code != 200:
            await update.message.reply_text(f"Authorize failed: {resp.status_code} {resp.text[:200]}")
            pending_logins.pop(user_id, None)
            return ConversationHandler.END

        qs = urllib.parse.parse_qs(urllib.parse.urlparse(resp.url).query)
        if "login_challenge" not in qs:
            await update.message.reply_text("Authorize returned no login_challenge.")
            pending_logins.pop(user_id, None)
            return ConversationHandler.END
        login_challenge = qs["login_challenge"][0]

        otp_resp = with_retry(lambda: send_otp(session, phone, login_challenge, "sms", headers))
        body = _json_or_none(otp_resp) or {}
        if otp_resp.status_code != 200 or not body.get("status"):
            await update.message.reply_text(f"OTP send failed: {otp_resp.status_code} {otp_resp.text[:200]}")
            pending_logins.pop(user_id, None)
            return ConversationHandler.END

        pending_logins[user_id].update({
            "session": session,
            "headers": headers,
            "login_challenge": login_challenge,
            "code_verifier": code_verifier,
        })
        await update.message.reply_text(f"OTP sent to {phone} via SMS. Reply with the code.")
        return OTP
    except Exception as exc:
        log.exception("login_start failed")
        await update.message.reply_text(f"Error initiating login: {exc}")
        pending_logins.pop(user_id, None)
        return ConversationHandler.END


async def receive_otp(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    if await deny_if_blocked(update):
        return ConversationHandler.END

    user_id = update.effective_user.id
    if user_id not in pending_logins:
        await update.message.reply_text("No active login. Start with /login")
        return ConversationHandler.END

    otp = update.message.text.strip()
    if not otp.isdigit():
        await update.message.reply_text("OTP must be numeric. Try again.")
        return OTP

    state = pending_logins[user_id]
    session = state["session"]
    headers = state["headers"]
    phone = state["phone"]
    lc = state["login_challenge"]
    code_verifier = state["code_verifier"]

    try:
        resp = with_retry(lambda: submit_otp(session, phone, otp, lc, headers))
        body = _json_or_none(resp) or {}
        if resp.status_code != 200 or not body.get("status"):
            await update.message.reply_text("Invalid OTP or verify failed. Restart with /login")
            pending_logins.pop(user_id, None)
            return ConversationHandler.END

        resp = session.get(body["redirect_to"], timeout=HTTP_TIMEOUT)
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(resp.url).query)
        if "consent_challenge" not in qs:
            await update.message.reply_text("Consent challenge missing from redirect.")
            pending_logins.pop(user_id, None)
            return ConversationHandler.END
        consent_challenge = qs["consent_challenge"][0]

        resp = with_retry(lambda: post_consent(session, consent_challenge, headers))
        body = _json_or_none(resp) or {}
        if resp.status_code != 200 or not body.get("status"):
            await update.message.reply_text("Consent step failed.")
            pending_logins.pop(user_id, None)
            return ConversationHandler.END

        resp = session.get(body["redirect_to"], timeout=HTTP_TIMEOUT)
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(resp.url).query)
        code = qs.get("code", [None])[0]
        state_val = qs.get("state", [None])[0]
        scope = qs.get("scope", [None])[0]
        if not code or not state_val:
            await update.message.reply_text("Auth code missing from callback.")
            pending_logins.pop(user_id, None)
            return ConversationHandler.END

        token_resp = with_retry(lambda: get_token(session, code, scope, state_val, code_verifier, headers))
        token_body = _json_or_none(token_resp) or {}
        if token_resp.status_code != 200 or not token_body.get("status"):
            await update.message.reply_text("Token exchange failed.")
            pending_logins.pop(user_id, None)
            return ConversationHandler.END

        token_data = token_body["token"]
        accounts[phone] = {
            "access_token": token_data["access_token"],
            "refresh_token": token_data.get("refresh_token", ""),
            "device_headers": headers,
            "android_id": headers["X-Android-Id"],
            "zomato_uuid": headers["X-Zomato-UUID"],
            "created_at": int(time.time()),
        }
        save_accounts()
        await update.message.reply_text(
            f"Login successful for {phone}.\n"
            f"Access token stored. Fresh device ID: {headers['X-Android-Id']}"
        )
    except Exception as exc:
        log.exception("receive_otp failed")
        await update.message.reply_text(f"Login completion error: {exc}")

    pending_logins.pop(user_id, None)
    return ConversationHandler.END


async def list_accounts(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await deny_if_blocked(update):
        return
    if not accounts:
        await update.message.reply_text("No accounts logged in yet.")
        return
    lines = [f"{phone} | AndroidID: {data['android_id']}" for phone, data in accounts.items()]
    await update.message.reply_text("Logged-in accounts:\n" + "\n".join(lines))


async def status(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await deny_if_blocked(update):
        return
    if not context.args:
        await update.message.reply_text("Usage: /status <phone>")
        return
    phone = context.args[0]
    data = accounts.get(phone)
    if not data:
        await update.message.reply_text("Not logged in.")
        return
    await update.message.reply_text(
        f"Phone: {phone}\n"
        f"Access: {data['access_token'][:40]}...\n"
        f"Refresh: {data['refresh_token'][:40]}...\n"
        f"UUID: {data['zomato_uuid']}"
    )


async def refresh_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await deny_if_blocked(update):
        return
    if not context.args:
        await update.message.reply_text("Usage: /refresh <phone>")
        return
    phone = context.args[0]
    data = accounts.get(phone)
    if not data:
        await update.message.reply_text("Not logged in.")
        return
    if not data.get("refresh_token"):
        await update.message.reply_text("No refresh_token stored for this account.")
        return

    session = build_session()
    try:
        resp = with_retry(lambda: refresh_access_token(session, data["refresh_token"], data["device_headers"]))
        body = _json_or_none(resp) or {}
        if resp.status_code != 200 or not body.get("status"):
            await update.message.reply_text("Refresh failed — re-login needed.")
            return
        token_data = body["token"]
        data["access_token"] = token_data["access_token"]
        if token_data.get("refresh_token"):
            data["refresh_token"] = token_data["refresh_token"]
        save_accounts()
        await update.message.reply_text(f"Token refreshed for {phone}. New access: {data['access_token'][:40]}...")
    except Exception as exc:
        log.exception("refresh failed")
        await update.message.reply_text(f"Refresh error: {exc}")


async def logout_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await deny_if_blocked(update):
        return
    if not context.args:
        await update.message.reply_text("Usage: /logout <phone>")
        return
    phone = context.args[0]
    if phone not in accounts:
        await update.message.reply_text("Not logged in.")
        return
    accounts.pop(phone, None)
    save_accounts()
    await update.message.reply_text(f"Removed {phone} from store.")


async def cancel(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    if await deny_if_blocked(update):
        return ConversationHandler.END
    user_id = update.effective_user.id
    pending_logins.pop(user_id, None)
    await update.message.reply_text("Login cancelled.")
    return ConversationHandler.END


def main() -> None:
    load_accounts()

    app = Application.builder().token(BOT_TOKEN).build()

    conv = ConversationHandler(
        entry_points=[CommandHandler("login", login_start)],
        states={OTP: [MessageHandler(filters.TEXT & \~filters.COMMAND, receive_otp)]},
        fallbacks=[CommandHandler("cancel", cancel)],
    )
    app.add_handler(CommandHandler("start", start))
    app.add_handler(conv)
    app.add_handler(CommandHandler("accounts", list_accounts))
    app.add_handler(CommandHandler("status", status))
    app.add_handler(CommandHandler("refresh", refresh_cmd))
    app.add_handler(CommandHandler("logout", logout_cmd))
    print("Bot running...")
    app.run_polling()


if __name__ == "__main__":
    main()
