# zomato_multi_login_bot.py
# Python 3.10+, requires: curl_cffi, python-telegram-bot, python-dotenv
# Runtime: any, Target: Telegram bot for multi Zomato account fresh-device logins

import os
import uuid
import secrets
import string
import hashlib
import base64
import urllib.parse
import json
from typing import Literal, Dict, Optional
from curl_cffi import requests
from telegram import Update
from telegram.ext import Application, CommandHandler, MessageHandler, filters, ContextTypes, ConversationHandler

# Load bot token from env
BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "YOUR_BOT_TOKEN_HERE")

# Conversation states
PHONE, OTP = range(2)

# In-memory storage: phone -> tokens + device fingerprint
accounts: Dict[str, dict] = {}
pending_logins: Dict[int, dict] = {}  # user_id -> login state

def generate_state_string(length=32) -> str:
    alphabet = string.ascii_uppercase + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(length))

def generate_fresh_device_headers() -> dict:
    """Generate unique device fingerprint headers for each login to appear as fresh device."""
    android_id = secrets.token_hex(8)
    zomato_uuid = str(uuid.uuid4())
    app_session = str(uuid.uuid4())
    access_uuid = str(uuid.uuid4())
    appsflyer = f"{int(secrets.randbelow(10**13))}-{secrets.randbelow(10**19)}"
    firebase = secrets.token_hex(16)
    jumbo = f"{secrets.token_hex(4)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(6)}{secrets.randbelow(10**10)}"
    request_id = str(uuid.uuid4())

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
        "X-Request-Id": request_id,
        "X-RIDER-INSTALLED": "false",
        "X-SYSTEM-APPEARANCE": "UNSPECIFIED",
        "X-User-Defined-Lat": "0.0",
        "X-User-Defined-Long": "0.0",
        "X-VPN-Active": "0",
        "X-Zomato-API-Key": "7749b19667964b87a3efc739e254ada2",
        "X-Zomato-App-Version": "931",
        "X-Zomato-App-Version-Code": "1710019310",
        "X-Zomato-Client-Id": "5276d7f1-910b-4243-92ea-d27e758ad02b",
        "X-Zomato-UUID": zomato_uuid
    }

def url_authorize(session, code_challenge, headers):
    url = "https://accounts.zomato.com/oauth2/auth"
    params = {
        "urlAuthorize": "https://accounts.zomato.com/oauth/auth",
        "approval_prompt": "auto",
        "scope": "offline openid",
        "response_type": "code",
        "code_challenge_method": "S256",
        "redirect_uri": "https://accounts.zomato.com/zoauth/callback",
        "state": generate_state_string(),
        "client_id": "5276d7f1-910b-4243-92ea-d27e758ad02b",
        "code_challenge": code_challenge,
    }
    headers = headers.copy()
    headers["Host"] = "accounts.zomato.com"
    headers["is-akamai-video-optimisation-enabled"] = "0"
    headers["pragma"] = "akamai-x-get-request-id,akamai-x-cache-on, akamai-x-check-cacheable"
    return session.get(url, params=params, headers=headers)

def send_otp(session, phone, lc, otp_pref: Literal['sms', 'whatsapp', 'call'], headers):
    url = "https://accounts.zomato.com/login/phone"
    data = {
        "number": str(phone),
        "country_id": "1",
        "lc": lc,
        "type": "initiate",
        "verification_type": otp_pref,
        "package_name": "com.application.zomato",
        "message_uuid": ""
    }
    headers = headers.copy()
    headers["Content-Type"] = "application/x-www-form-urlencoded"
    headers["Host"] = "accounts.zomato.com"
    return session.post(url, headers=headers, data=data)

def submit_otp(session, phone, otp, lc, headers):
    url = "https://accounts.zomato.com/login/phone"
    data = {
        "number": str(phone),
        "otp": str(otp),
        "country_id": "1",
        "lc": lc,
        "type": "verify",
        "trust_this_device": "true",
        "device_token": ""
    }
    headers = headers.copy()
    headers["Content-Type"] = "application/x-www-form-urlencoded"
    headers["Host"] = "accounts.zomato.com"
    return session.post(url, headers=headers, data=data)

def post_consent(session, consent_challenge, headers):
    url = "https://accounts.zomato.com/consent"
    data = {"cc": consent_challenge}
    headers = headers.copy()
    headers["Content-Type"] = "application/x-www-form-urlencoded"
    headers["Host"] = "accounts.zomato.com"
    return session.post(url, headers=headers, data=data)

def get_token(session, code, scope, state, code_verifier, headers):
    url = "https://accounts.zomato.com/token"
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "state": state,
        "scope": scope,
        "code_verifier": code_verifier,
        "client_id": "5276d7f1-910b-4243-92ea-d27e758ad02b",
        "redirect_uri": "https://accounts.zomato.com/zoauth/callback"
    }
    headers = headers.copy()
    headers["Content-Type"] = "application/x-www-form-urlencoded"
    headers["Accept"] = "application/json, text/plain, */*"
    headers["Host"] = "accounts.zomato.com"
    return session.post(url, headers=headers, data=data)

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "Zomato multi-account fresh-device login bot.\n"
        "/login <phone> to start (e.g. /login 9876543210)\n"
        "/accounts to list logged-in phones\n"
        "/status <phone> to check tokens"
    )

async def login_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await update.message.reply_text("Usage: /login <phone_number>")
        return ConversationHandler.END
    phone = context.args[0].strip()
    if not phone.isdigit() or len(phone) < 10:
        await update.message.reply_text("Invalid phone. Use 10-digit Indian number.")
        return ConversationHandler.END

    user_id = update.effective_user.id
    pending_logins[user_id] = {"phone": phone, "otp_pref": "sms"}

    # Generate fresh device + session
    session = requests.Session(impersonate="chrome120", default_headers=False)
    code_verifier = secrets.token_urlsafe(32)
    digest = hashlib.sha256(code_verifier.encode()).digest()
    code_challenge = base64.urlsafe_b64encode(digest).decode().rstrip('=')
    headers = generate_fresh_device_headers()

    session.cookies.set('zxcv', code_verifier, domain='.zomato.com')
    session.cookies.set('cid', "5276d7f1-910b-4243-92ea-d27e758ad02b", domain='.zomato.com')
    session.cookies.set('rurl', "https://accounts.zomato.com/zoauth/callback", domain='.zomato.com')

    try:
        resp = url_authorize(session, code_challenge, headers)
        if resp.status_code != 200:
            await update.message.reply_text("Authorize step failed.")
            return ConversationHandler.END
        login_challenge = urllib.parse.parse_qs(urllib.parse.urlparse(resp.url).query)["login_challenge"][0]
        otp_resp = send_otp(session, phone, login_challenge, "sms", headers)
        if not otp_resp.json().get("status"):
            await update.message.reply_text("OTP send failed. Try later or different method.")
            return ConversationHandler.END

        pending_logins[user_id].update({
            "session": session,
            "headers": headers,
            "login_challenge": login_challenge,
            "code_verifier": code_verifier
        })
        await update.message.reply_text(f"OTP sent to {phone} via SMS. Reply with the OTP code.")
        return OTP
    except Exception as e:
        await update.message.reply_text(f"Error initiating login: {e}")
        return ConversationHandler.END

async def receive_otp(update: Update, context: ContextTypes.DEFAULT_TYPE):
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
        resp = url_authorize(session, code_challenge, headers)
        if resp.status_code != 200:
            await update.message.reply_text(f"Authorize failed: {resp.status_code} - {resp.text[:200]}")
            return ConversationHandler.END
        login_challenge = urllib.parse.parse_qs(urllib.parse.urlparse(resp.url).query)["login_challenge"][0]
        otp_resp = send_otp(session, phone, login_challenge, "sms", headers)
        try:
            otp_json = otp_resp.json()
        except Exception:
            await update.message.reply_text(f"OTP response not JSON: {otp_resp.status_code} - {otp_resp.text[:300]}")
            return ConversationHandler.END
        if not otp_json.get("status"):
            await update.message.reply_text(f"OTP send failed: {otp_json}")
            return ConversationHandler.END

        pending_logins[user_id].update({
            "session": session,
            "headers": headers,
            "login_challenge": login_challenge,
            "code_verifier": code_verifier
        })
        await update.message.reply_text(f"OTP sent to {phone} via SMS. Reply with the OTP code.")
        return OTP
    except Exception as e:
        await update.message.reply_text(f"Error initiating login: {e}")
        return ConversationHandler.END

        redirect_url = resp.json()["redirect_to"]
        resp = session.get(redirect_url)
        parsed = urllib.parse.urlparse(resp.url)
        qs = urllib.parse.parse_qs(parsed.query)
        code = qs.get('code', [None])[0]
        state_val = qs.get('state', [None])[0]
        scope = qs.get('scope', [None])[0]

        token_resp = get_token(session, code, scope, state_val, code_verifier, headers)
        if token_resp.status_code == 200 and token_resp.json().get("status"):
            token_data = token_resp.json()["token"]
            accounts[phone] = {
                "access_token": token_data["access_token"],
                "refresh_token": token_data.get("refresh_token", ""),
                "device_headers": headers,
                "android_id": headers["X-Android-Id"],
                "zomato_uuid": headers["X-Zomato-UUID"]
            }
            await update.message.reply_text(
                f"Login successful for {phone}.\n"
                f"Access token stored. Fresh device ID: {headers['X-Android-Id']}"
            )
        else:
            await update.message.reply_text("Token exchange failed.")
    except Exception as e:
        await update.message.reply_text(f"Login completion error: {e}")

    del pending_logins[user_id]
    return ConversationHandler.END

async def list_accounts(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not accounts:
        await update.message.reply_text("No accounts logged in yet.")
        return
    msg = "Logged-in accounts:\n" + "\n".join(
        f"{phone} | AndroidID: {data['android_id']}" for phone, data in accounts.items()
    )
    await update.message.reply_text(msg)

async def status(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await update.message.reply_text("Usage: /status <phone>")
        return
    phone = context.args[0]
    if phone not in accounts:
        await update.message.reply_text("Not logged in.")
        return
    data = accounts[phone]
    await update.message.reply_text(
        f"Phone: {phone}\nAccess: {data['access_token'][:40]}...\nRefresh: {data['refresh_token'][:40]}...\nUUID: {data['zomato_uuid']}"
    )

async def cancel(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user_id = update.effective_user.id
    pending_logins.pop(user_id, None)
    await update.message.reply_text("Login cancelled.")
    return ConversationHandler.END

def main():
    app = Application.builder().token(BOT_TOKEN).build()
    conv = ConversationHandler(
        entry_points=[CommandHandler("login", login_start)],
        states={OTP: [MessageHandler(filters.TEXT & ~filters.COMMAND, receive_otp)]},
        fallbacks=[CommandHandler("cancel", cancel)]
    )
    app.add_handler(CommandHandler("start", start))
    app.add_handler(conv)
    app.add_handler(CommandHandler("accounts", list_accounts))
    app.add_handler(CommandHandler("status", status))
    print("Bot running...")
    app.run_polling()

if __name__ == "__main__":
    main()
