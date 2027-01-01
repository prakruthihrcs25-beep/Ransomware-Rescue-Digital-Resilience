import os
import secrets
import base64
import sqlite3
import time
from pathlib import Path

from flask import (
    Flask,
    request,
    session,
    redirect,
    url_for,
    render_template,
    abort,
    jsonify,
    send_file,
)
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = Path(__file__).resolve().parent

# --------------------------------------------------
# AUTOMATIC .ENV FILE LOADER
# --------------------------------------------------

env_path = BASE_DIR / ".env"
if env_path.exists():
    try:
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, val = line.split("=", 1)
                os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))
    except Exception as exc:
        print(f"[ENV NOTICE] Error reading .env file: {exc}")

# Ensure a persistent demonstration KEK is available if not already set in env
kek_file = BASE_DIR / "runtime_vault" / ".dev_kek"
if not os.environ.get("STUDENT_VAULT_KEK_B64"):
    kek_file.parent.mkdir(parents=True, exist_ok=True)
    if kek_file.exists():
        os.environ["STUDENT_VAULT_KEK_B64"] = kek_file.read_text(encoding="utf-8").strip()
    else:
        _gen_kek = base64.b64encode(secrets.token_bytes(32)).decode()
        kek_file.write_text(_gen_kek, encoding="utf-8")
        os.environ["STUDENT_VAULT_KEK_B64"] = _gen_kek

from src.backup_recovery.config import VaultConfig
from src.backup_recovery.service import BackupRecoveryService
from src.backup_recovery.models import ActorContext
from src.backup_recovery.api_adapter import create_backup_blueprint
from src.backup_recovery.storage_backends import FlociS3StorageAdapter, LocalVaultStorageAdapter

# --------------------------------------------------
# FLASK CONFIGURATION & STATIC / TEMPLATE SETUP
# --------------------------------------------------

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static"),
)

# Persist secret key locally so restarts don't invalidate active browser sessions
secret_file = BASE_DIR / "runtime_vault" / ".flask_secret"
secret_file.parent.mkdir(parents=True, exist_ok=True)
if os.environ.get("FLASK_SECRET_KEY"):
    app.secret_key = os.environ["FLASK_SECRET_KEY"]
elif secret_file.exists():
    app.secret_key = secret_file.read_text(encoding="utf-8").strip()
else:
    _gen_secret = secrets.token_hex(32)
    secret_file.write_text(_gen_secret, encoding="utf-8")
    app.secret_key = _gen_secret

app.config["MAX_CONTENT_LENGTH"] = 15 * 1024 * 1024

# --------------------------------------------------
# FLOCI CLOUD & LOCAL STORAGE ADAPTER RESOLUTION
# --------------------------------------------------

config = VaultConfig.from_base_dir(BASE_DIR / "runtime_vault")

storage_backend = None
floci_endpoint = os.environ.get("FLOCI_ENDPOINT_URL") or os.environ.get("VAULT_CLOUD_ENDPOINT")
floci_bucket = os.environ.get("FLOCI_BUCKET_NAME") or os.environ.get("VAULT_CLOUD_BUCKET", "student-vault-backups")

if floci_endpoint:
    try:
        import boto3
        from botocore.config import Config as BotoConfig
        s3_client = boto3.client(
            "s3",
            endpoint_url=floci_endpoint,
            aws_access_key_id=os.environ.get("AWS_ACCESS_KEY_ID", "test"),
            aws_secret_access_key=os.environ.get("AWS_SECRET_ACCESS_KEY", "test"),
            region_name=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"),
            config=BotoConfig(s3={"addressing_style": "path"}, connect_timeout=3, read_timeout=5),
        )
        # Wait briefly for Floci container if just starting, and ensure bucket exists
        floci_ready = False
        for _attempt in range(5):
            try:
                existing_buckets = [b["Name"] for b in s3_client.list_buckets().get("Buckets", [])]
                if floci_bucket not in existing_buckets:
                    s3_client.create_bucket(Bucket=floci_bucket)
                    print(f"[FLOCI] Created S3 bucket '{floci_bucket}'")
                floci_ready = True
                break
            except Exception:
                time.sleep(1)

        if floci_ready:
            storage_backend = FlociS3StorageAdapter(
                bucket_name=floci_bucket,
                endpoint_url=floci_endpoint,
                client=s3_client,
                verified=True,
            )
            print(f"[FLOCI ACTIVE] Connected to Floci Cloud Storage endpoint: {floci_endpoint} (Bucket: {floci_bucket})")
        else:
            print(f"[FLOCI NOTICE] Floci endpoint '{floci_endpoint}' not reachable yet; falling back to LocalVaultAdapter.")
            storage_backend = None
    except Exception as exc:
        print(f"[FLOCI NOTICE] Floci endpoint '{floci_endpoint}' specified, falling back to secure LocalVaultAdapter ({exc})")
        storage_backend = None

# Initialize BackupRecoveryService with resolved storage
service = BackupRecoveryService(config, storage_backend=storage_backend)


# --------------------------------------------------
# INSTITUTIONAL EMAIL & 2FA DISPATCH
# --------------------------------------------------

def get_student_email(student_id: str) -> str:
    clean_id = student_id.strip()
    if "@" in clean_id:
        return clean_id.lower()
    return f"{clean_id.lower()}@bmsce.ac.in"


def send_otp_email(to_email: str, otp: str, student_name: str, usn: str) -> tuple[bool, str]:
    """Deliver 2FA verification passcode to student's email.
    
    Returns (success: bool, delivery_method: 'live_smtp' | 'console_fallback')
    """
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_pass = os.environ.get("SMTP_PASS", "").strip()
    smtp_host = os.environ.get("SMTP_HOST", "smtp.gmail.com" if "gmail.com" in smtp_user else os.environ.get("SMTP_HOST", "smtp.gmail.com")).strip()
    smtp_port = int(os.environ.get("SMTP_PORT", "587"))
    from_addr = os.environ.get("SMTP_FROM", smtp_user or "vault-security@bmsce.ac.in").strip()

    subject = f"BMSCE Student Vault - Two-Factor Authentication Passcode [{otp}]"
    plain_body = (
        f"Dear {student_name} ({usn}),\n\n"
        f"A login request was initiated for your Student Vault account.\n"
        f"Your single-use 6-digit verification passcode is:\n\n"
        f"        {otp}\n\n"
        f"This code will expire in 5 minutes.\n"
        f"Do not share this code with anyone.\n\n"
        f"Regards,\n"
        f"Student Vault Cyber Defense Lab\n"
        f"BMS College of Engineering (BMSCE)"
    )

    # Build HTML body once for HTTPS API or SMTP
    html_body = f"""
    <div style="font-family: Arial, sans-serif; background:#0f172a; color:#ffffff; padding:28px; border-radius:12px; max-width:520px; margin:auto; border:1px solid #334155;">
        <h2 style="color:#38bdf8; margin-top:0;">Student Vault Verification</h2>
        <p style="color:#cbd5e1; font-size:14px;">Dear <strong>{student_name}</strong> (USN: <code>{usn}</code>),</p>
        <p style="color:#cbd5e1; font-size:14px;">Your single-use 6-digit authentication passcode is:</p>
        <div style="background:#090f1d; border:1px solid #38bdf8; padding:16px; border-radius:10px; font-size:32px; font-weight:bold; letter-spacing:10px; color:#10b981; text-align:center; font-family:monospace; margin:20px 0;">
            {otp}
        </div>
        <p style="color:#94a3b8; font-size:12px;">This passcode expires in <strong>5 minutes</strong>. If you did not initiate this request, please contact the cybersecurity team immediately.</p>
        <hr style="border:none; border-top:1px solid #1e293b; margin:20px 0;">
        <p style="font-size:11px; color:#64748b;">BMS College of Engineering &bull; Defensive Cyber Lab</p>
    </div>
    """

    # 0. Try free Google Apps Script / HTTPS Mail Webhook first (if configured)
    mail_webhook_url = os.environ.get("MAIL_WEBHOOK_URL", "").strip()
    if mail_webhook_url:
        try:
            import json
            import urllib.request

            payload = json.dumps({
                "to": to_email,
                "subject": subject,
                "html": html_body,
                "text": plain_body,
            }).encode("utf-8")
            req = urllib.request.Request(
                mail_webhook_url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                if 200 <= resp.status < 400:
                    print(f"[WEBHOOK MAIL DISPATCH] Email sent to {to_email}", flush=True)
                    return True, "live_webhook"
        except Exception as exc:
            print(f"[WEBHOOK MAIL ERROR] Could not deliver email to {to_email} ({exc}).", flush=True)

    # 1. Try Brevo HTTPS Email API (works on Render Free Tier where SMTP ports are blocked)
    brevo_key = os.environ.get("BREVO_API_KEY", "").strip()
    if brevo_key:
        try:
            import json
            import urllib.request

            sender_email = os.environ.get("SMTP_FROM", smtp_user or "vault-security@bmsce.ac.in").strip()
            payload = json.dumps({
                "sender": {"name": "Student Vault Security", "email": sender_email},
                "to": [{"email": to_email, "name": student_name}],
                "subject": subject,
                "htmlContent": html_body,
                "textContent": plain_body,
            }).encode("utf-8")
            req = urllib.request.Request(
                "https://api.brevo.com/v3/smtp/email",
                data=payload,
                headers={
                    "accept": "application/json",
                    "api-key": brevo_key,
                    "content-type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                if 200 <= resp.status < 300:
                    print(f"[BREVO HTTPS DISPATCH] Email sent to {to_email}", flush=True)
                    return True, "live_brevo"
        except Exception as exc:
            print(f"[BREVO HTTPS ERROR] Could not deliver email to {to_email} ({exc}).", flush=True)

    # 2. If live SMTP credentials are provided, attempt real email delivery
    if smtp_user and smtp_pass:
        try:
            import smtplib
            from email.mime.text import MIMEText
            from email.mime.multipart import MIMEMultipart

            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = from_addr
            msg["To"] = to_email

            msg.attach(MIMEText(plain_body, "plain"))
            msg.attach(MIMEText(html_body, "html"))

            with smtplib.SMTP(smtp_host, smtp_port, timeout=12) as server:
                server.ehlo()
                server.starttls()
                server.ehlo()
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)

            print(f"[LIVE SMTP DISPATCH] Real email successfully sent to {to_email} via {smtp_host}", flush=True)
            return True, "live_smtp"
        except Exception as exc:
            print(f"[LIVE SMTP ERROR] Could not deliver email to {to_email} ({exc}). Falling back to console.", flush=True)

    # Fallback when SMTP is not configured in .env
    print("\n" + "=" * 65)
    print(" [BMSCE INSTITUTIONAL MAIL DISPATCH (CONSOLE FALLBACK)]")
    print(f" Student   : {student_name} ({usn})")
    print(f" Recipient : {to_email}")
    print(f" 2FA OTP   : {otp}  (Expires in 300s)")
    print(f" Status    : To get real emails in your inbox, set SMTP_USER & SMTP_PASS in .env")
    print("=" * 65 + "\n")
    return True, "console_fallback"


def get_current_actor():
    student_id = session.get("student_id")
    if not student_id:
        abort(401)

    return ActorContext(
        actor_id=student_id,
        role="student",
        two_factor_verified=session.get("two_factor_verified", False),
    )


# --------------------------------------------------
# STUDENT ACCOUNT STORE (SIGNUP & LOGIN)
# --------------------------------------------------

USERS_DB_PATH = BASE_DIR / "runtime_vault" / "metadata" / "users.db"


def _init_users_db() -> None:
    USERS_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(USERS_DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                student_id TEXT PRIMARY KEY,
                student_name TEXT NOT NULL,
                college_email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )
        conn.commit()


_init_users_db()


def create_student_account(student_id: str, student_name: str, college_email: str, password: str) -> tuple[bool, str]:
    """Register a new student account with hashed password. Returns (ok, error_message)."""
    _init_users_db()
    with sqlite3.connect(USERS_DB_PATH) as conn:
        existing_usn = conn.execute(
            "SELECT 1 FROM users WHERE student_id = ?", (student_id,)
        ).fetchone()
        if existing_usn:
            return False, f"An account with USN '{student_id}' is already registered. Please sign in."

        existing_email = conn.execute(
            "SELECT 1 FROM users WHERE college_email = ?", (college_email,)
        ).fetchone()
        if existing_email:
            return False, f"An account with email '{college_email}' is already registered. Please sign in."

        conn.execute(
            "INSERT INTO users (student_id, student_name, college_email, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
            (student_id, student_name, college_email, generate_password_hash(password), time.time()),
        )
        conn.commit()
    return True, ""


def authenticate_student_account(identifier: str, password: str) -> dict | None:
    """Authenticate by USN or college email + password. Returns user dict or None."""
    _init_users_db()
    ident_clean = identifier.strip()
    with sqlite3.connect(USERS_DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT student_id, student_name, college_email, password_hash FROM users WHERE student_id = ? OR college_email = ?",
            (ident_clean.upper(), ident_clean.lower()),
        ).fetchone()
    if not row or not check_password_hash(row["password_hash"], password):
        return None
    return {
        "student_id": row["student_id"],
        "student_name": row["student_name"],
        "college_email": row["college_email"],
    }


def _start_2fa_session(student_id: str, student_name: str, college_email: str) -> None:
    """Store pending 2FA session and dispatch OTP email."""
    otp = f"{secrets.randbelow(900000) + 100000:06d}"
    session["student_name"] = student_name
    session["student_id"] = student_id
    session["college_email"] = college_email
    session["otp"] = otp
    session["otp_expiry"] = time.time() + 300
    session["two_factor_verified"] = False

    _, delivery_mode = send_otp_email(college_email, otp, student_name, student_id)
    session["delivery_mode"] = delivery_mode


# --------------------------------------------------
# AUTHENTICATION & DASHBOARD ROUTES
# --------------------------------------------------

@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "")

        if not identifier or not password:
            return render_template(
                "login.html",
                identifier=identifier,
                error="Please enter your USN (or College Email) and password.",
            )

        user = authenticate_student_account(identifier, password)
        if not user:
            service.logger.log_event(
                event_type="USER_LOGIN",
                outcome="FAILED",
                correlation_id=f"auth_{secrets.token_hex(6)}",
                actor_id=identifier.upper(),
                student_id=identifier.upper(),
                details={"reason": "invalid_credentials"},
            )
            return render_template(
                "login.html",
                identifier=identifier,
                error="Invalid USN/Email or password. If you are new, please Sign Up first.",
            )

        service.logger.log_event(
            event_type="USER_LOGIN",
            outcome="SUCCESS_2FA_PENDING",
            correlation_id=f"auth_{secrets.token_hex(6)}",
            actor_id=user["student_id"],
            student_id=user["student_id"],
            details={"email": user["college_email"]},
        )
        _start_2fa_session(user["student_id"], user["student_name"], user["college_email"])
        return redirect(url_for("verify_demo"))

    return render_template("login.html")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        student_name = request.form.get("student_name", "").strip()
        student_id = request.form.get("student_id", "").strip().upper()
        college_email = request.form.get("college_email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not student_name or not student_id or not college_email or not password:
            return render_template(
                "signup.html",
                student_name=student_name,
                student_id=student_id,
                college_email=college_email,
                error="All fields are required.",
            )

        if len(password) < 6:
            return render_template(
                "signup.html",
                student_name=student_name,
                student_id=student_id,
                college_email=college_email,
                error="Password must be at least 6 characters long.",
            )

        if password != confirm_password:
            return render_template(
                "signup.html",
                student_name=student_name,
                student_id=student_id,
                college_email=college_email,
                error="Passwords do not match.",
            )

        ok, err_msg = create_student_account(student_id, student_name, college_email, password)
        if not ok:
            return render_template(
                "signup.html",
                student_name=student_name,
                student_id=student_id,
                college_email=college_email,
                error=err_msg,
            )

        service.logger.log_event(
            event_type="USER_SIGNUP",
            outcome="SUCCESS",
            correlation_id=f"auth_{secrets.token_hex(6)}",
            actor_id=student_id,
            student_id=student_id,
            details={"email": college_email},
        )
        _start_2fa_session(student_id, student_name, college_email)
        return redirect(url_for("verify_demo"))

    return render_template("signup.html")


@app.route("/verify", methods=["GET", "POST"])
def verify_demo():
    student_id = session.get("student_id")
    if not student_id:
        return redirect(url_for("login"))

    student_name = session.get("student_name", "Student")
    college_email = session.get("college_email") or get_student_email(student_id)
    delivery_mode = session.get("delivery_mode", "console_fallback")
    stored_otp = session.get("otp")
    error_message = None

    if request.method == "POST":
        entered_otp = request.form.get("otp", "").strip()
        expiry = session.get("otp_expiry", 0)

        if time.time() > expiry:
            error_message = "Your verification passcode has expired. Please request a new code."
        elif stored_otp and secrets.compare_digest(entered_otp, stored_otp):
            session["two_factor_verified"] = True
            session.pop("otp", None)
            session.pop("otp_expiry", None)
            service.logger.log_event(
                event_type="TWO_FACTOR_VERIFIED",
                outcome="SUCCESS",
                correlation_id=f"auth_{secrets.token_hex(6)}",
                actor_id=student_id,
                student_id=student_id,
                details={"delivery_mode": delivery_mode},
            )
            return redirect(url_for("dashboard"))
        else:
            service.logger.log_event(
                event_type="TWO_FACTOR_VERIFIED",
                outcome="FAILED",
                correlation_id=f"auth_{secrets.token_hex(6)}",
                actor_id=student_id,
                student_id=student_id,
                details={"reason": "incorrect_otp"},
            )
            error_message = "Incorrect passcode. Please check your email and try again."

    return render_template(
        "verify.html",
        student_name=student_name,
        student_id=student_id,
        college_email=college_email,
        error_message=error_message,
    )


@app.route("/resend-otp", methods=["POST"])
def resend_otp():
    student_id = session.get("student_id")
    if not student_id:
        return jsonify({"ok": False, "message": "No active authentication session."}), 401

    student_name = session.get("student_name", "Student")
    college_email = session.get("college_email") or get_student_email(student_id)
    new_otp = f"{secrets.randbelow(900000) + 100000:06d}"

    session["otp"] = new_otp
    session["otp_expiry"] = time.time() + 300

    _, delivery_mode = send_otp_email(college_email, new_otp, student_name, student_id)
    session["delivery_mode"] = delivery_mode

    return jsonify({
        "ok": True,
        "message": f"A new verification passcode was dispatched to {college_email}."
    })


@app.route("/dashboard")
def dashboard():
    student_id = session.get("student_id")
    if not student_id:
        return redirect(url_for("login"))

    if not session.get("two_factor_verified"):
        return redirect(url_for("verify_demo"))

    return render_template(
        "dashboard.html",
        student_id=student_id,
        student_name=session.get("student_name", "Student"),
    )


@app.route("/logout")
def logout():
    student_id = session.get("student_id")
    if student_id:
        service.logger.log_event(
            event_type="USER_LOGOUT",
            outcome="SUCCESS",
            correlation_id=f"auth_{secrets.token_hex(6)}",
            actor_id=student_id,
            student_id=student_id,
            details={},
        )
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------
# SANDBOX DEMONSTRATION HELPERS (PREVIEW & TAMPER)
# --------------------------------------------------

@app.route("/demo/preview/<file_id>", methods=["GET"])
def demo_preview_file(file_id: str):
    """Safely preview the live sandbox file content for demonstration."""
    actor = get_current_actor()
    if not actor.two_factor_verified:
        return jsonify({"ok": False, "error": {"message": "2FA verification required."}}), 403
    tracked = service.metadata.get_tracked_file(file_id)
    if not tracked or tracked.student_id != actor.actor_id:
        return jsonify({"ok": False, "error": {"message": "File not found or access denied."}}), 404

    sandbox_path = service.guard.resolve_sandbox_path(actor.actor_id, tracked.relative_path)
    if not sandbox_path.exists():
        return jsonify({"ok": True, "data": {"exists": False, "path": str(sandbox_path), "content": ""}})

    raw_bytes = sandbox_path.read_bytes()
    preview = raw_bytes[:2048].decode("utf-8", errors="replace")
    return jsonify({
        "ok": True,
        "data": {
            "exists": True,
            "filename": tracked.filename,
            "path": str(sandbox_path),
            "size_bytes": len(raw_bytes),
            "content": preview,
        },
    })


@app.route("/demo/compare/<file_id>", methods=["POST"])
def demo_compare_local_file(file_id: str):
    """Compare an uploaded computer file's SHA-256 against the vault's known-good baseline."""
    import hashlib
    actor = get_current_actor()
    if not actor.two_factor_verified:
        return jsonify({"ok": False, "error": {"message": "2FA verification required."}}), 403
    tracked = service.metadata.get_tracked_file(file_id)
    if not tracked or tracked.student_id != actor.actor_id:
        return jsonify({"ok": False, "error": {"message": "Tracked file not found."}}), 404

    if "file" not in request.files:
        return jsonify({"ok": False, "error": {"message": "No file provided for comparison."}}), 400

    uploaded = request.files["file"]
    raw_bytes = uploaded.read()
    local_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    expected_sha256 = tracked.last_known_good_sha256 or ""
    match = bool(expected_sha256 and secrets.compare_digest(local_sha256, expected_sha256))

    service.logger.log_event(
        event_type="LOCAL_FILE_CHECK",
        outcome="VERIFIED" if match else "TAMPERED_LOCAL_FILE",
        correlation_id=f"chk_{secrets.token_hex(6)}",
        actor_id=actor.actor_id,
        student_id=actor.actor_id,
        file_id=file_id,
        details={"filename": tracked.filename, "uploaded_filename": uploaded.filename, "match": match},
    )

    return jsonify({
        "ok": True,
        "data": {
            "file_id": file_id,
            "filename": tracked.filename,
            "uploaded_filename": uploaded.filename,
            "match": match,
            "status": "VERIFIED" if match else "TAMPERED_LOCAL_FILE",
            "local_sha256": local_sha256,
            "expected_sha256": expected_sha256,
        },
    })


@app.route("/demo/download/<file_id>", methods=["GET"])
def demo_download_file(file_id: str):
    """Download the clean sandbox file back to the user's computer."""
    actor = get_current_actor()
    if not actor.two_factor_verified:
        abort(403)
    tracked = service.metadata.get_tracked_file(file_id)
    if not tracked or tracked.student_id != actor.actor_id:
        abort(404)
    sandbox_path = service.guard.resolve_sandbox_path(actor.actor_id, tracked.relative_path)
    if not sandbox_path.exists():
        abort(404)
    service.logger.log_event(
        event_type="FILE_DOWNLOADED",
        outcome="SUCCESS",
        correlation_id=f"dl_{secrets.token_hex(6)}",
        actor_id=actor.actor_id,
        student_id=actor.actor_id,
        file_id=file_id,
        details={"filename": tracked.filename},
    )
    return send_file(sandbox_path, as_attachment=True, download_name=tracked.filename)


@app.route("/demo/tamper/<file_id>", methods=["POST"])
def demo_tamper_file(file_id: str):
    """Simulate a ransomware/unauthorized modification on the live sandbox file ONLY."""
    actor = get_current_actor()
    if not actor.two_factor_verified:
        return jsonify({"ok": False, "error": {"message": "2FA verification required."}}), 403

    tracked = service.metadata.get_tracked_file(file_id)
    if not tracked or tracked.student_id != actor.actor_id:
        return jsonify({"ok": False, "error": {"message": "File not found or access denied."}}), 404

    sandbox_path = service.guard.resolve_sandbox_path(actor.actor_id, tracked.relative_path)
    simulated_ransomware_payload = (
        f"[SIMULATED_RANSOMWARE_ENCRYPTED_PAYLOAD]\n"
        f"Target: {tracked.filename} ({file_id})\n"
        f"Status: LOCKED_BY_DEMO_SIMULATOR\n"
        f"Ciphertext_Sample: {secrets.token_hex(64)}\n"
        f"Notice: Original student file content has been overwritten in sandbox.\n"
        f"Use Integrity Studio -> Audit All Files Now to detect this tampering!\n"
    )
    sandbox_path.write_text(simulated_ransomware_payload, encoding="utf-8")

    service.logger.log_event(
        event_type="DEMO_TAMPER_SIMULATED",
        outcome="SIMULATED_ATTACK",
        correlation_id=f"sim_{secrets.token_hex(6)}",
        actor_id=actor.actor_id,
        student_id=actor.actor_id,
        file_id=file_id,
        details={"filename": tracked.filename},
    )

    return jsonify({
        "ok": True,
        "data": {
            "file_id": file_id,
            "filename": tracked.filename,
            "sandbox_path": str(sandbox_path),
            "message": f"Simulated ransomware tampering applied to live sandbox file '{tracked.filename}'.",
        },
    })


@app.route("/demo/verify-password", methods=["POST"])
def demo_verify_password():
    """Verify the logged-in student's Vault password before sensitive actions like editing."""
    actor = get_current_actor()
    if not actor.two_factor_verified:
        return jsonify({"ok": False, "error": {"message": "2FA verification required."}}), 403

    payload = request.get_json(silent=True) or {}
    password = str(payload.get("password") or "")
    file_id = payload.get("file_id")

    if not password or not authenticate_student_account(actor.actor_id, password):
        service.logger.log_event(
            event_type="ACCESS_DENIED",
            outcome="DENIED",
            correlation_id=f"pw_{secrets.token_hex(6)}",
            actor_id=actor.actor_id,
            student_id=actor.actor_id,
            file_id=file_id,
            details={"action": "authorized_edit", "reason": "invalid_password"},
        )
        return jsonify({
            "ok": False,
            "error": {"code": "INVALID_PASSWORD", "message": "Incorrect Vault password. Edit blocked!"},
        }), 403

    return jsonify({"ok": True})


@app.route("/demo/remove/<file_id>", methods=["POST"])
def demo_remove_from_vault(file_id: str):
    """Remove a tracked file from the Vault/app only (never touches the user's PC file)."""
    import shutil

    actor = get_current_actor()
    if not actor.two_factor_verified:
        return jsonify({"ok": False, "error": {"message": "2FA verification required."}}), 403

    tracked = service.metadata.get_tracked_file(file_id)
    if not tracked or tracked.student_id != actor.actor_id:
        return jsonify({"ok": False, "error": {"message": "File not found or access denied."}}), 404

    payload = request.get_json(silent=True) or {}
    password = str(payload.get("password") or "")
    if not password or not authenticate_student_account(actor.actor_id, password):
        service.logger.log_event(
            event_type="ACCESS_DENIED",
            outcome="DENIED",
            correlation_id=f"rm_{secrets.token_hex(6)}",
            actor_id=actor.actor_id,
            student_id=actor.actor_id,
            file_id=file_id,
            details={"action": "remove_from_vault", "reason": "invalid_password", "filename": tracked.filename},
        )
        return jsonify({
            "ok": False,
            "error": {"code": "INVALID_PASSWORD", "message": "Incorrect Vault password. Removal blocked!"},
        }), 403

    # 1. Remove live sandbox copy
    sandbox_path = service.guard.resolve_sandbox_path(actor.actor_id, tracked.relative_path)
    if sandbox_path.exists():
        sandbox_path.unlink(missing_ok=True)

    # 2. Remove local vault backup directory for this file (if present)
    vault_file_dir = service.config.vault_root / actor.actor_id / file_id
    if vault_file_dir.exists():
        shutil.rmtree(vault_file_dir, ignore_errors=True)

    # 3. Remove metadata records from SQLite
    with service.metadata._lock:  # noqa: SLF001
        conn = service.metadata._conn  # noqa: SLF001
        conn.execute("DELETE FROM restoration_history WHERE file_id = ?", (file_id,))
        conn.execute("DELETE FROM integrity_checks WHERE file_id = ?", (file_id,))
        conn.execute("DELETE FROM backup_versions WHERE file_id = ?", (file_id,))
        conn.execute("DELETE FROM tracked_files WHERE file_id = ?", (file_id,))
        conn.commit()

    service.logger.log_event(
        event_type="FILE_REMOVED_FROM_VAULT",
        outcome="SUCCESS",
        correlation_id=f"rm_{secrets.token_hex(6)}",
        actor_id=actor.actor_id,
        student_id=actor.actor_id,
        file_id=file_id,
        details={"filename": tracked.filename, "pc_file_untouched": True},
    )

    return jsonify({
        "ok": True,
        "data": {
            "file_id": file_id,
            "filename": tracked.filename,
            "message": f"Removed '{tracked.filename}' from Vault. Your computer file was not touched.",
        },
    })


# --------------------------------------------------
# REGISTER BACKUP REST API BLUEPRINT
# --------------------------------------------------

app.register_blueprint(
    create_backup_blueprint(
        service,
        get_current_actor,
    )
)


# --------------------------------------------------
# APPLICATION RUNTIME
# --------------------------------------------------

if __name__ == "__main__":
    print("\n" + "=" * 55)
    print(" [STUDENT VAULT] CYBER RESILIENCE COMMAND CENTER")
    print(" BMSCE Cybersecurity Lab Demonstration")
    print(" Web Interface: http://127.0.0.1:5000")
    print("=" * 55 + "\n")

    app.run(
        host="0.0.0.0" if os.environ.get("FLOCI_ENV") else "127.0.0.1",
        port=int(os.environ.get("PORT", 5000)),
        debug=False,
    )
