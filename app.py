"""
Demo login aplikacija za seminarski rad iz predmeta
"Zaštita računarskih sistema" — tema: Brute-force napadi.

VAŽNO: Ova aplikacija je namerno pojednostavljena i namenjena ISKLJUČIVO
za lokalnu, kontrolisanu demonstraciju u okviru nastave. Korisnici i
lozinke su izmišljeni testni podaci. Aplikacija se NE sme izlagati
na javnom internetu niti koristiti za napade na realne sisteme.

Aplikacija ima dva režima rada:
  - "RANJIV" režim: bez ograničenja broja pokušaja prijave (rate limiting isključen)
  - "ZAŠTIĆEN" režim: uključeno ograničenje broja pokušaja (rate limiting)
Režim se bira parametrom ?mode=vulnerable ili ?mode=protected,
ili promenljivom okruženja APP_MODE.
"""

from flask import Flask, request, jsonify, render_template, session
from datetime import datetime, timedelta
import os
import time
import hashlib
import json

app = Flask(__name__)
app.secret_key = "seminarski-rad-demo-secret"  # samo za lokalnu demonstraciju

# ---------------------------------------------------------------------------
# "Baza" korisnika (u realnom sistemu bi ovo bila prava baza podataka).
# Lozinke su heširane SHA-256 algoritmom radi ilustracije — u praksi bi
# trebalo koristiti bcrypt/argon2 sa "salt" vrednošću, što je objašnjeno
# i u teorijskom delu seminarskog rada.
# ---------------------------------------------------------------------------

def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

USERS = {
    "marko":  {"password_hash": sha256("123456")},      # namerno slaba lozinka
    "ana":    {"password_hash": sha256("lozinka")},      # namerno slaba lozinka
    "petar":  {"password_hash": sha256("Tr0ub4dor&3X!q9")},  # jaka lozinka (kontrolni primer)
}

# Parametri zaštite (koriste se samo u "protected" režimu)
MAX_ATTEMPTS = 5          # maksimalan broj pokušaja
LOCKOUT_SECONDS = 30       # trajanje blokade naloga nakon prekoračenja

# Evidencija pokušaja prijave po (korisničko_ime, IP adresa)
# struktura: { key: {"count": int, "locked_until": datetime|None} }
login_attempts = {}

# Log svih pokušaja prijave - koristi se za potrebe prakse i analize u radu
ATTEMPT_LOG_PATH = os.path.join(os.path.dirname(__file__), "attempts_log.jsonl")


def get_mode():
    mode = request.args.get("mode") or os.environ.get("APP_MODE", "vulnerable")
    return "protected" if mode == "protected" else "vulnerable"


def log_attempt(username, ip, success, mode):
    entry = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "username": username,
        "ip": ip,
        "success": success,
        "mode": mode,
    }
    with open(ATTEMPT_LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


@app.route("/")
def index():
    mode = get_mode()
    return render_template("login.html", mode=mode)


@app.route("/api/login", methods=["POST"])
def api_login():
    """
    API endpoint za prijavu. Vraća JSON odgovor, što omogućava da ga
    brute-force alat poziva programski (kao pravi napadač).
    """
    mode = get_mode()
    data = request.get_json(silent=True) or request.form
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    ip = request.remote_addr or "127.0.0.1"
    key = f"{username}:{ip}"

    # --- Provera zaključanosti naloga (samo u zaštićenom režimu) ---
    if mode == "protected":
        record = login_attempts.get(key)
        if record and record.get("locked_until"):
            if datetime.now() < record["locked_until"]:
                remaining = (record["locked_until"] - datetime.now()).seconds
                log_attempt(username, ip, False, mode)
                return jsonify({
                    "success": False,
                    "error": "account_locked",
                    "message": f"Nalog je privremeno zaključan. Pokušajte ponovo za {remaining} sekundi."
                }), 429
            else:
                # Blokada istekla, resetuj brojač
                login_attempts[key] = {"count": 0, "locked_until": None}

    # --- Provera kredencijala ---
    user = USERS.get(username)
    success = bool(user) and user["password_hash"] == sha256(password)

    # --- Ažuriranje brojača pokušaja (samo u zaštićenom režimu) ---
    if mode == "protected":
        record = login_attempts.setdefault(key, {"count": 0, "locked_until": None})
        if success:
            login_attempts[key] = {"count": 0, "locked_until": None}
        else:
            record["count"] += 1
            if record["count"] >= MAX_ATTEMPTS:
                record["locked_until"] = datetime.now() + timedelta(seconds=LOCKOUT_SECONDS)
        # Veštačko usporenje (throttling) - dodatna mera zaštite
        time.sleep(0.3)

    log_attempt(username, ip, success, mode)

    if success:
        session["user"] = username
        return jsonify({"success": True, "message": f"Dobrodošli, {username}!"})
    else:
        return jsonify({"success": False, "error": "invalid_credentials",
                         "message": "Pogrešno korisničko ime ili lozinka."}), 401


@app.route("/api/reset", methods=["POST"])
def api_reset():
    """Resetuje brojače pokušaja i log - korisno između demonstracija."""
    login_attempts.clear()
    if os.path.exists(ATTEMPT_LOG_PATH):
        os.remove(ATTEMPT_LOG_PATH)
    return jsonify({"success": True})


@app.route("/api/stats")
def api_stats():
    """Vraća statistiku pokušaja - koristi se za grafikone u radu."""
    if not os.path.exists(ATTEMPT_LOG_PATH):
        return jsonify({"attempts": []})
    with open(ATTEMPT_LOG_PATH, encoding="utf-8") as f:
        lines = [json.loads(l) for l in f if l.strip()]
    return jsonify({"attempts": lines})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
