from flask import Flask, request, jsonify
from flask_cors import CORS
import sqlite3
import bcrypt
import secrets
import smtplib
import os
from pathlib import Path
import requests as http_requests
from email.mime.text import MIMEText
from datetime import datetime, timedelta
from dotenv import load_dotenv

# Charge le fichier .env situé à côté de ce fichier (jamais inclus dans le
# build/le dépôt Git, voir .gitignore).
load_dotenv(Path(__file__).resolve().parent / ".env")

app = Flask(__name__)
CORS(app)
ACTIVE_SESSIONS = {}
RESET_CODES = {}  # email -> {"code": str, "expires": datetime}

# ------------------------------------------------------------------
# Config email (mot de passe oublié) — remplace par tes identifiants
# ------------------------------------------------------------------
SMTP_EMAIL = os.environ.get("IARTIOS_SMTP_EMAIL", "")
SMTP_APP_PASSWORD = os.environ.get("IARTIOS_SMTP_APP_PASSWORD", "")

# ------------------------------------------------------------------
# Config Google OAuth (connexion avec Google)
# ------------------------------------------------------------------
GOOGLE_CLIENT_ID = os.environ.get("IARTIOS_GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.environ.get("IARTIOS_GOOGLE_CLIENT_SECRET", "")
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo"

# ------------------------------------------------------------------
# Base de données locale SQLite (un fichier, pas de serveur à lancer)
# ------------------------------------------------------------------
DEFAULT_DB_DIR = Path(__file__).resolve().parent
DB_DIR = Path.home() / "Library" / "Application Support" / "iArtios"
try:
    DB_DIR.mkdir(parents=True, exist_ok=True)
except OSError:
    DB_DIR = DEFAULT_DB_DIR
DB_PATH = DB_DIR / "iartios.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS Utilisateur (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nom TEXT NOT NULL,
    prenom TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    date_naissance TEXT,
    telephone TEXT
);

CREATE TABLE IF NOT EXISTS Conversation (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    utilisateur_id INTEGER NOT NULL,
    date_debut TEXT NOT NULL,
    FOREIGN KEY (utilisateur_id) REFERENCES Utilisateur(id)
);

CREATE TABLE IF NOT EXISTS Commande (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id INTEGER NOT NULL,
    contenu TEXT,
    type_commande TEXT,
    statut TEXT,
    FOREIGN KEY (conversation_id) REFERENCES Conversation(id)
);

CREATE TABLE IF NOT EXISTS Historique (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    commande_id INTEGER NOT NULL,
    resultat TEXT,
    date_interaction TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (commande_id) REFERENCES Commande(id)
);
"""


def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    conn = get_db_connection()
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()


def send_email(to, subject, body):
    if not SMTP_EMAIL or not SMTP_APP_PASSWORD:
        raise RuntimeError("Configuration SMTP manquante (variables d'environnement).")
    msg = MIMEText(body)
    msg["Subject"] = subject
    msg["From"] = SMTP_EMAIL
    msg["To"] = to
    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
        server.login(SMTP_EMAIL, SMTP_APP_PASSWORD)
        server.send_message(msg)


def authenticated_user_id():
    authorization = request.headers.get("Authorization", "")
    if not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    return ACTIVE_SESSIONS.get(token)


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    nom = data.get("nom")
    prenom = data.get("prenom")
    email = data.get("email")
    password = data.get("password")

    if not all([nom, prenom, email, password]):
        return jsonify({"error": "Champs manquants"}), 400

    hashed_pw = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

    conn = get_db_connection()
    try:
        cursor = conn.execute(
            "INSERT INTO Utilisateur (nom, prenom, email, password_hash) VALUES (?, ?, ?, ?)",
            (nom, prenom, email, hashed_pw.decode("utf-8"))
        )
        conn.commit()
        user_id = cursor.lastrowid
        session_token = secrets.token_urlsafe(32)
        ACTIVE_SESSIONS[session_token] = user_id
        return jsonify({
            "message": "Compte créé avec succès",
            "id": user_id,
            "prenom": prenom,
            "nom": nom,
            "email": email,
            "session_token": session_token,
        }), 201
    except sqlite3.IntegrityError:
        return jsonify({"error": "Un compte existe déjà avec cet email"}), 409
    finally:
        conn.close()


@app.route("/profile/<int:user_id>", methods=["PATCH"])
def update_profile(user_id):
    data = request.get_json(silent=True) or {}
    date_naissance = data.get("date_naissance")
    telephone = data.get("telephone")

    if not all([date_naissance, telephone]):
        return jsonify({"error": "Champs manquants"}), 400

    conn = get_db_connection()
    try:
        cursor = conn.execute(
            "UPDATE Utilisateur SET date_naissance = ?, telephone = ? WHERE id = ?",
            (date_naissance, telephone, user_id)
        )
        conn.commit()
        if cursor.rowcount == 0:
            return jsonify({"error": "Utilisateur introuvable"}), 404
        return jsonify({"message": "Profil complété avec succès"}), 200
    finally:
        conn.close()


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = data.get("email")
    password = data.get("password")

    conn = get_db_connection()
    try:
        user = conn.execute("SELECT * FROM Utilisateur WHERE email = ?", (email,)).fetchone()
    finally:
        conn.close()

    if not user:
        return jsonify({"error": "Email ou mot de passe incorrect"}), 401

    if not bcrypt.checkpw(password.encode("utf-8"), user["password_hash"].encode("utf-8")):
        return jsonify({"error": "Email ou mot de passe incorrect"}), 401

    session_token = secrets.token_urlsafe(32)
    ACTIVE_SESSIONS[session_token] = user["id"]
    return jsonify({
        "message": "Connexion réussie",
        "id": user["id"],
        "prenom": user["prenom"],
        "nom": user["nom"],
        "email": user["email"] or "",
        "telephone": user["telephone"] or "",
        "session_token": session_token,
    }), 200


# ------------------------------------------------------------------
# Connexion avec Google
# ------------------------------------------------------------------
@app.route("/auth/google", methods=["POST"])
def auth_google():
    data = request.get_json(silent=True) or {}
    code = data.get("code")
    redirect_uri = data.get("redirect_uri")
    if not code or not redirect_uri:
        return jsonify({"error": "code ou redirect_uri manquant"}), 400

    token_response = http_requests.post(GOOGLE_TOKEN_URL, data={
        "code": code,
        "client_id": GOOGLE_CLIENT_ID,
        "client_secret": GOOGLE_CLIENT_SECRET,
        "redirect_uri": redirect_uri,
        "grant_type": "authorization_code",
    })
    if token_response.status_code != 200:
        return jsonify({"error": "Échange du code Google impossible", "details": token_response.text}), 400
    access_token = token_response.json().get("access_token")

    userinfo_response = http_requests.get(
        GOOGLE_USERINFO_URL,
        headers={"Authorization": f"Bearer {access_token}"}
    )
    if userinfo_response.status_code != 200:
        return jsonify({"error": "Profil Google introuvable"}), 400
    profile = userinfo_response.json()
    email = profile.get("email")
    if not email:
        return jsonify({"error": "Email Google introuvable"}), 400

    conn = get_db_connection()
    try:
        user = conn.execute("SELECT * FROM Utilisateur WHERE email = ?", (email,)).fetchone()

        if not user:
            return jsonify({"error": "Aucun compte associé à cet email Google. Inscrivez-vous d'abord."}), 404

        session_token = secrets.token_urlsafe(32)
        ACTIVE_SESSIONS[session_token] = user["id"]
        return jsonify({
            "message": "Connexion Google réussie",
            "id": user["id"],
            "prenom": user["prenom"],
            "nom": user["nom"],
            "email": user["email"] or "",
            "telephone": user["telephone"] or "",
            "session_token": session_token,
        }), 200
    finally:
        conn.close()


# ------------------------------------------------------------------
# Mot de passe oublié
# ------------------------------------------------------------------
@app.route("/password/forgot", methods=["POST"])
def forgot_password():
    email = (request.get_json(silent=True) or {}).get("email")
    if not email:
        return jsonify({"error": "Email manquant"}), 400

    conn = get_db_connection()
    try:
        user = conn.execute("SELECT id FROM Utilisateur WHERE email = ?", (email,)).fetchone()
    finally:
        conn.close()
    if not user:
        return jsonify({"error": "Email introuvable"}), 404

    code = str(secrets.randbelow(900000) + 100000)
    RESET_CODES[email] = {"code": code, "expires": datetime.now() + timedelta(minutes=15)}
    try:
        send_email(email, "Code de réinitialisation iArtios", f"Votre code : {code}")
    except Exception as error:
        return jsonify({"error": f"Envoi de l'email impossible : {error}"}), 500
    return jsonify({"message": "Code envoyé"}), 200


@app.route("/password/reset", methods=["POST"])
def reset_password():
    data = request.get_json(silent=True) or {}
    email = data.get("email")
    code = data.get("code")
    new_password = data.get("new_password")

    entry = RESET_CODES.get(email)
    if not entry or entry["code"] != code or datetime.now() > entry["expires"]:
        return jsonify({"error": "Code invalide ou expiré"}), 400
    if not new_password:
        return jsonify({"error": "Nouveau mot de passe manquant"}), 400

    hashed_pw = bcrypt.hashpw(new_password.encode("utf-8"), bcrypt.gensalt())
    conn = get_db_connection()
    try:
        conn.execute(
            "UPDATE Utilisateur SET password_hash = ? WHERE email = ?",
            (hashed_pw.decode("utf-8"), email)
        )
        conn.commit()
    finally:
        conn.close()

    del RESET_CODES[email]
    return jsonify({"message": "Mot de passe modifié"}), 200


@app.route("/historique/<int:user_id>", methods=["GET"])
def get_historique(user_id):
    conn = get_db_connection()
    try:
        rows = conn.execute(
            """
            SELECT
                h.id AS id,
                c.contenu AS conversation,
                h.resultat AS resultat,
                h.date_interaction AS date_interaction
            FROM Historique h
            JOIN Commande c ON h.commande_id = c.id
            JOIN Conversation conv ON c.conversation_id = conv.id
            WHERE conv.utilisateur_id = ?
            ORDER BY h.date_interaction ASC, h.id ASC
            """,
            (user_id,)
        ).fetchall()
        historique = [
            {
                "id": row["id"],
                "conversation": row["conversation"] or "",
                "resultat": row["resultat"] or "",
                "date_interaction": row["date_interaction"],
            }
            for row in rows
        ]
        return jsonify({"historique": historique}), 200
    finally:
        conn.close()


@app.route("/historique", methods=["GET", "POST"])
def historique():
    if request.method == "GET":
        user_id = request.args.get("utilisateur_id", type=int) or request.args.get("user_id", type=int)
        if not user_id:
            return jsonify({"error": "utilisateur_id manquant"}), 400
        return get_historique(user_id)

    data = request.get_json(silent=True) or {}
    user_id = data.get("utilisateur_id") or data.get("user_id")
    conversation = data.get("conversation") or data.get("commande")
    resultat = data.get("resultat") or data.get("reponse") or ""

    if not all([user_id, conversation]):
        return jsonify({"error": "utilisateur_id et conversation sont requis"}), 400

    conn = get_db_connection()
    try:
        cursor = conn.execute(
            "INSERT INTO Conversation (utilisateur_id, date_debut) VALUES (?, datetime('now'))",
            (user_id,)
        )
        conversation_id = cursor.lastrowid

        cursor = conn.execute(
            """
            INSERT INTO Commande (conversation_id, contenu, type_commande, statut)
            VALUES (?, ?, ?, ?)
            """,
            (conversation_id, conversation, "texte", "terminee")
        )
        commande_id = cursor.lastrowid

        cursor = conn.execute(
            "INSERT INTO Historique (commande_id, resultat) VALUES (?, ?)",
            (commande_id, resultat)
        )
        historique_id = cursor.lastrowid
        conn.commit()

        return jsonify({
            "message": "Historique enregistré",
            "id": historique_id,
            "commande_id": commande_id,
            "conversation_id": conversation_id,
        }), 201
    except sqlite3.Error as error:
        conn.rollback()
        return jsonify({"error": str(error)}), 500
    finally:
        conn.close()


@app.route("/historique/item/<int:historique_id>", methods=["DELETE"])
def delete_historique_item(historique_id):
    user_id = authenticated_user_id()
    if not user_id:
        return jsonify({"error": "Session invalide ou expirée"}), 401

    conn = get_db_connection()
    try:
        row = conn.execute(
            """
            SELECT h.id, h.commande_id, c.conversation_id
            FROM Historique h
            JOIN Commande c ON h.commande_id = c.id
            JOIN Conversation conv ON c.conversation_id = conv.id
            WHERE h.id = ? AND conv.utilisateur_id = ?
            """,
            (historique_id, user_id),
        ).fetchone()
        if not row:
            return jsonify({"error": "Historique introuvable"}), 404

        conn.execute("DELETE FROM Historique WHERE id = ?", (historique_id,))
        conn.execute("DELETE FROM Commande WHERE id = ?", (row["commande_id"],))
        conn.execute("DELETE FROM Conversation WHERE id = ?", (row["conversation_id"],))
        conn.commit()
        return jsonify({"message": "Historique supprimé"}), 200
    except sqlite3.Error as error:
        conn.rollback()
        return jsonify({"error": str(error)}), 500
    finally:
        conn.close()


@app.route("/historique/<int:user_id>", methods=["DELETE"])
def delete_user_historique(user_id):
    if authenticated_user_id() != user_id:
        return jsonify({"error": "Session invalide ou utilisateur incorrect"}), 403

    conn = get_db_connection()
    try:
        conversation_ids = [
            row["id"] for row in
            conn.execute("SELECT id FROM Conversation WHERE utilisateur_id = ?", (user_id,)).fetchall()
        ]
        if conversation_ids:
            placeholders = ",".join(["?"] * len(conversation_ids))
            commande_ids = [
                row["id"] for row in
                conn.execute(
                    f"SELECT id FROM Commande WHERE conversation_id IN ({placeholders})",
                    tuple(conversation_ids),
                ).fetchall()
            ]
            if commande_ids:
                command_placeholders = ",".join(["?"] * len(commande_ids))
                conn.execute(
                    f"DELETE FROM Historique WHERE commande_id IN ({command_placeholders})",
                    tuple(commande_ids),
                )
            conn.execute(
                f"DELETE FROM Commande WHERE conversation_id IN ({placeholders})",
                tuple(conversation_ids),
            )
            conn.execute(
                f"DELETE FROM Conversation WHERE id IN ({placeholders})",
                tuple(conversation_ids),
            )
        conn.commit()
        return jsonify({"message": "Historique utilisateur supprimé"}), 200
    except sqlite3.Error as error:
        conn.rollback()
        return jsonify({"error": str(error)}), 500
    finally:
        conn.close()


if __name__ == "__main__":
    init_db()
    app.run(debug=False, port=5000)