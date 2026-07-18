from flask import Flask, request, jsonify
from flask_cors import CORS
import mysql.connector
import bcrypt
import secrets

app = Flask(__name__)
CORS(app)
ACTIVE_SESSIONS = {}


def authenticated_user_id():
    authorization = request.headers.get("Authorization", "")
    if not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    return ACTIVE_SESSIONS.get(token)

def get_db_connection():
    return mysql.connector.connect(
        host="localhost",
        user="root",       
        password="",         
        database="iartios"
    )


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
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO Utilisateur (nom, prenom, email, password_hash) VALUES (%s, %s, %s, %s)",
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
    except mysql.connector.errors.IntegrityError:
        return jsonify({"error": "Un compte existe déjà avec cet email"}), 409
    finally:
        cursor.close()
        conn.close()


@app.route("/profile/<int:user_id>", methods=["PATCH"])
def update_profile(user_id):
    data = request.get_json(silent=True) or {}
    date_naissance = data.get("date_naissance")
    telephone = data.get("telephone")

    if not all([date_naissance, telephone]):
        return jsonify({"error": "Champs manquants"}), 400

    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "UPDATE Utilisateur SET date_naissance = %s, telephone = %s WHERE id = %s",
            (date_naissance, telephone, user_id)
        )
        conn.commit()
        if cursor.rowcount == 0:
            return jsonify({"error": "Utilisateur introuvable"}), 404
        return jsonify({"message": "Profil complété avec succès"}), 200
    finally:
        cursor.close()
        conn.close()


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = data.get("email")
    password = data.get("password")

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM Utilisateur WHERE email = %s", (email,))
    user = cursor.fetchone()
    cursor.close()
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
        "email": user.get("email", ""),
        "telephone": user.get("telephone", ""),
        "session_token": session_token,
    }), 200


@app.route("/historique/<int:user_id>", methods=["GET"])
def get_historique(user_id):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT
                h.id,
                c.contenu AS conversation,
                h.resultat,
                h.date_interaction
            FROM Historique h
            JOIN Commande c ON h.commande_id = c.id
            JOIN Conversation conv ON c.conversation_id = conv.id
            WHERE conv.utilisateur_id = %s
            ORDER BY h.date_interaction ASC, h.id ASC
            """,
            (user_id,)
        )
        historique = []
        for row in cursor.fetchall():
            date_interaction = row.get("date_interaction")
            historique.append({
                "id": row.get("id"),
                "conversation": row.get("conversation") or "",
                "resultat": row.get("resultat") or "",
                "date_interaction": date_interaction.isoformat() if date_interaction else None,
            })
        return jsonify({"historique": historique}), 200
    finally:
        cursor.close()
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
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO Conversation (utilisateur_id, date_debut) VALUES (%s, NOW())",
            (user_id,)
        )
        conversation_id = cursor.lastrowid

        cursor.execute(
            """
            INSERT INTO Commande (conversation_id, contenu, type_commande, statut)
            VALUES (%s, %s, %s, %s)
            """,
            (conversation_id, conversation, "texte", "terminee")
        )
        commande_id = cursor.lastrowid

        cursor.execute(
            "INSERT INTO Historique (commande_id, resultat) VALUES (%s, %s)",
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
    except mysql.connector.Error as error:
        conn.rollback()
        return jsonify({"error": str(error)}), 500
    finally:
        cursor.close()
        conn.close()


@app.route("/historique/item/<int:historique_id>", methods=["DELETE"])
def delete_historique_item(historique_id):
    user_id = authenticated_user_id()
    if not user_id:
        return jsonify({"error": "Session invalide ou expirée"}), 401

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT h.id, h.commande_id, c.conversation_id
            FROM Historique h
            JOIN Commande c ON h.commande_id = c.id
            JOIN Conversation conv ON c.conversation_id = conv.id
            WHERE h.id = %s AND conv.utilisateur_id = %s
            """,
            (historique_id, user_id),
        )
        row = cursor.fetchone()
        if not row:
            return jsonify({"error": "Historique introuvable"}), 404

        cursor.execute("DELETE FROM Historique WHERE id = %s", (historique_id,))
        cursor.execute("DELETE FROM Commande WHERE id = %s", (row["commande_id"],))
        cursor.execute("DELETE FROM Conversation WHERE id = %s", (row["conversation_id"],))
        conn.commit()
        return jsonify({"message": "Historique supprimé"}), 200
    except mysql.connector.Error as error:
        conn.rollback()
        return jsonify({"error": str(error)}), 500
    finally:
        cursor.close()
        conn.close()


@app.route("/historique/<int:user_id>", methods=["DELETE"])
def delete_user_historique(user_id):
    if authenticated_user_id() != user_id:
        return jsonify({"error": "Session invalide ou utilisateur incorrect"}), 403

    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT id FROM Conversation WHERE utilisateur_id = %s", (user_id,))
        conversation_ids = [row[0] for row in cursor.fetchall()]
        if conversation_ids:
            placeholders = ",".join(["%s"] * len(conversation_ids))
            cursor.execute(
                f"SELECT id FROM Commande WHERE conversation_id IN ({placeholders})",
                tuple(conversation_ids),
            )
            commande_ids = [row[0] for row in cursor.fetchall()]
            if commande_ids:
                command_placeholders = ",".join(["%s"] * len(commande_ids))
                cursor.execute(
                    f"DELETE FROM Historique WHERE commande_id IN ({command_placeholders})",
                    tuple(commande_ids),
                )
            cursor.execute(
                f"DELETE FROM Commande WHERE conversation_id IN ({placeholders})",
                tuple(conversation_ids),
            )
            cursor.execute(
                f"DELETE FROM Conversation WHERE id IN ({placeholders})",
                tuple(conversation_ids),
            )
        conn.commit()
        return jsonify({"message": "Historique utilisateur supprimé"}), 200
    except mysql.connector.Error as error:
        conn.rollback()
        return jsonify({"error": str(error)}), 500
    finally:
        cursor.close()
        conn.close()


if __name__ == "__main__":
    app.run(debug=True, port=5000)
