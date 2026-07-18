# iArtios Backend

REST API for the **iArtios** project. It manages user registration, login, and interaction history through a MySQL database.

## Prerequisites

- Python 3.10 or later
- A running MySQL server

## Installation

```bash
git clone https://github.com/MWiame/iartios-backend.git
cd iartios-backend

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Database setup

Create a MySQL database named `iartios` with the following tables:

- `Utilisateur`
- `Conversation`
- `Commande`
- `Historique`

Database settings are currently defined in `get_db_connection()` in `app.py`:

```python
host="localhost"
user="root"
password=""
database="iartios"
```

Update these values to match your local MySQL configuration before starting the API.

## Run the API

```bash
python3 app.py
```

The API will be available at `http://127.0.0.1:5000`.

## Main endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `POST` | `/register` | Creates a user account. |
| `POST` | `/login` | Authenticates a user and returns a session token. |
| `PATCH` | `/profile/<user_id>` | Updates a user's date of birth and phone number. |
| `GET` | `/historique/<user_id>` | Returns a user's interaction history. |
| `GET` | `/historique?utilisateur_id=<id>` | Returns a user's interaction history. |
| `POST` | `/historique` | Stores an interaction. |
| `DELETE` | `/historique/item/<historique_id>` | Deletes one interaction. |
| `DELETE` | `/historique/<user_id>` | Deletes all interactions for a user. |

Deletion endpoints require this request header:

```http
Authorization: Bearer <session_token>
```

The `session_token` is returned when a user registers or logs in.

## Examples

Create an account:

```bash
curl -X POST http://127.0.0.1:5000/register \
  -H "Content-Type: application/json" \
  -d '{"nom":"Doe","prenom":"Jane","email":"jane@example.com","password":"your-password"}'
```

Log in:

```bash
curl -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"email":"jane@example.com","password":"your-password"}'
```

## Dependencies

- Flask
- Flask-Cors
- mysql-connector-python
- bcrypt
