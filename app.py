"""Recipe Box API — BE104 course skeleton.

A working Flask + SQLite CRUD API for recipes. It stores data perfectly —
and it trusts everyone. There is no authentication and no authorization yet.
That is the point: you will add both, lesson by lesson, in Units 2 and 3.
"""

import sqlite3, os, jwt

from flask import Flask, g, jsonify, request
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from datetime import datetime, timedelta, timezone
from jwt import ExpiredSignatureError, InvalidTokenError

load_dotenv()  # Load environment variables from .env file

JWT_SECRET = os.getenv("JWT_SECRET")
JWT_ALGORITHM = "HS256"

DATABASE = "recipes.db"

app = Flask(__name__)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def recipe_to_dict(row):
    return {
        "id": row["id"],
        "title": row["title"],
        "ingredients": row["ingredients"],
        "instructions": row["instructions"],
        "is_public": bool(row["is_public"]),
    }


@app.get("/")
def hello():
    return jsonify({"message": "Recipe Box API", "recipes": "/recipes"})


@app.get("/recipes")
def list_recipes():
    rows = get_db().execute("SELECT * FROM recipes ORDER BY id").fetchall()
    return jsonify([recipe_to_dict(r) for r in rows])


@app.get("/recipes/<int:recipe_id>")
def get_recipe(recipe_id):
    row = get_db().execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404
    return jsonify(recipe_to_dict(row))


@app.post("/recipes")
def create_recipe():
    # ---AUTHENTICATION---
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return jsonify({"error": "Authorization header missing or invalid"}), 401
    token = auth_header.split(" ")[1]
    try:
        print("Decoding token...")
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        print("Decode OK, payload:", payload)
    except ExpiredSignatureError:
        print("Token expired!")
        return jsonify({"error": "Token has expired"}), 401
    except InvalidTokenError as e:
        print("Invalid token:", e)
        return jsonify({"error": "Invalid token"}), 401
    user_id = payload.get("sub")
    # ---END AUTHENTICATION---

    data = request.get_json(silent=True)
    if not data or not data.get("title") or not data.get("ingredients"):
        return jsonify({"error": "title and ingredients are required"}), 400
    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO recipes (title, ingredients, instructions, is_public, owner_id)"
            " VALUES (?, ?, ?, ?, ?)",
            (
                data["title"],
                data["ingredients"],
                data.get("instructions", ""),
                1 if data.get("is_public", True) else 0,
                user_id,
            ),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (cur.lastrowid,)
    ).fetchone()
    return jsonify(recipe_to_dict(row)), 201


@app.patch("/recipes/<int:recipe_id>")
def update_recipe(recipe_id):
    # ---AUTHENTICATION---
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return jsonify({"error": "Authorization header missing or invalid"}), 401
    token = auth_header.split(" ")[1]
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except ExpiredSignatureError:
        return jsonify({"error": "Token has expired"}), 401
    except InvalidTokenError:
        return jsonify({"error": "Invalid token"}), 401
    user_id = payload.get("sub")
    # ---END AUTHENTICATION---

    db = get_db()

    # ---AUTHORIZATION---
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404
    if row["owner_id"] != str(user_id) and payload.get("role") != "admin":
        return jsonify(
            {"error": "You do not have permission to update this recipe"}
        ), 403
    # ---END AUTHORIZATION---

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "a JSON body is required"}), 400
    fields, values = [], []
    for column in ("title", "ingredients", "instructions"):
        if column in data:
            fields.append(f"{column} = ?")
            values.append(data[column])
    if "is_public" in data:
        fields.append("is_public = ?")
        values.append(1 if data["is_public"] else 0)
    if not fields:
        return jsonify({"error": "nothing to update"}), 400

    values.append(recipe_id)
    try:
        cur = db.execute(
            f"UPDATE recipes SET {', '.join(fields)} WHERE id = ?", values
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409

    # At this point, cur.rowcount should not be 0 because we already checked existence,
    # but you can keep this for safety if you like:
    if cur.rowcount == 0:
        return jsonify({"error": "recipe not found"}), 404

    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    return jsonify(recipe_to_dict(row))


@app.delete("/recipes/<int:recipe_id>")
def delete_recipe(recipe_id):
    # ---AUTHENTICATION---
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return jsonify({"error": "Authorization header missing or invalid"}), 401
    token = auth_header.split(" ")[1]
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except ExpiredSignatureError:
        return jsonify({"error": "Token has expired"}), 401
    except InvalidTokenError:
        return jsonify({"error": "Invalid token"}), 401
    user_id = payload.get("sub")
    # ---END AUTHENTICATION---

    # ---AUTHORIZATION---
    db = get_db()
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404
    if row["owner_id"] != str(user_id) and payload.get("role") != "admin":
        return jsonify(
            {"error": "You do not have permission to delete this recipe"}
        ), 403
    # ---END AUTHORIZATION---

    cur = db.execute("DELETE FROM recipes WHERE id = ?", (recipe_id,))
    db.commit()
    if cur.rowcount == 0:
        return jsonify({"error": "recipe not found"}), 404
    return "", 204

@app.post("/register")
def register():
    data = request.get_json(silent=True)
    if (
        not data
        or not data.get("username")
        or not data.get("email")
        or not data.get("password")
    ):
        return jsonify({"error": "username, email, and password are required"}), 400

    db = get_db()

    password_hash = generate_password_hash(data["password"], method="pbkdf2:sha256")

    try:
        cur = db.execute(
            """INSERT INTO users (username, email,name, password_hash) 
            VALUES (?, ?, ?, ?)
            """,
            (
                data["username"],
                data["email"],
                data.get("name", ""),
                password_hash,
            ),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a user with that username or email already exists"}), 409

    row = db.execute(
        "SELECT * FROM users WHERE id = ?", 
        (cur.lastrowid,)
    ).fetchone()

    return jsonify({
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "name": row["name"],
    }), 201

@app.post("/login")
def login():
    data = request.get_json(silent=True)
    if not data or not data.get("username") or not data.get("password"):
        return jsonify({"error": "username and password are required"}), 400
    
    db = get_db()
    row = db.execute(
        "SELECT * FROM users WHERE username = ?", (data["username"],)
    ).fetchone()

    if row is None:
        return jsonify({"error": "invalid username or password"}), 401

    if not check_password_hash(row["password_hash"], data["password"]):
        return jsonify({"error": "invalid username or password"}), 401

    payload = {
        "sub": str(row["id"]),
        "exp": datetime.now(timezone.utc) + timedelta(minutes=60),  # Token expires in 60 minutes
        "role": row["role"]
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm="HS256")

    return jsonify({"token": token}), 200

if __name__ == "__main__":
    app.run(debug=True)
