Security Audit Note — Recipe Box API

Password storage: users table stores pbkdf2:sha256 password hashes via generate_password_hash, never plaintext passwords.

Middleware: @token_required centralizes Bearer token parsing and HS256 JWT signature/expiration checks (JWT_SECRET from .env), and all protected recipe routes (POST /recipes, PATCH /recipes/<id>, DELETE /recipes/<id>) use it.

Auth tests (PATCH /recipes/<id>):

No token -> 401, "Authorization header missing or invalid"

Fake / invalid / expired token -> 401, "Invalid token" / "Token has expired"

Owner token -> 200, updated fields persisted in recipes.db

Authorization (ownership): Non-owner PATCH -> 403, "You do not have permission to update this recipe", record unchanged.

Admin moderation (DELETE /recipes/<id>):

Non-admin / non-owner -> 403, "You do not have permission to delete this recipe"

Admin (role == "admin") -> 204, follow-up GET /recipes/<id> -> 404 ("recipe not found")

Regression: Earlier unauthorized/non-owner update bypass now returns 403 and leaves stored recipe data untouched.