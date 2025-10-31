from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from functools import wraps
from dotenv import load_dotenv
from supabase import create_client
import os

# Flask App
app = Flask(__name__)
app.secret_key = "super-secret-demo-key"

# --- RBAC definitions ---
ROLE_PERMISSIONS = {
    "Admin": {"create", "delete", "view"},
    "Developer": {"create", "view"},
    "Viewer": {"view"},
}

USERS = {
    "Lucky": "Admin",
    "Darshil": "Developer",
    "Ayush": "Viewer",
}

RESOURCES = []
NEXT_ID = 1


# --- Helpers ---
def current_user():
    username = session.get("username")
    if not username:
        return None, None
    return username, USERS.get(username)


def has_permission(role, perm):
    return perm in ROLE_PERMISSIONS.get(role, set())


def require_permission(perm):
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            username, role = current_user()
            if not username:
                flash("Please log in first.", "warning")
                return redirect(url_for("login"))
            if not has_permission(role, perm):
                return render_template("403.html", username=username, role=role, perm=perm), 403
            return f(*args, **kwargs)
        return wrapped
    return decorator


# --- RBAC Routes ---
@app.route("/")
def index():
    username, role = current_user()
    return render_template("index.html", username=username, role=role)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        if username in USERS:
            session["username"] = username
            flash(f"Welcome, {username}!", "success")
            return redirect(url_for("list_resources"))
        else:
            flash("Invalid username.", "danger")
    return render_template("login.html", users=USERS)


@app.route("/logout")
def logout():
    session.pop("username", None)
    flash("You’ve been logged out.", "info")
    return redirect(url_for("index"))


@app.route("/resources")
@require_permission("view")
def list_resources():
    username, role = current_user()
    return render_template("resources.html", username=username, role=role, resources=RESOURCES)


@app.route("/resources/create", methods=["GET", "POST"])
@require_permission("create")
def create_resource():
    global NEXT_ID
    if request.method == "POST":
        name = request.form.get("name")
        if name:
            RESOURCES.append({"id": NEXT_ID, "name": name, "owner": session["username"]})
            NEXT_ID += 1
            flash(f"Resource '{name}' created successfully.", "success")
            return redirect(url_for("list_resources"))
    username, role = current_user()
    return render_template("create.html", username=username, role=role)


@app.route("/resources/delete/<int:id>", methods=["POST"])
@require_permission("delete")
def delete_resource(id):
    global RESOURCES
    RESOURCES = [r for r in RESOURCES if r["id"] != id]
    flash(f"Resource #{id} deleted.", "danger")
    return redirect(url_for("list_resources"))

if __name__ == "__main__":
    app.run(debug=True)
