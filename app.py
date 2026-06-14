import os
from flask import Flask, request, jsonify, render_template,  redirect, url_for, current_app
from flask_login import (
    LoginManager,
    UserMixin,
    login_user,
    logout_user,
    login_required,
    current_user,
)
from werkzeug.security import generate_password_hash, check_password_hash
import database
from parser import parse_log_file
from features import build_feature_matrix
from model import run_isolation_forest
from pdf_report import build_pdf_report

MAX_FILE_BYTES = 50 * 1024 * 1024


class User(UserMixin):
    def __init__(self, id, email):
        self.id = id
        self.email = email


def create_app(db_path=None):
    if db_path is not None:
        database.DB_PATH = db_path
    database.init_db()

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_BYTES
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-key-change-in-production")
    app.config["DB_PATH"] = db_path

    login_manager = LoginManager()
    login_manager.login_view = "login"
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id):
        data = database.get_user_by_id(int(user_id), db_path=current_app.config.get("DB_PATH"))
        if data:
            return User(data["id"], data["email"])
        return None

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            email = request.form.get("email", "").strip()
            password = request.form.get("password", "")
            if not email or not password:
                return render_template("register.html", error="Email and password are required.")
            if database.get_user_by_email(email):
                return render_template("register.html", error="Email already registered.")
            hashed = generate_password_hash(password)
            user_id = database.create_user(email, hashed)
            if user_id is None:
                return render_template("register.html", error="Email already registered.")
            login_user(User(user_id, email))
            return redirect(url_for("index"))
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip()
            password = request.form.get("password", "")
            data = database.get_user_by_email(email)
            if not data or not check_password_hash(data["password_hash"], password):
                return render_template("login.html", error="Invalid email or password.")
            login_user(User(data["id"], data["email"]))
            return redirect(url_for("index"))
        return render_template("login.html")

    @app.route("/logout")
    def logout():
        logout_user()
        return redirect(url_for("index"))

    @app.route("/upload", methods=["POST"])
    def upload():
        if "file" not in request.files:
            return jsonify({"error": "No file provided"}), 400
        f = request.files["file"]
        if not f.filename:
            return jsonify({"error": "Empty filename"}), 400
        ext = os.path.splitext(f.filename)[1].lower()
        if ext not in (".log", ".txt"):
            return jsonify({"error": "Only .log and .txt files are supported"}), 400

        content = f.read().decode("utf-8", errors="replace")
        if not content.strip():
            return jsonify({"error": "File is empty"}), 400

        try:
            contamination = float(request.form.get("contamination", 0.05))
            contamination = max(0.01, min(0.20, contamination))
        except ValueError:
            contamination = 0.05

        events = parse_log_file(content)
        if not events:
            return jsonify({"error": "No recognizable log entries found"}), 400

        feature_df = build_feature_matrix(events)
        if feature_df.empty:
            return jsonify({"error": "Could not extract features from log"}), 400

        result_df = run_isolation_forest(feature_df, contamination=contamination)
        anomaly_count = int(result_df["is_anomaly"].sum())
        user_id = current_user.id if current_user.is_authenticated else None
        session_id = database.save_session(f.filename, len(events), anomaly_count, user_id=user_id)
        database.save_events(session_id, result_df)
        return jsonify({"session_id": session_id})

    @app.route("/stats/<int:session_id>")
    def stats(session_id):
        data = database.get_stats(session_id)
        if not data:
            return jsonify({"error": "Session not found"}), 404
        return jsonify(data)

    @app.route("/events/<int:session_id>")
    def events(session_id):
        try:
            page = max(1, int(request.args.get("page", 1)))
            per_page = max(1, min(200, int(request.args.get("per_page", 50))))
        except (ValueError, TypeError):
            page, per_page = 1, 50
        return jsonify(database.get_events(session_id, page=page, per_page=per_page))

    @app.route("/results/<int:session_id>")
    def results(session_id):
        return jsonify({"timeline": database.get_timeline(session_id)})

    @app.route("/history")
    @login_required
    def history():
        sessions = database.get_user_sessions(current_user.id)
        return render_template("history.html", sessions=sessions)

    @app.route("/export/<int:session_id>")
    @login_required
    def export_pdf(session_id):
        from flask import Response
        stats_data = database.get_stats(session_id)
        if not stats_data:
            return jsonify({"error": "Session not found"}), 404
        owner_id = stats_data.get("user_id")
        if owner_id is not None and owner_id != current_user.id:
            return jsonify({"error": "Forbidden"}), 403
        top_events = database.get_events(session_id, page=1, per_page=20)["events"]
        pdf_bytes = build_pdf_report(stats_data, top_events)
        return Response(
            pdf_bytes,
            mimetype="application/pdf",
            headers={
                "Content-Disposition": f"attachment; filename=report_{session_id}.pdf"
            },
        )

    return app


if __name__ == "__main__":
    create_app().run(debug=os.getenv("FLASK_DEBUG", "0") == "1")
