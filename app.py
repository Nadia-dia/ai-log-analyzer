import os
from flask import Flask, request, jsonify, render_template
import database
from parser import parse_log_file
from features import build_feature_matrix
from model import run_isolation_forest

MAX_FILE_BYTES = 50 * 1024 * 1024


def create_app(db_path=None):
    if db_path is not None:
        database.DB_PATH = db_path
    database.init_db()

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_BYTES

    @app.route("/")
    def index():
        return render_template("index.html")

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
        session_id = database.save_session(f.filename, len(events), anomaly_count)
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

    return app


if __name__ == "__main__":
    import os as _os
    create_app().run(debug=_os.getenv("FLASK_DEBUG", "0") == "1")
