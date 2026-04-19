from flask import Flask, render_template, request, jsonify
import pandas as pd
import os
from optimizer import hybrid_optimize  # your optimizer.py

app = Flask(__name__)

# =========================
# CONFIG
# =========================
UPLOAD_FOLDER = "uploads"
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

traffic_data = []
rules = []

# =========================
# HOME PAGE
# =========================
@app.route("/")
def home():
    return render_template("dashboard.html")

# =========================
# UPLOAD DATASET
# =========================
@app.route("/upload_dataset", methods=["POST"])
def upload_dataset():
    global traffic_data

    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files["file"]
    path = os.path.join(app.config["UPLOAD_FOLDER"], file.filename)
    file.save(path)

    df = pd.read_csv(path)
    df = df.head(10000)  # limit rows for speed

    traffic_data = []

    for _, row in df.iterrows():
        protocol = str(row.get("proto", row.get("protocol", ""))).lower()
        service = str(row.get("service", "")).lower()
        if service in ["", "-"]:
            service = "any"

        traffic_data.append({
            "protocol": protocol,
            "service": service,
            "src_ip": row.get("srcip", "0.0.0.0"),
            "dst_ip": row.get("dstip", "0.0.0.0"),
            "src_port": int(row.get("sport", 0)),
            "dst_port": int(row.get("dport", 0))
        })

    print("Dataset loaded:", len(traffic_data), "rows")
    return jsonify({
        "message": "Dataset uploaded successfully",
        "rows": len(traffic_data)
    })

# =========================
# UPLOAD RULES DATASET
# =========================
@app.route("/upload_rules", methods=["POST"])
def upload_rules():
    global rules

    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files["file"]
    path = os.path.join(app.config["UPLOAD_FOLDER"], file.filename)
    file.save(path)

    df = pd.read_csv(path)
    rules = []

    for i, row in df.iterrows():
        rules.append({
            "id": i + 1,
            "protocol": str(row.get("protocol", "any")).lower(),
            "service": str(row.get("service", "any")).lower()
        })

    return jsonify({"rules": rules})

# =========================
# ADD SINGLE RULE
# =========================
@app.route("/add_rule", methods=["POST"])
def add_rule():
    global rules
    data = request.json

    rule = {
        "id": len(rules) + 1,
        "protocol": data.get("protocol", "any").lower(),
        "service": data.get("service", "any").lower(),
        "src_ip": data.get("src_ip", "0.0.0.0"),
        "dst_ip": data.get("dst_ip", "0.0.0.0"),
        "action": data.get("action", "allow")
    }

    rules.append(rule)
    return jsonify({"status": "Rule added", "rule": rule})

# =========================
# RUN HYBRID OPTIMIZATION
# =========================
@app.route("/optimize", methods=["POST"])
def optimize():
    global traffic_data, rules

    if len(traffic_data) == 0:
        return jsonify({"error": "No dataset uploaded"}), 400

    if len(rules) == 0:
        return jsonify({"error": "No rules provided"}), 400

    try:
        print("Running hybrid optimization...")
        result = hybrid_optimize(rules, traffic_data)
        return jsonify(result)
    except Exception as e:
        print("ERROR:", e)
        return jsonify({"error": str(e)}), 500

# =========================
# RUN SERVER
# =========================
if __name__ == "__main__":
    app.run(debug=True)