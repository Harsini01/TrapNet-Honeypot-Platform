#!/usr/bin/env python3
# dashboard.py
import os, subprocess, time, glob
from pathlib import Path
from flask import Flask, render_template, jsonify, request

app = Flask(__name__, template_folder="templates")
BASE = Path(__file__).parent
LOG_DIR = BASE / "honeypot_logs"
LOG_DIR.mkdir(exist_ok=True)
HONEYPOT_STDOUT = LOG_DIR / "honeypot_latest.log"
ATTACK_STDOUT = LOG_DIR / "attack_latest.log"

honeypot_proc = None
attack_proc = None

def latest_honeypot_json():
    files = sorted(LOG_DIR.glob("honeypot_*.json"))
    return files[-1] if files else None

@app.route("/")
def index():
    return render_template("dashboard.html")

@app.route("/start_honeypot", methods=["POST"])
def start_honeypot():
    global honeypot_proc
    # truncate files for fresh run
    open(HONEYPOT_STDOUT, "w").close()
    if honeypot_proc and honeypot_proc.poll() is None:
        return jsonify({"status":"already"})
    honeypot_proc = subprocess.Popen(["python3", str(BASE/"honeypot.py")],
                                     stdout=open(HONEYPOT_STDOUT, "w"),
                                     stderr=subprocess.STDOUT,
                                     text=True)
    return jsonify({"status":"started"})

@app.route("/stop_honeypot", methods=["POST"])
def stop_honeypot():
    global honeypot_proc
    if honeypot_proc and honeypot_proc.poll() is None:
        honeypot_proc.terminate()
        honeypot_proc.wait(timeout=5)
        honeypot_proc = None
        return jsonify({"status":"stopped"})
    return jsonify({"status":"not running"})

@app.route("/start_attack", methods=["POST"])
def start_attack():
    global attack_proc
    open(ATTACK_STDOUT, "w").close()
    if attack_proc and attack_proc.poll() is None:
        return jsonify({"status":"already"})
    # run attack targeting our local honeypot ports
    ports = "2121,2222,8080,8443"
    attack_proc = subprocess.Popen(["python3", str(BASE/"attack.py"), "--target", "127.0.0.1", "--ports", ports, "--intensity", "medium", "--duration", "60"],
                                   stdout=open(ATTACK_STDOUT, "w"),
                                   stderr=subprocess.STDOUT,
                                   text=True)
    return jsonify({"status":"started"})

@app.route("/stop_attack", methods=["POST"])
def stop_attack():
    global attack_proc
    if attack_proc and attack_proc.poll() is None:
        attack_proc.terminate()
        attack_proc.wait(timeout=5)
        attack_proc = None
        return jsonify({"status":"stopped"})
    return jsonify({"status":"not running"})

@app.route("/logs")
def logs():
    # read honeypot JSON-lines and attack stdout tail
    hp_file = latest_honeypot_json()
    hp_lines = []
    if hp_file:
        try:
            with open(hp_file, "r") as f:
                hp_lines = [line.strip() for line in f if line.strip()]
        except Exception:
            hp_lines = []
    atk_lines = []
    if ATTACK_STDOUT.exists():
        try:
            with open(ATTACK_STDOUT, "r") as f:
                atk_lines = [l.rstrip("\n") for l in f.readlines() if l.strip()]
        except Exception:
            atk_lines = []
    return jsonify({"honeypot_lines": hp_lines[-200:], "attack_lines": atk_lines[-500:]})

@app.route("/analyze", methods=["POST"])
def analyze():
    hp = latest_honeypot_json()
    if not hp:
        return jsonify({"ok":False, "error":"no honeypot log found"})
    res = subprocess.run(["python3", str(BASE/"analysis.py"), str(hp)], capture_output=True, text=True)
    return jsonify({"ok":True, "output": res.stdout})

if __name__ == "__main__":
    print("Dashboard running at http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=True)


