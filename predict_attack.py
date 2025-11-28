import pickle
import re
from scipy.sparse import hstack

# Load trained objects
model = pickle.load(open("attack_classifier.pkl", "rb"))
label_encoder = pickle.load(open("label_encoder.pkl", "rb"))
vectorizer = pickle.load(open("cmd_vectorizer.pkl", "rb"))

def build_features(cmd: str):
    """Build features exactly like training"""
    cmd = str(cmd)

    # TF-IDF vector
    X_text = vectorizer.transform([cmd])

    # Numeric features
    payload_length = len(cmd)
    digit_count = sum(c.isdigit() for c in cmd)
    special_count = len(re.findall(r"[^a-zA-Z0-9 ]", cmd))
    keyword_exec = int("wget" in cmd or "curl" in cmd)
    keyword_bruteforce = int("admin" in cmd or "root" in cmd)

    X_numeric = [[payload_length, digit_count, special_count, keyword_exec, keyword_bruteforce]]

    # Combine text + numeric
    X = hstack([X_text, X_numeric])
    return X

def predict_attack(cmd: str):
    """Return predicted label for a single command string"""
    X = build_features(cmd)
    pred_id = model.predict(X)[0]
    return label_encoder.inverse_transform([pred_id])[0]
