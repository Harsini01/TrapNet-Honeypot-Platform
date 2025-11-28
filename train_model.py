import json
import os
import pandas as pd
import re
import pickle
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier

LOG_DIR = "honeypot_logs/"   # change if your logs folder is different

def load_logs():
    rows = []
    
    for filename in os.listdir(LOG_DIR):
        if filename.endswith(".json"):
            with open(os.path.join(LOG_DIR, filename), "r") as f:
                for line in f:
                    try:
                        entry = json.loads(line)
                        rows.append(entry)
                    except:
                        pass
    return pd.DataFrame(rows)

def auto_label(df):

    def rule(x):
        x = str(x).lower()

        if "wget" in x or "curl" in x or ";" in x:
            return "exploit"

        if "admin" in x or "root" in x or ":" in x:
            return "bruteforce"

        if x.startswith("ssh") or x.startswith("get") or len(x) < 5:
            return "scan"

        return "unknown"

    df["label"] = df["payload"].apply(rule)
    return df



def extract_features(df):
   # Some logs use 'data', some use 'payload'
    if "payload" in df.columns:
         df["payload"] = df["payload"].astype(str)
    elif "data" in df.columns:
         df["payload"] = df["data"].astype(str)
    else:
         df["payload"] = ""   # empty if no payload field


    df["payload_length"] = df["payload"].apply(len)
    df["digit_count"] = df["payload"].apply(lambda x: sum(c.isdigit() for c in x))
    df["special_count"] = df["payload"].apply(lambda x: len(re.findall(r'[^a-zA-Z0-9 ]', x)))
    df["keyword_exec"] = df["payload"].apply(lambda x: int("wget" in x or "curl" in x))
    df["keyword_bruteforce"] = df["payload"].apply(lambda x: int("admin" in x or "root" in x))

    return df

def main():
    print("Loading logs...")
    df = load_logs()
    print("Extracting features...")
    df = extract_features(df)
    print("Auto-labeling logs...")
    df = auto_label(df)

    # Labels should be in log as df["label"]
    if "label" not in df.columns:
        print("❌ ERROR: No labels found in logs.")
        print("Please label your dataset first.")
        return

    # Text vectorizer
    vectorizer = TfidfVectorizer()
    X_text = vectorizer.fit_transform(df["payload"])

    # Numeric features
    X_numeric = df[["payload_length","digit_count","special_count","keyword_exec","keyword_bruteforce"]]

    # Combine
    from scipy.sparse import hstack
    X = hstack([X_text, X_numeric])

    # Encode labels
    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(df["label"])

    # Train model
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2)

    model = RandomForestClassifier()
    model.fit(X_train, y_train)

    print("Model accuracy:", model.score(X_test, y_test))

    # Save model
    pickle.dump(model, open("attack_classifier.pkl", "wb"))
    pickle.dump(label_encoder, open("label_encoder.pkl", "wb"))
    pickle.dump(vectorizer, open("cmd_vectorizer.pkl", "wb"))

    print("\n✅ ML model saved!")
    print("Generated files:")
    print(" - attack_classifier.pkl")
    print(" - label_encoder.pkl")
    print(" - cmd_vectorizer.pkl")

if __name__ == "__main__":
    main()
