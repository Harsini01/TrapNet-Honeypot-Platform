import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score
import pickle

# --------------------
# 1. Load Dataset
# --------------------
df = pd.read_csv("honeypot_logs.csv")

# --------------------
# 2. Preprocess Features
# --------------------

# Convert IP to numeric (last octet)
df["src_ip_val"] = df["src_ip"].apply(lambda x: int(x.split(".")[-1]))

# Command text vectorization
vectorizer = CountVectorizer(max_features=300)
cmd_features = vectorizer.fit_transform(df["cmd"].astype(str))

# --------------------
# 3. Prepare Feature Matrix
# --------------------
X_numeric = df[["dst_port", "bytes", "src_ip_val"]].values
X = np.hstack((X_numeric, cmd_features.toarray()))

# Label encoding for attack type
le = LabelEncoder()
y = le.fit_transform(df["attack_type"])

# --------------------
# 4. Train/Test Split
# --------------------
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.25, random_state=42
)

# --------------------
# 5. Train Model
# --------------------
model = RandomForestClassifier(n_estimators=200)
model.fit(X_train, y_train)

# --------------------
# 6. Evaluation
# --------------------
pred = model.predict(X_test)
print("Accuracy:", accuracy_score(y_test, pred))
print(classification_report(y_test, pred, target_names=le.classes_))

# --------------------
# 7. Save Model + Preprocessing
# --------------------
pickle.dump(model, open("attack_classifier.pkl", "wb"))
pickle.dump(le, open("label_encoder.pkl", "wb"))
pickle.dump(vectorizer, open("cmd_vectorizer.pkl", "wb"))

print("Model saved successfully!")
