import pickle
import numpy as np

model = pickle.load(open("attack_classifier.pkl", "rb"))
le = pickle.load(open("label_encoder.pkl", "rb"))
vectorizer = pickle.load(open("cmd_vectorizer.pkl", "rb"))

def predict_attack(port, cmd, src_ip, bytes_len):
    # preprocess
    src_ip_val = int(src_ip.split(".")[-1])
    
    num_features = np.array([[port, bytes_len, src_ip_val]])
    cmd_features = vectorizer.transform([cmd]).toarray()

    X = np.hstack((num_features, cmd_features))

    pred = model.predict(X)[0]
    return le.inverse_transform([pred])[0]

# Example test
print(
    predict_attack(
        port=2222,
        cmd="admin:123",
        src_ip="192.168.1.10",
        bytes_len=25,
    )
)
