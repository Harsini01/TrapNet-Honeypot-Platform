#!/usr/bin/env python3
# honeypot.py

import socket, threading, json, datetime, time
from pathlib import Path
from predict_attack import predict_attack   # ML classifier

# ---------- Logging Setup ----------
LOG_DIR = Path("honeypot_logs")
LOG_DIR.mkdir(exist_ok=True)

JSON_LOG = LOG_DIR / f"honeypot_{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d')}.json"
STDOUT_LOG = LOG_DIR / "honeypot_latest.log"

PORTS = [2121, 2222, 8080, 8443]
BANNERS = {
    2121: b"220 Fake-FTP Honeypot\r\n",
    2222: b"SSH-2.0-FakeOpenSSH_7.9\r\n",
    8080: b"HTTP/1.1 200 OK\r\nServer: FakeHTTP\r\nContent-Length: 0\r\n\r\n",
    8443: b"HTTP/1.1 200 OK\r\nServer: FakeHTTPS\r\nContent-Length: 0\r\n\r\n",
}

# ---------- Helpers ----------
def utc_now():
    """Return timezone-aware UTC timestamp in ISO format."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def write_json_log(obj):
    try:
        with open(JSON_LOG, "a") as f:
            json.dump(obj, f)
            f.write("\n")
    except Exception:
        pass

def write_stdout_log(text):
    try:
        with open(STDOUT_LOG, "a") as f:
            f.write(text + "\n")
            f.flush()
    except Exception:
        pass

# ---------- Client Handler ----------
def handle_client(client_sock, addr, port):
    remote_ip = addr[0]
    ts = utc_now()

    # Send banner if available
    banner = BANNERS.get(port)
    if banner:
        try:
            client_sock.sendall(banner)
            write_stdout_log(
                f"{utc_now()} - {remote_ip}:{port} - SENT BANNER -> {banner.decode('utf-8', 'ignore').strip()}"
            )
        except Exception:
            pass

    client_sock.settimeout(15)

    try:
        while True:
            try:
                data = client_sock.recv(2048)
            except socket.timeout:
                break
            if not data:
                break

            text = data.decode("utf-8", "ignore").strip()
            ts = utc_now()

            # ML prediction
            prediction = predict_attack(
                port=port,
                cmd=text,
                src_ip=remote_ip,
                bytes_len=len(text)
            )

            # Log JSON entry
            record = {
                "timestamp": ts,
                "remote_ip": remote_ip,
                "port": port,
                "data": text,
                "ml_prediction": prediction
            }

            write_json_log(record)
            write_stdout_log(
                f"{ts} - {remote_ip}:{port} - RECV -> {text} | ML: {prediction}"
            )

            # Send fake responses
            if port == 2121:
                reply = "530 Login incorrect\r\n"
            elif port == 2222:
                reply = ""   # simulate silent SSH behaviour
            elif port in (8080, 8443):
                reply = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
            else:
                reply = "Command not recognized\r\n"

            if reply:
                try:
                    client_sock.send(reply.encode())
                    write_stdout_log(
                        f"{ts} - {remote_ip}:{port} - SENT -> {reply.strip()}"
                    )
                except Exception:
                    pass

    except Exception:
        pass

    finally:
        try:
            client_sock.close()
        except Exception:
            pass

# ---------- Listener ----------
def start_listener(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        s.bind(("0.0.0.0", port))
        s.listen(50)
        write_stdout_log(f"{utc_now()} - Listening on 0.0.0.0:{port}")

        while True:
            client, addr = s.accept()
            threading.Thread(
                target=handle_client,
                args=(client, addr, port),
                daemon=True,
            ).start()

    except Exception as e:
        write_stdout_log(f"{utc_now()} - Could not bind {port}: {e}")

    finally:
        try:
            s.close()
        except Exception:
            pass

# ---------- Main ----------
def main():
    open(JSON_LOG, "w").close()
    open(STDOUT_LOG, "w").close()

    threads = []
    for p in PORTS:
        t = threading.Thread(target=start_listener, args=(p,), daemon=True)
        t.start()
        threads.append(t)
        time.sleep(0.05)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Shutting down honeypot")

if __name__ == "__main__":
    main()
