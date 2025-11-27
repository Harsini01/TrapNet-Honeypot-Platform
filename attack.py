#!/usr/bin/env python3
# attack.py
import socket, time, random, argparse, sys, datetime
from concurrent.futures import ThreadPoolExecutor

DEFAULT_PORTS = [2121,2222,23,25,8080,443,3306,5432]

PATTERNS = {
    2121: ["USER admin\r\n", "PASS admin123\r\n", "LIST\r\n"],
    2222: ["SSH-2.0-OpenSSH_7.9\r\n", "admin:password123\n"],
    8080: ["GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", "GET /wp-admin HTTP/1.1\r\nHost: localhost\r\n\r\n"]
}

def now():
    return datetime.datetime.utcnow().isoformat()

def log(s):
    print(f"{now()} - {s}", flush=True)

class Simulator:
    def __init__(self, target="127.0.0.1", ports=None, intensity="medium"):
        self.target = target
        self.ports = ports or DEFAULT_PORTS
        self.intensity = intensity
        self.settings = {
            "low": {"max_threads": 2, "delay": (1.0, 2.0)},
            "medium": {"max_threads": 5, "delay": (0.4, 1.2)},
            "high": {"max_threads": 12, "delay": (0.1, 0.5)}
        }

    def try_connect(self, port, message_seq=None):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            log(f"Attempting connection to {self.target}:{port}")
            s.connect((self.target, port))
            # try to read banner
            try:
                banner = s.recv(2048)
                if banner:
                    log(f"Received banner from port {port}: {banner.decode('utf-8','ignore').strip()}")
            except Exception:
                pass
            # send pattern commands if available
            seq = message_seq or PATTERNS.get(port, ["HELLO\r\n"])
            for cmd in seq:
                try:
                    log(f"Sending to {port}: {cmd.strip()}")
                    s.send(cmd.encode())
                    try:
                        resp = s.recv(2048)
                        if resp:
                            log(f"Received response from {port}: {resp.decode('utf-8','ignore').strip()}")
                        else:
                            log(f"No response from {port} (empty)")
                    except socket.timeout:
                        log(f"No response (timeout) from {port}")
                except Exception as e:
                    log(f"Send/Recv error on port {port}: {e}")
                time.sleep(random.uniform(*self.settings[self.intensity]["delay"]))
            s.close()
        except ConnectionRefusedError:
            log(f"Connection refused on port {port}")
        except socket.timeout:
            log(f"Connection timeout on port {port}")
        except Exception as e:
            log(f"Error connecting to port {port}: {e}")

    def port_scan(self):
        for p in self.ports:
            self.try_connect(p)
            time.sleep(random.uniform(0.05, 0.25))

    def brute_force(self, port):
        users = ["admin","root","user"]
        pw = ["password","123456","root"]
        for u in users:
            for p in pw:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(2)
                    s.connect((self.target, port))
                    payload = f"{u}:{p}\n"
                    log(f"Brute force sending to {port}: {payload.strip()}")
                    s.send(payload.encode())
                    try:
                        resp = s.recv(1024)
                        if resp:
                            log(f"Brute response {port}: {resp.decode('utf-8','ignore').strip()}")
                    except socket.timeout:
                        pass
                    s.close()
                    time.sleep(random.uniform(0.05, 0.25))
                except Exception as e:
                    log(f"Error in brute force attempt: {e}")

    def run(self, duration=60):
        end = time.time() + duration
        max_workers = self.settings[self.intensity]["max_threads"]
        with ThreadPoolExecutor(max_workers=max_workers) as ex:
            while time.time() < end:
                choice = random.choice(["scan","brute","connect"])
                if choice == "scan":
                    ex.submit(self.port_scan)
                elif choice == "brute":
                    port = random.choice(self.ports)
                    ex.submit(self.brute_force, port)
                else:
                    port = random.choice(self.ports)
                    ex.submit(self.try_connect, port)
                time.sleep(random.uniform(0.2, 0.8))

def parse_ports(arg):
    if not arg:
        return None
    return [int(x.strip()) for x in arg.split(",") if x.strip()]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", default="127.0.0.1")
    parser.add_argument("--ports", default="", help="comma separated ports")
    parser.add_argument("--intensity", choices=["low","medium","high"], default="medium")
    parser.add_argument("--duration", type=int, default=60)
    args = parser.parse_args()
    ports = parse_ports(args.ports) or None
    sim = Simulator(target=args.target, ports=ports, intensity=args.intensity)
    sim.run(duration=args.duration)

if __name__ == "__main__":
    main()

