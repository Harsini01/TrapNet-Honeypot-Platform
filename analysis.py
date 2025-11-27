#!/usr/bin/env python3
# analysis.py
import sys, json, datetime, collections

def analyze(path):
    ipc = collections.Counter()
    portc = collections.Counter()
    payloads = collections.Counter()
    try:
        with open(path, "r") as f:
            for line in f:
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                ipc[obj.get("remote_ip","unknown")] += 1
                portc[obj.get("port","unknown")] += 1
                p = obj.get("data","").strip()
                if p:
                    payloads[p] += 1
    except FileNotFoundError:
        print("no file")
        return
    print("=== Analysis ===")
    print("Total events:", sum(portc.values()))
    print("Top IPs:")
    for ip,c in ipc.most_common(10):
        print(f" - {ip}: {c}")
    print("Top ports:")
    for port,c in portc.most_common(10):
        print(f" - {port}: {c}")
    print("Top payloads:")
    for pl,c in payloads.most_common(10):
        print(f" - {pl}: {c}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 analysis.py <honeypot_json_file>")
    else:
        analyze(sys.argv[1])
