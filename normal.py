#!/usr/bin/env python3
# normal.py — benign UDP traffic generator with covert label

import socket
import time
import random
import struct

TARGET_IP = "10.0.0.11"
TARGET_PORT = 80
PACKET_SIZE = 512
INTERVAL = 0.05
RUN_TIME = 60

MARKER_SYNC = b'\x99\x66'
LABEL_NORMAL = 0x00

def build_payload(seq):
    seq_bytes = struct.pack("!I", int(seq & 0xFFFFFFFF))
    core = MARKER_SYNC + bytes([LABEL_NORMAL]) + seq_bytes
    pad_len = max(0, PACKET_SIZE - len(core))
    return core + (b'N' * pad_len)

def generate_normal_traffic():
    print(f"[normal] sending to {TARGET_IP}:{TARGET_PORT} for {RUN_TIME}s")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    seq = 0
    start = time.time()
    try:
        while time.time() - start < RUN_TIME:
            payload = build_payload(seq)
            sock.sendto(payload, (TARGET_IP, TARGET_PORT))
            seq += 1
            if seq % 100 == 0:
                print(f"[normal] sent {seq} packets")
            time.sleep(INTERVAL + random.uniform(-0.01, 0.01))
    except KeyboardInterrupt:
        print("[normal] stopped")
    finally:
        sock.close()

if __name__ == "__main__":
    generate_normal_traffic()

