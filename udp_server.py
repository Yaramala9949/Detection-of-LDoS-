#!/usr/bin/env python3
import socket, argparse
parser = argparse.ArgumentParser()
parser.add_argument("--port", type=int, default=80)
args = parser.parse_args()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", args.port))
print(f"[udp_server] listening on 0.0.0.0:{args.port}")
while True:
    d, addr = s.recvfrom(8192)
    # minimal handling - keep socket open

