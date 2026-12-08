# UDP echo-ish service on victim UDP 123 (an "open" UDP port that answers)
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.0.0.2", 123))
while True:
    d, a = s.recvfrom(2048); s.sendto(d[:48] or b"\x00", a)
