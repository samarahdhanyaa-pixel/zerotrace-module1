# Benign background traffic from the client namespace (10.0.0.3) to the victim (10.0.0.2).
# Mix of normal use + a few realistic "mistakes" (retrying a down database port, DNS for unknown names,
# UDP to a closed port) so false alarms are tested fairly.
import random, socket, subprocess, time
random.seed(7)
V = "10.0.0.2"
def http(port):
    subprocess.run(["curl", "-s", "-o", "/dev/null", "-m", "3", f"http://{V}:{port}/"], check=False)
def dns(name):
    subprocess.run(["dig", "+short", "+time=1", "+tries=1", f"@{V}", name], check=False, capture_output=True)
def tcp_banner(port, send=b""):
    try:
        s = socket.create_connection((V, port), timeout=2)
        if send: s.sendall(send)
        s.recv(256); s.close()
    except Exception: pass
def udp(port, data=b"hello"):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
    try:
        s.sendto(data, (V, port)); s.recvfrom(512)
    except Exception: pass
    s.close()
def ping():
    subprocess.run(["ping", "-c", "1", "-W", "1", V], check=False, capture_output=True)
actions = [
    (30, lambda: http(random.choice([80, 8080]))),
    (20, lambda: dns(random.choice(["lab.local", "www.lab.local", "mail.lab.local", "unknown-host.example"]))),
    (10, lambda: tcp_banner(22)),
    (8,  lambda: tcp_banner(21, b"USER guest\r\n")),
    (10, lambda: udp(123, b"\x1b" + b"\0" * 47)),
    (6,  ping),
    (3,  lambda: tcp_banner(3306)),          # app retrying a database that is down (closed port)
    (2,  lambda: udp(514, b"<14>syslog msg")),  # logging to a closed syslog port
]
w = [a[0] for a in actions]
while True:
    random.choices(actions, weights=w)[0][1]()
    time.sleep(random.expovariate(1 / 1.5))   # ~0.7 actions per second
