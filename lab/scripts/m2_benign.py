# Benign user traffic for Module 2. Args: client_ip rate_per_s seed heavy(0/1)
import random, socket, subprocess, sys, time
ip, rate, seed, heavy = sys.argv[1], float(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
random.seed(seed); V = "10.0.0.2"
def http(port, path="/"):
    subprocess.run(["curl", "-s", "-o", "/dev/null", "-m", "4", f"http://{V}:{port}{path}"], check=False)
def dns(n): subprocess.run(["dig", "+short", "+time=1", "+tries=1", f"@{V}", n], check=False, capture_output=True)
def tcpb(port, send=b""):
    try:
        s = socket.create_connection((V, port), timeout=2)
        if send: s.sendall(send)
        s.recv(256); s.close()
    except Exception: pass
def udp(port, d=b"hello"):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
    try: s.sendto(d, (V, port)); s.recvfrom(512)
    except Exception: pass
    s.close()
def ping(): subprocess.run(["ping", "-c", "1", "-W", "1", V], check=False, capture_output=True)
acts = [(30, lambda: http(random.choice([80, 8080]), "/big.bin" if heavy and random.random() < 0.3 else "/")),
        (20, lambda: dns(random.choice(["lab.local", "www.lab.local", "mail.lab.local", "unknown-host.example"]))),
        (10, lambda: tcpb(22)), (8, lambda: tcpb(21, b"USER guest\r\n")), (10, lambda: udp(123, b"\x1b" + b"\0" * 47)),
        (6, ping), (3, lambda: tcpb(3306)), (2, lambda: udp(514, b"<14>syslog"))]
w = [a[0] for a in acts]
while True:
    random.choices(acts, weights=w)[0][1](); time.sleep(random.expovariate(rate))
