# tiny FTP-like banner service on victim TCP 21 (gives -sV something to fingerprint)
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.0.0.2", 21)); s.listen(50)
def h(c):
    try:
        c.sendall(b"220 (vsFTPd 3.0.3)\r\n"); c.settimeout(5)
        while True:
            d = c.recv(1024)
            if not d: break
            c.sendall(b"530 Please login with USER and PASS.\r\n")
    except Exception: pass
    finally: c.close()
while True:
    c, _ = s.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()
