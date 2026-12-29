"""tls.py ADDRESS CERTIFICATE: HTTPS at ADDRESS:8444 with a certificate for this address, for the test client. It passes everything on to port 8080 here."""
import socket, ssl, sys, threading
at, cert = sys.argv[1:]
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(cert)
l = socket.create_server((at, 8444))
def copy(a, b):
    try:
        while d := a.recv(65536): b.sendall(d)
    except OSError: pass
    for s in (a, b):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass
def serve(s):
    try: s = c.wrap_socket(s, server_side=True); o = socket.create_connection(('127.0.0.1', 8080))
    except OSError: return
    threading.Thread(target=copy, args=(s, o), daemon=True).start(); copy(o, s)
while True: threading.Thread(target=serve, args=(l.accept()[0],), daemon=True).start()
