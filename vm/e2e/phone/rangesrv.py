#!/usr/bin/env python3
"""A plain-HTTP origin with Range support for loadgen: serves one file of random bytes.

usage: rangesrv.py PORT [FILE] [MiB]   (FILE defaults to ./origin.bin, made with MiB random MiB, 256)
It listens on every interface, so the phone can reach it over Wi-Fi: stop it when you're done."""
import os, re, socket, socketserver, sys

PORT = int(sys.argv[1])
F = sys.argv[2] if len(sys.argv) > 2 else 'origin.bin'
MIB = int(sys.argv[3]) if len(sys.argv) > 3 else 256
if not os.path.exists(F):
    with open(F, 'wb') as f:
        for _ in range(MIB):
            f.write(os.urandom(1 << 20))
fd = os.open(F, os.O_RDONLY)
SIZE = os.fstat(fd).st_size


class H(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        head = b''
        while b'\r\n\r\n' not in head:
            d = s.recv(4096)
            if not d:
                return
            head += d
        m = re.search(rb'Range: bytes=(\d+)-(\d+)', head, re.I)
        a, b = (int(m[1]), min(int(m[2]), SIZE - 1)) if m else (0, SIZE - 1)
        n = b - a + 1
        code = b'206 Partial Content' if m else b'200 OK'
        s.sendall(b'HTTP/1.1 ' + code + b'\r\nContent-Length: %d\r\nConnection: close\r\n' % n
                  + (b'Content-Range: bytes %d-%d/%d\r\n' % (a, b, SIZE) if m else b'') + b'\r\n')
        off = a
        try:
            while off <= b:
                sent = os.sendfile(s.fileno(), fd, off, min(1 << 20, b - off + 1))
                if sent == 0:
                    break
                off += sent
        except OSError:
            pass


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


S(('0.0.0.0', PORT), H).serve_forever()
