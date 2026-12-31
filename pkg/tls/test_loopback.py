#!/usr/bin/env python3
"""Loopback-only synthetic TLS/HTTP/TDS-upgrade server for fang.tls tests."""
import gzip
import os
import socket
import ssl
import struct
import sys
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
CERT = os.path.join(HERE, "testdata", "server.pem")
KEY = os.path.join(HERE, "testdata", "server.key")

ECHO = 0
STALL_HANDSHAKE = 1
ECHO_TLS12 = 3
TDS_UPGRADE = 6
HTTP_TLS = 7
HTTP_PLAIN = 8
TDS_EMPTY_FLOOD = 9
WEAK_TLS12 = 10


def u8(v):
    return bytes([v & 0xFF])


def u16be(v):
    return struct.pack(">H", v & 0xFFFF)


def u16le(v):
    return struct.pack("<H", v & 0xFFFF)


def recv_exact(sock, n):
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            return None
        out.extend(chunk)
    return bytes(out)


class BioTls:
    def __init__(self, sock, ctx, framed):
        self.sock = sock
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.obj = ctx.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.framed = framed
        self.packet_id = 1

    def flush(self):
        data = self.outgoing.read()
        while data:
            if self.framed:
                chunk, data = data[:32759], data[32759:]
                hdr = bytes([0x12, 0x01]) + u16be(8 + len(chunk)) + u16le(0)
                hdr += u8(self.packet_id) + u8(0)
                self.packet_id = (self.packet_id + 1) & 0xFF
                self.sock.sendall(hdr + chunk)
            else:
                self.sock.sendall(data)
                data = b""

    def handshake(self):
        while True:
            try:
                self.obj.do_handshake()
                self.flush()
                self.framed = False
                return
            except ssl.SSLWantReadError:
                self.flush()
                hdr = recv_exact(self.sock, 8)
                if hdr is None:
                    raise EOFError
                if hdr[0] != 0x12:
                    raise ValueError("bad TDS TLS record")
                plen = (hdr[2] << 8) | hdr[3]
                if plen < 8 or plen > 32767:
                    raise ValueError("bad TDS TLS length")
                body = recv_exact(self.sock, plen - 8) if plen > 8 else b""
                if body is None:
                    raise EOFError
                if body:
                    self.incoming.write(body)
            except ssl.SSLWantWriteError:
                self.flush()

    def read(self, n):
        while True:
            try:
                data = self.obj.read(n)
                if data == b"":
                    return None
                return data
            except ssl.SSLWantReadError:
                self.flush()
                raw = self.sock.recv(16384)
                if not raw:
                    self.incoming.write_eof()
                else:
                    self.incoming.write(raw)
            except ssl.SSLWantWriteError:
                self.flush()

    def write_all(self, data):
        view = memoryview(data)
        sent = 0
        while sent < len(data):
            try:
                n = self.obj.write(view[sent:])
                sent += n
                self.flush()
            except ssl.SSLWantWriteError:
                self.flush()
            except ssl.SSLWantReadError:
                self.flush()
                raw = self.sock.recv(16384)
                if not raw:
                    self.incoming.write_eof()
                else:
                    self.incoming.write(raw)


def make_ctx(alpn, max_tls12=False, ciphers=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if max_tls12:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    if ciphers:
        ctx.set_ciphers(ciphers)
    try:
        ctx.options |= ssl.OP_NO_TICKET
    except Exception:
        pass
    ctx.load_cert_chain(CERT, KEY)
    if alpn:
        ctx.set_alpn_protocols([alpn])

    def sni_cb(sslsock, server_name, initial_ctx):
        if not server_name:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        return None

    ctx.set_servername_callback(sni_cb)
    return ctx


def http_read_request(sock):
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            return None, None, None
        data.extend(chunk)
        if len(data) > 65536:
            return None, None, None
    head, rest = bytes(data).split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    if not lines:
        return None, None, None
    parts = lines[0].split(b" ")
    if len(parts) < 3:
        return None, None, None
    method = parts[0].decode("ascii", "replace")
    target = parts[1].decode("ascii", "replace")
    cl = 0
    for line in lines[1:]:
        if b":" in line:
            name, value = line.split(b":", 1)
            if name.strip().lower() == b"content-length":
                try:
                    cl = int(value.strip())
                except ValueError:
                    return None, None, None
    body = bytearray(rest)
    while len(body) < cl:
        chunk = sock.recv(min(4096, cl - len(body)))
        if not chunk:
            return None, None, None
        body.extend(chunk)
    return method, target, bytes(body[:cl])


def http_respond(sock, method, target, req_body):
    def send(data):
        sock.sendall(data)

    if target == "/chunked":
        send(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Method: GET\r\n"
            b"X-Target: /chunked\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            b"7\r\nchunked\r\n5\r\n-body\r\n0\r\n\r\n"
        )
        return
    if target == "/gzip":
        payload = b"hello gzip body"
        comp = gzip.compress(payload)
        header = (
            "HTTP/1.1 200 OK\r\nContent-Encoding: GZIP\r\n"
            f"Content-Length: {len(comp)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        send(header + comp)
        return
    if target == "/deflate":
        payload = b"hello deflate body"
        comp = zlib.compress(payload)
        header = (
            "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\n"
            f"Content-Length: {len(comp)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        send(header + comp)
        return
    if target == "/zipbomb":
        comp = gzip.compress(b"A" * 100000, compresslevel=9)
        header = (
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
            f"Content-Length: {len(comp)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        send(header + comp)
        return
    if target == "/early":
        send(b"HTTP/1.1 103 Early Hints\r\nLink: </x>; rel=preload\r\n\r\n")
        body = b"after-early"
        send(
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n" + body
        )
        return
    if target == "/conflict-cl":
        send(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n"
            b"Connection: close\r\n\r\nhello"
        )
        return
    if target == "/cl-chunked":
        send(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        )
        return
    if target == "/bad-encoding":
        send(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 4\r\n"
            b"Connection: close\r\n\r\ndata"
        )
        return
    if target == "/drip":
        try:
            send(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\n")
            for _ in range(20):
                time.sleep(0.025)
                send(b"x")
        except OSError:
            pass
        return
    resp_body = req_body if req_body else f"{method} {target}".encode("ascii")
    header = (
        f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Method: {method}\r\n"
        f"X-Target: {target}\r\nContent-Length: {len(resp_body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    send(header + resp_body)


def serve(mode, alpn):
    lfd = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lfd.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lfd.bind(("127.0.0.1", 0))
    lfd.listen(1)
    port = lfd.getsockname()[1]
    print(port, flush=True)
    lfd.settimeout(8.0)
    try:
        conn, _ = lfd.accept()
    except Exception:
        return 1
    finally:
        lfd.close()
    conn.settimeout(8.0)
    try:
        if mode == STALL_HANDSHAKE:
            conn.settimeout(2.0)
            try:
                while conn.recv(4096):
                    pass
            except Exception:
                pass
            return 0
        if mode == HTTP_PLAIN:
            method, target, body = http_read_request(conn)
            if method is None:
                return 2
            http_respond(conn, method, target, body)
            return 0
        if mode == TDS_UPGRADE or mode == TDS_EMPTY_FLOOD:
            hdr = recv_exact(conn, 8)
            if hdr is None or hdr[0] != 0x12:
                return 3
            plen = (hdr[2] << 8) | hdr[3]
            if plen < 8 or plen > 32767:
                return 4
            payload = recv_exact(conn, plen - 8) if plen > 8 else b""
            if payload is None:
                return 5
            conn.sendall(hdr + payload)
            if mode == TDS_EMPTY_FLOOD:
                empty = b"\x12\x01\x00\x08\x00\x00\x00\x00"
                try:
                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline:
                        conn.sendall(empty)
                except OSError:
                    pass
                return 0
            ctx = make_ctx("")
            bio = BioTls(conn, ctx, framed=True)
            bio.handshake()
            while True:
                data = bio.read(16384)
                if data is None:
                    return 0
                bio.write_all(data)
        weak_ciphers = "ECDHE-RSA-AES256-SHA384:AES256-SHA256" if mode == WEAK_TLS12 else None
        ctx = make_ctx(alpn, max_tls12=(mode in (ECHO_TLS12, WEAK_TLS12)), ciphers=weak_ciphers)
        tls = ctx.wrap_socket(conn, server_side=True)
        tls.settimeout(8.0)
        if mode == HTTP_TLS:
            method, target, body = http_read_request(tls)
            if method is None:
                return 6
            http_respond(tls, method, target, body)
            return 0
        while True:
            data = tls.recv(16384)
            if not data:
                return 0
            tls.sendall(data)
    except Exception:
        return 0
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main():
    if len(sys.argv) < 2:
        return 64
    mode = int(sys.argv[1])
    alpn = sys.argv[2] if len(sys.argv) > 2 else ""
    try:
        return serve(mode, alpn)
    except Exception:
        return 99


if __name__ == "__main__":
    sys.exit(main())
