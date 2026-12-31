#!/usr/bin/env python3
"""Loopback-only synthetic TDS server for fang.mssql/fang.fabric tests.

Binds 127.0.0.1:0, prints the chosen port as the first stdout line, serves one
connection and exits. Never contacts external networks.
Modes:
  0: TDS 7.4 PRELOGIN ENCRYPT_OFF; verifies LOGIN7 is never sent in cleartext
  1: TDS 7.4 PRELOGIN ENCRYPT_ON + TDS-framed TLS upgrade + SQL login
  2/4: strict TDS 8.0 + Entra FEDAUTH login
  3: strict TDS 8.0 + Entra + routing redirect to localhost
  5: strict TDS 8.0 + SQL login7
  6: strict TDS 8.0 + Entra login failure echoing the token
  7: strict TDS 8.0 + Entra + routing redirect host `localhost\\INSTANCE`
  8: strict TDS 8.0 + Entra + invalid routing host `\\INSTANCE`
  9: TDS 7.4 PRELOGIN ENCRYPT_REQUIRED + TDS-framed TLS upgrade + SQL login
  10: strict TDS 8.0 + Entra with SESSIONSTATE + FEDAUTHINFO (any ALPN)
  11: strict TDS 8.0 + Entra routing BEFORE LOGINACK without FEATUREEXTACK
  12: TDS 7.4 Mandatory STARTTLS + Entra FEDAUTH (0x74000004)
  13: TDS 7.4 Mandatory + Entra ENCRYPT_OFF; verifies LOGIN7 never sent in plaintext
  14: TDS 7.4 Mandatory STARTTLS + Entra login failure echoing the token
  15: 2-conn TDS 7.4-only server (drops StrictTds8 ClientHello, accepts MandatoryTds74 Entra)
  16: TDS 7.4 Mandatory STARTTLS + Entra routing redirect (pre-LOGINACK, no FEATUREEXTACK)
  17: strict TDS 8.0 + Entra proxy redirect with ENVCHANGE(Routing) + SESSIONSTATE + DONE only
  18: 1-conn StrictTds8 drop (closes on ClientHello and exits 0)
"""
import gzip
import os
import socket
import ssl
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CERT = os.path.join(HERE, "testdata", "server.pem")
KEY = os.path.join(HERE, "testdata", "server.key")


def u8(v):
    return bytes([v & 0xFF])


def u16le(v):
    return struct.pack("<H", v & 0xFFFF)


def u16be(v):
    return struct.pack(">H", v & 0xFFFF)


def u32le(v):
    return struct.pack("<I", v & 0xFFFFFFFF)


def u32be(v):
    return struct.pack(">I", v & 0xFFFFFFFF)


def u64le(v):
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


def utf16le(text):
    return text.encode("utf-16le")


def b_varchar(text):
    return u8(len(text)) + utf16le(text)


def us_varchar(text):
    return u16le(len(text)) + utf16le(text)


def b_varbyte(data):
    return u8(len(data)) + data


def recv_exact(sock, n):
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            return None
        out.extend(chunk)
    return bytes(out)


def read_tds_message(sock):
    payload = bytearray()
    msg_type = None
    while True:
        hdr = recv_exact(sock, 8)
        if hdr is None:
            return None, None
        plen = (hdr[2] << 8) | hdr[3]
        if plen < 8 or plen > 32767:
            return None, None
        if msg_type is None:
            msg_type = hdr[0]
        elif msg_type != hdr[0]:
            return None, None
        body = recv_exact(sock, plen - 8) if plen > 8 else b""
        if body is None:
            return None, None
        payload.extend(body)
        if hdr[1] & 0x01:
            return msg_type, bytes(payload)


def write_tds_message(sock, msg_type, payload):
    capacity = 4096 - 8
    chunks = [payload] if payload else [b""]
    chunks = [payload[i : i + capacity] for i in range(0, len(payload), capacity)] or [b""]
    pid = 1
    for i, chunk in enumerate(chunks):
        last = i + 1 == len(chunks)
        header = bytes([msg_type, 0x01 if last else 0x00])
        header += u16be(8 + len(chunk)) + u16le(0) + u8(pid) + u8(0)
        pid = (pid + 1) & 0xFF
        sock.sendall(header + chunk)


def build_prelogin_response(encryption, fed_auth):
    n = 4 if fed_auth else 3
    dir_len = n * 5 + 1
    version = bytes([0x0F, 0, 0, 0, 0, 0])
    off_ver = dir_len
    off_enc = off_ver + 6
    off_inst = off_enc + 1
    off_fed = off_inst + 1
    out = bytearray()
    out += bytes([0x00]) + u16be(off_ver) + u16be(6)
    out += bytes([0x01]) + u16be(off_enc) + u16be(1)
    out += bytes([0x02]) + u16be(off_inst) + u16be(1)
    if fed_auth:
        out += bytes([0x06]) + u16be(off_fed) + u16be(1)
    out += bytes([0xFF])
    out += version
    out += u8(encryption)
    out += u8(0)
    if fed_auth:
        out += u8(1)
    return bytes(out)


def push_loginack(out, tds8):
    prog = "Mock SQL Server"
    body = u8(1) + u32be(0x08000000 if tds8 else 0x74000004)
    body += b_varchar(prog) + u8(16) + u8(0) + u8(0) + u8(0)
    out += u8(0xAD) + u16le(len(body)) + body


def push_feature_ext_ack(out):
    out += u8(0xAE) + u8(0x02) + u32le(0) + u8(0xFF)


def push_routing_envchange(out, port, host):
    chars = len(host)
    data_len = 1 + 2 + 2 + chars * 2
    body = u8(20) + u16le(data_len)
    body += u8(0) + u16le(port) + u16le(chars) + utf16le(host) + u16le(0)
    out += u8(0xE3) + u16le(len(body)) + body


def push_done(out, status, cur_cmd, row_count):
    out += u8(0xFD) + u16le(status) + u16le(cur_cmd) + u64le(row_count)


def push_session_state(out, seq_no=1, status=1, data=b"\x01\x02\xaa\xbb"):
    body = u32le(seq_no) + u8(status) + data
    out += u8(0xE4) + u32le(len(body)) + body


def push_fedauthinfo(out):
    sts = b"https://login.microsoftonline.com/common"
    spn = b"https://database.windows.net/"
    dir_len = 4 + 2 * 9
    body = (
        u32le(2)
        + u8(1)
        + u32le(len(sts))
        + u32le(dir_len)
        + u8(2)
        + u32le(len(spn))
        + u32le(dir_len + len(sts))
        + sts
        + spn
    )
    out += u8(0xEE) + u32le(len(body)) + body


def parse_prelogin_options(payload):
    opts = {}
    pos = 0
    while pos < len(payload):
        tok = payload[pos]
        if tok == 0xFF:
            break
        if pos + 5 > len(payload):
            return None
        off = (payload[pos + 1] << 8) | payload[pos + 2]
        length = (payload[pos + 3] << 8) | payload[pos + 4]
        if off + length > len(payload):
            return None
        opts[tok] = payload[off : off + length]
        pos += 5
    return opts


def verify_entra_login7(login7, expected_tds_version, expected_echo=True):
    if len(login7) < 94:
        return None
    tds_ver = struct.unpack_from("<I", login7, 4)[0]
    if tds_ver != expected_tds_version:
        return None
    user_chars = struct.unpack_from("<H", login7, 42)[0]
    pass_chars = struct.unpack_from("<H", login7, 46)[0]
    if user_chars != 0 or pass_chars != 0:
        return None
    if (login7[27] & 0x10) == 0:
        return None
    ptr_off = struct.unpack_from("<H", login7, 56)[0]
    if ptr_off + 4 > len(login7):
        return None
    feature_off = struct.unpack_from("<I", login7, ptr_off)[0]
    if feature_off + 10 > len(login7) or login7[feature_off] != 0x02:
        return None
    expected_opts = 0x03 if expected_echo else 0x02
    if login7[feature_off + 5] != expected_opts:
        return None
    token = extract_fed_token(login7)
    if not token:
        return None
    return token


def push_error_token(out, number, state, severity, message):
    body = u32le(number) + u8(state) + u8(severity)
    body += us_varchar(message) + b_varchar("") + b_varchar("") + u32le(1)
    out += u8(0xAA) + u16le(len(body)) + body


def push_envchange_tx(out, change_type, descriptor):
    desc = descriptor.to_bytes(8, "little")
    body = u8(change_type)
    if change_type == 8:
        body += b_varbyte(desc) + b_varbyte(b"")
    else:
        body += b_varbyte(b"") + b_varbyte(desc)
    out += u8(0xE3) + u16le(len(body)) + body


def push_col(out, name, code, extra, flags=0):
    out += u32le(0) + u16le(flags) + u8(code) + extra + b_varchar(name)


def push_select_int(out, value):
    out += u8(0x81) + u16le(1)
    push_col(out, "v", 0x38, b"")
    out += u8(0xD1) + u32le(value)
    push_done(out, 0x0010, 0x00C1, 1)


def push_select_big(out):
    # Large multi-packet result (> 8 KiB) for protocol-limit poisoning tests.
    out += u8(0x81) + u16le(1)
    push_col(out, "v", 0xA7, u16le(2000) + bytes([0, 0, 0, 0, 0]))
    blob = b"A" * 2000
    for _ in range(6):
        out += u8(0xD1) + u16le(2000) + blob
    push_done(out, 0x0010, 0x00C1, 6)


def build_login_reply(tds8, fed_auth, routing_host, route_port, failure_message):
    out = bytearray()
    if failure_message is not None:
        push_error_token(out, 18456, 1, 14, failure_message)
        push_done(out, 0x0002, 0, 0)
        return bytes(out)
    push_loginack(out, tds8)
    if fed_auth:
        push_feature_ext_ack(out)
    if routing_host is not None:
        push_routing_envchange(out, route_port, routing_host)
    push_done(out, 0x0000, 0, 0)
    return bytes(out)


def extract_fed_token(login7):
    try:
        if len(login7) < 94:
            return None
        ptr_off = login7[56] | (login7[57] << 8)
        if ptr_off + 4 > len(login7):
            return None
        feature_off = struct.unpack_from("<I", login7, ptr_off)[0]
        if feature_off + 10 > len(login7) or login7[feature_off] != 0x02:
            return None
        token_len = struct.unpack_from("<I", login7, feature_off + 6)[0]
        token_off = feature_off + 10
        if token_len % 2 != 0 or token_off + token_len > len(login7):
            return None
        raw = login7[token_off : token_off + token_len]
        chars = []
        for i in range(0, len(raw), 2):
            lo = raw[i]
            hi = raw[i + 1]
            chars.append(chr(lo) if hi == 0 else "?")
        return "".join(chars)
    except Exception:
        return None


def ascii_query(payload):
    if len(payload) < 22:
        return ""
    out = []
    for i in range(22, len(payload) - 1, 2):
        lo = payload[i]
        hi = payload[i + 1]
        if hi == 0 and lo < 128:
            out.append(chr(lo).lower())
        else:
            out.append("?")
    return "".join(out)


def handle_sql_batch(sock, payload, state, include_session_state=False):
    req_txn = 0
    if len(payload) >= 18:
        req_txn = int.from_bytes(payload[10:18], "little")
    q = ascii_query(payload)
    current_call = state["calls"]
    state["calls"] = current_call + 1
    resp = bytearray()
    expected_txn = state["txn"]
    if expected_txn != 0 and req_txn != expected_txn:
        push_error_token(resp, 9999, 1, 16, "transaction descriptor mismatch")
        push_done(resp, 0x0002, 0, 0)
    elif expected_txn == 0 and req_txn != 0:
        push_error_token(resp, 9998, 1, 16, "unexpected active transaction descriptor")
        push_done(resp, 0x0002, 0, 0)
    elif "begin" in q:
        state["txn"] = 0x1122334455667788
        push_envchange_tx(resp, 8, state["txn"])
        push_done(resp, 0x0000, 0, 0)
    elif "commit" in q:
        desc = state["txn"] or req_txn
        state["txn"] = 0
        push_envchange_tx(resp, 9, desc)
        push_done(resp, 0x0000, 0, 0)
    elif "rollback" in q:
        desc = state["txn"] or req_txn
        state["txn"] = 0
        push_envchange_tx(resp, 10, desc)
        push_done(resp, 0x0000, 0, 0)
    elif "badstream" in q:
        push_envchange_tx(resp, 8, 0x1122334455667788)
        resp += u8(0x99)
    elif "overlimit" in q or "select big" in q:
        push_select_big(resp)
    elif "retry-once" in q and current_call == 0:
        push_error_token(resp, 24556, 1, 16, "Fabric snapshot write conflict")
        push_done(resp, 0x0002, 0, 0)
    elif "retry-once" in q:
        push_select_int(resp, 42)
    elif "conflict" in q:
        push_error_token(resp, 24556, 1, 16, "Fabric snapshot write conflict")
        push_done(resp, 0x0002, 0, 0)
    elif "transient" in q:
        push_error_token(resp, 24804, 1, 16, "Fabric transient gateway error")
        push_done(resp, 0x0002, 0, 0)
    elif "unsupported" in q:
        push_error_token(resp, 15816, 1, 16, "Distributed query not supported")
        push_done(resp, 0x0002, 0, 0)
    elif "bad" in q or "fail" in q:
        push_error_token(resp, 208, 1, 16, "Invalid object name 'mock_bad'")
        push_done(resp, 0x0002, 0, 0)
    elif "select" in q:
        if include_session_state:
            resp += u8(0x81) + u16le(1)
            push_col(resp, "v", 0x38, b"")
            resp += u8(0xD1) + u32le(42)
            push_session_state(resp, seq_no=current_call + 1)
            push_done(resp, 0x0010, 0x00C1, 1)
        else:
            push_select_int(resp, 42)
    elif "insert" in q or "update" in q or "delete" in q:
        if include_session_state:
            push_session_state(resp, seq_no=current_call + 1)
        push_done(resp, 0x0010, 0x00C3, 3)
    else:
        push_done(resp, 0x0000, 0, 0)
    write_tds_message(sock, 0x04, bytes(resp))


def sql_loop(sock, include_session_state=False):
    state = {"txn": 0, "calls": 0}
    while True:
        msg_type, payload = read_tds_message(sock)
        if msg_type is None:
            return 0
        if msg_type == 0x01:
            handle_sql_batch(sock, payload, state, include_session_state=include_session_state)


def make_ssl_context(alpn):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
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


class BioTls:
    """TLS over MemoryBIO with an optional TDS-framed handshake phase."""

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
                if self.framed:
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
                else:
                    raw = self.sock.recv(16384)
                    if not raw:
                        self.incoming.write_eof()
                    else:
                        self.incoming.write(raw)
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

    def read_exact(self, n):
        out = bytearray()
        while len(out) < n:
            chunk = self.read(n - len(out))
            if chunk is None:
                return None
            out.extend(chunk)
        return bytes(out)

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


class ConnAdapter:
    """Uniform read_tds_message/write_tds_message over bio TLS."""

    def __init__(self, bio):
        self.bio = bio

    def recv(self, n):
        return self.bio.read(n)

    def sendall(self, data):
        self.bio.write_all(data)


def send_tds(sock, msg_type, payload):
    if isinstance(sock, ConnAdapter):
        # serialize into bytes with framing
        capacity = 4096 - 8
        chunks = [payload[i : i + capacity] for i in range(0, len(payload), capacity)] or [b""]
        pid = 1
        out = bytearray()
        for i, chunk in enumerate(chunks):
            last = i + 1 == len(chunks)
            out += bytes([msg_type, 0x01 if last else 0x00])
            out += u16be(8 + len(chunk)) + u16le(0) + u8(pid) + u8(0)
            pid = (pid + 1) & 0xFF
            out += chunk
        sock.sendall(bytes(out))
    else:
        write_tds_message(sock, msg_type, payload)


def run_sql_after_login(sock, include_session_state=False):
    global write_tds_message
    # adapt send path for bio TLS
    orig = write_tds_message
    if isinstance(sock, ConnAdapter):
        def write_bio(s, t, p):
            send_tds(s, t, p)
        write_tds_message = write_bio
    try:
        return sql_loop(sock, include_session_state=include_session_state)
    finally:
        write_tds_message = orig


def serve_tds74_entra(conn, mode, redirect_port):
    msg_type, pre_payload = read_tds_message(conn)
    if msg_type != 0x12:
        return 2
    opts = parse_prelogin_options(pre_payload)
    if opts is None or opts.get(0x01) != b"\x01" or opts.get(0x06) != b"\x01":
        return 12
    if mode == 13:
        send_tds(conn, 0x04, build_prelogin_response(0, True))
        conn.settimeout(1.0)
        try:
            data = conn.recv(4096)
        except socket.timeout:
            data = b""
        if data:
            return 3
        return 0
    send_tds(conn, 0x04, build_prelogin_response(1, True))
    ctx = make_ssl_context("")
    bio = BioTls(conn, ctx, framed=True)
    try:
        bio.handshake()
    except Exception:
        return 4
    adapter = ConnAdapter(bio)
    msg_type, login7 = read_tds_message(adapter)
    if msg_type != 0x10:
        return 5
    token = verify_entra_login7(login7, 0x74000004, expected_echo=True)
    if not token:
        return 13
    if mode == 14:
        reply = build_login_reply(False, True, None, 0, f"Login failed for token {token}")
        send_tds(adapter, 0x04, reply)
        return 0
    if mode == 16:
        out = bytearray()
        push_routing_envchange(out, redirect_port, "localhost")
        push_loginack(out, False)
        push_session_state(out, seq_no=1)
        push_done(out, 0x0000, 0, 0)
        send_tds(adapter, 0x04, bytes(out))
        return 0
    out = bytearray()
    push_loginack(out, False)
    push_feature_ext_ack(out)
    push_session_state(out, seq_no=1)
    push_done(out, 0x0000, 0, 0)
    send_tds(adapter, 0x04, bytes(out))
    return run_sql_after_login(adapter, include_session_state=True)


def serve(mode, redirect_port, alpn):
    lfd = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lfd.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lfd.bind(("127.0.0.1", 0))
    lfd.listen(4 if mode == 15 else 1)
    port = lfd.getsockname()[1]
    print(port, flush=True)
    lfd.settimeout(8.0)
    if mode == 15:
        try:
            conn1, _ = lfd.accept()
            conn1.settimeout(8.0)
            first = conn1.recv(1)
            conn1.close()
            if not first or first[0] != 0x16:
                return 15
            conn2, _ = lfd.accept()
            conn2.settimeout(8.0)
            try:
                return serve_tds74_entra(conn2, 12, redirect_port)
            finally:
                try:
                    conn2.close()
                except Exception:
                    pass
        except Exception:
            return 1
        finally:
            lfd.close()
    try:
        conn, _ = lfd.accept()
    except Exception:
        return 1
    finally:
        lfd.close()
    conn.settimeout(8.0)
    try:
        if mode == 18:
            first = conn.recv(1)
            return 0 if (first and first[0] == 0x16) else 18
        if mode == 0:
            msg_type, _ = read_tds_message(conn)
            if msg_type != 0x12:
                return 2
            send_tds(conn, 0x04, build_prelogin_response(0, False))
            conn.settimeout(1.0)
            try:
                data = conn.recv(4096)
            except socket.timeout:
                data = b""
            if data:
                return 3
            return 0
        if mode in (1, 9):
            msg_type, _ = read_tds_message(conn)
            if msg_type != 0x12:
                return 2
            enc = 1 if mode == 1 else 3
            send_tds(conn, 0x04, build_prelogin_response(enc, False))
            ctx = make_ssl_context("")
            bio = BioTls(conn, ctx, framed=True)
            try:
                bio.handshake()
            except Exception:
                return 4
            adapter = ConnAdapter(bio)
            msg_type, _ = read_tds_message(adapter)
            if msg_type != 0x10:
                return 5
            send_tds(adapter, 0x04, build_login_reply(False, False, None, 0, None))
            return run_sql_after_login(adapter)
        if mode in (12, 13, 14, 16):
            return serve_tds74_entra(conn, mode, redirect_port)
        # Strict TDS 8.0: TLS first.
        ctx = make_ssl_context(alpn)
        try:
            tls = ctx.wrap_socket(conn, server_side=True)
        except Exception:
            return 6
        tls.settimeout(8.0)
        msg_type, _ = read_tds_message(tls)
        if msg_type != 0x12:
            return 7
        fed = mode in (2, 3, 4, 6, 7, 8, 10, 11, 17)
        send_tds(tls, 0x04, build_prelogin_response(2, fed))
        msg_type, login7 = read_tds_message(tls)
        if msg_type != 0x10:
            return 8
        if mode == 6:
            token = extract_fed_token(login7) or ""
            reply = build_login_reply(True, True, None, 0, f"Login failed for token {token}")
            send_tds(tls, 0x04, reply)
            return 0
        if mode == 10:
            if not verify_entra_login7(login7, 0x08000000, expected_echo=True):
                return 14
            out = bytearray()
            push_fedauthinfo(out)
            push_session_state(out, seq_no=1)
            push_loginack(out, True)
            push_feature_ext_ack(out)
            push_session_state(out, seq_no=2)
            push_done(out, 0x0000, 0, 0)
            send_tds(tls, 0x04, bytes(out))
            return sql_loop(tls, include_session_state=True)
        if mode == 11:
            out = bytearray()
            push_routing_envchange(out, redirect_port, "localhost")
            push_loginack(out, True)
            push_session_state(out, seq_no=1)
            push_done(out, 0x0000, 0, 0)
            send_tds(tls, 0x04, bytes(out))
            return 0
        if mode == 17:
            out = bytearray()
            push_routing_envchange(out, redirect_port, "localhost")
            push_session_state(out, seq_no=1)
            push_done(out, 0x0000, 0, 0)
            send_tds(tls, 0x04, bytes(out))
            return 0
        routing_host = None
        if mode == 3:
            routing_host = "localhost"
        elif mode == 7:
            routing_host = "localhost\\INSTANCE"
        elif mode == 8:
            routing_host = "\\INSTANCE"
        if routing_host is not None:
            reply = build_login_reply(True, True, routing_host, redirect_port, None)
            send_tds(tls, 0x04, reply)
            return 0
        send_tds(tls, 0x04, build_login_reply(True, fed, None, 0, None))
        return sql_loop(tls)
    except Exception:
        return 9
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main():
    if len(sys.argv) < 3:
        return 64
    mode = int(sys.argv[1])
    redirect_port = int(sys.argv[2])
    alpn = sys.argv[3] if len(sys.argv) > 3 else ""
    try:
        return serve(mode, redirect_port, alpn)
    except Exception:
        return 99


if __name__ == "__main__":
    sys.exit(main())
