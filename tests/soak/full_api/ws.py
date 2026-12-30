import socket, base64, os, struct, json, time

class WS:
    def __init__(self, host, port, path, token=None, timeout=5):
        self.s = socket.create_connection((host, port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        req = f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
        if token:
            req += f"Authorization: Bearer {token}\r\n"
        req += "\r\n"
        self.s.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.s.recv(4096)
            if not chunk:
                break
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        line = head.split(b"\r\n")[0].decode(errors="replace")
        self.status = int(line.split()[1]) if len(line.split()) > 1 else 0
        self.buf = rest
        self.closed = False

    def _read(self, n):
        while len(self.buf) < n:
            try:
                chunk = self.s.recv(65536)
            except socket.timeout:
                return None
            if not chunk:
                return None
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self, timeout=2):
        """Return (opcode, payload) or None on timeout/close."""
        self.s.settimeout(timeout)
        h = self._read(2)
        if h is None:
            return None
        op = h[0] & 0x0F
        ln = h[1] & 0x7F
        masked = h[1] & 0x80
        if ln == 126:
            e = self._read(2)
            if e is None: return None
            ln = struct.unpack("!H", e)[0]
        elif ln == 127:
            e = self._read(8)
            if e is None: return None
            ln = struct.unpack("!Q", e)[0]
        mask = self._read(4) if masked else None
        data = self._read(ln) if ln else b""
        if data is None:
            return None
        if mask:
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        if op == 8:
            self.closed = True
        if op == 9:
            self.send(data, op=10)
        return op, data

    def send(self, data, op=1):
        if isinstance(data, str):
            data = data.encode()
        mask = os.urandom(4)
        hdr = bytes([0x80 | op])
        n = len(data)
        if n < 126:
            hdr += bytes([0x80 | n])
        elif n < 65536:
            hdr += bytes([0x80 | 126]) + struct.pack("!H", n)
        else:
            hdr += bytes([0x80 | 127]) + struct.pack("!Q", n)
        self.s.sendall(hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def drain(self, seconds=2):
        out = []
        end = time.time() + seconds
        while time.time() < end and not self.closed:
            m = self.recv(timeout=max(0.05, end - time.time()))
            if m is None:
                break
            op, data = m
            if op in (1, 2):
                try:
                    out.append(json.loads(data))
                except Exception:
                    out.append(data.decode(errors="replace"))
        return out

    def close(self):
        try:
            self.send(b"", op=8)
        except Exception:
            pass
        try:
            self.s.close()
        except Exception:
            pass
