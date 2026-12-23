"""Shared helper for the DNS test servers on loopback."""

import socket


def bind_udp_and_tcp(attempts: int = 20) -> tuple[socket.socket, socket.socket, int]:
    """Return a UDP and a listening TCP socket on the same free port. The TCP side of a free UDP port can be taken."""
    for attempt in range(attempts):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            udp.bind(("127.0.0.1", 0))
            port = udp.getsockname()[1]
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp.bind(("127.0.0.1", port))
            tcp.listen()
            return udp, tcp, port
        except OSError:
            udp.close()
            tcp.close()
            if attempt == attempts - 1:
                raise
