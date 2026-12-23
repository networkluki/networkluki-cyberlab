"""Shared helper for the DNS test servers on loopback."""

import socket


def bind_udp_and_tcp(attempts: int = 20) -> tuple[socket.socket, socket.socket, int]:
    """Return a UDP and a listening TCP socket on the same free port.

    A port that is free for one protocol can be taken for the other. Windows can reserve a whole range for one protocol
    and gives the other its ports in order, so many attempts in a row end in that range: UDP and TCP take turns to choose.
    """
    refused = []
    for attempt in range(attempts):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        first, second = (tcp, udp) if attempt % 2 else (udp, tcp)
        port = 0
        try:
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            first.bind(("127.0.0.1", 0))
            port = first.getsockname()[1]
            second.bind(("127.0.0.1", port))
            tcp.listen()
            return udp, tcp, port
        except OSError as error:
            udp.close()
            tcp.close()
            refused.append(port)
            if attempt == attempts - 1:
                error.add_note(f"Ports that were free for only one of UDP and TCP: {refused}")
                raise
