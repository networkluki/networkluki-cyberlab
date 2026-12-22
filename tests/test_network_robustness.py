"""Malformed peers and TCP corner cases against loopback fixtures; no external traffic."""

from contextlib import contextmanager
import http.client
import socket
import threading
import unittest
from unittest import mock

from networkluki_cyberlab import __version__, network

SECURITY_HEADERS = (b"X-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'self'\r\n"
                    b"Referrer-Policy: no-referrer\r\nPermissions-Policy: camera=()\r\n")


@contextmanager
def raw_server(response):
    """Answer one connection with exact bytes; yield the URL and the received request."""
    requests = []
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(10)

        def answer():
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(10)
                received = b""
                while b"\r\n\r\n" not in received and (part := connection.recv(4096)):
                    received += part
                requests.append(received)
                connection.sendall(response)

        worker = threading.Thread(target=answer, daemon=True)
        worker.start()
        yield f"http://127.0.0.1:{listener.getsockname()[1]}/", requests
        worker.join(timeout=10)


def probe(header_block):
    with raw_server(b"HTTP/1.1 200 OK\r\nServer: fixture\r\n" + header_block + b"\r\n") as (url, _):
        return network.web_probe(url)


class MalformedHeaderTests(unittest.TestCase):
    def test_headers_after_a_malformed_line_are_still_reported(self):
        names = ["Server", "X-Content-Type-Options", "Content-Security-Policy", "Referrer-Policy", "Permissions-Policy"]
        cases = {
            "well formed": (b"", names, 0, 0),
            "no colon": (b"broken header line\r\n", names, 1, 0),
            "no colon, folded": (b"broken\r\n continued\r\n", names, 2, 0),
            "no name": (b": value\r\n", names, 1, 0),
            "space in name": (b"X Powered By: PHP\r\n", names, 1, 0),
            "non-ASCII name": (b"X-\xc3\x85: 1\r\n", names, 1, 0),
            "space before colon": (b"X-Powered-By : PHP\r\n", ["Server", "X-Powered-By", *names[1:]], 0, 1),
            "bare CR in value": (b"X-A: a\rb\r\n", ["Server", "X-A", *names[1:]], 1, 0),
            "doubled CR": (b"X-A: a\r\r\n", ["Server", "X-A", *names[1:]], 0, 0),
        }
        for title, (extra, expected, skipped, repaired) in cases.items():
            with self.subTest(title):
                report = probe(extra + SECURITY_HEADERS)
                self.assertEqual({item["header"]: item["state"] for item in report["security_headers"]},
                                 dict.fromkeys(names[1:], "present"))
                self.assertEqual([item["name"] for item in report["headers"]], expected)
                notes = " ".join(report["notes"])
                self.assertEqual(f"{skipped} malformed response header line(s) were skipped" in notes, bool(skipped))
                self.assertEqual("malformed" in notes, bool(skipped))
                self.assertEqual(f"{repaired} response header name(s) had whitespace" in notes, bool(repaired))

    def test_values_and_redaction_are_kept_around_malformed_lines(self):
        report = probe(b"Broken\r\nX-Long: first\r\n\tsecond\r\nSet-Cookie : session=secret-one\r\n"
                       b"X-A: a\rSet-Cookie: session=secret-two\r\nLocation: https://u:secret-three@example.invalid/?k=secret-four\r\n")
        headers = [(item["name"], item["value"]) for item in report["headers"]]
        self.assertEqual(headers[1][0], "X-Long")
        self.assertEqual(headers[1][1].split(), ["first", "second"])
        self.assertEqual([value for name, value in headers if name == "Set-Cookie"], ["[redacted]", "[redacted]"])
        self.assertNotIn("secret", str(report))

    def test_blank_line_still_ends_the_header_section(self):
        report = probe(b"Broken\r\nX-Before: 1\n\nContent-Security-Policy: from-the-body\r\n")
        self.assertEqual([item["name"] for item in report["headers"]], ["Server", "X-Before"])
        self.assertNotIn("present", {item["state"] for item in report["security_headers"]})

    def test_header_count_limit_also_counts_malformed_lines(self):
        with self.assertRaises(http.client.HTTPException):
            probe(b"broken\r\n" * 101)


class UserAgentTests(unittest.TestCase):
    def test_web_probe_sends_the_application_version(self):
        with raw_server(b"HTTP/1.1 204 No Content\r\n\r\n") as (url, requests):
            network.web_probe(url)
        lines = requests[0].decode("ascii").split("\r\n")
        self.assertEqual([line for line in lines if line.lower().startswith("user-agent:")],
                         [f"User-Agent: NetworkLuki-CyberLab/{__version__}"])


class SelfConnectionTests(unittest.TestCase):
    @staticmethod
    def scan(target, port, local):
        """Scan one port through a socket whose connection succeeds from the given local endpoint."""
        connection = mock.MagicMock()
        connection.__enter__.return_value = connection
        connection.connect_ex.return_value = 0
        connection.getsockname.return_value = local
        # A service that closed at once leaves a connected socket without a peer name.
        connection.getpeername.side_effect = OSError("not connected")
        with mock.patch.object(network.socket, "socket", return_value=connection):
            return network.tcp_scan(target, str(port))

    def test_connection_to_the_scanners_own_socket_is_not_an_open_port(self):
        for target, local in (("127.0.0.1", ("127.0.0.1", 40000)), ("::1", ("::1", 40000, 0, 0)),
                              ("::ffff:127.0.0.1", ("::ffff:127.0.0.1", 40000, 0, 0))):
            with self.subTest(target):
                report = self.scan(target, 40000, local)
                self.assertEqual(report["open_count"], 0)
                self.assertEqual(report["ports"][0]["state"], "closed_or_filtered")
                self.assertIn("own socket", report["ports"][0]["detail"])

    def test_real_connections_stay_open_ports(self):
        for target, local in (("127.0.0.1", ("127.0.0.1", 40001)), ("192.0.2.1", ("192.0.2.9", 40000)),
                              ("2001:db8::1", ("2001:db8::9", 40000, 0, 0))):
            with self.subTest(target):
                self.assertEqual(self.scan(target, 40000, local)["ports"][0]["state"], "open")

    def test_forced_self_connection_on_this_computer(self):
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            port = reserved.getsockname()[1]

        class SamePortSocket(socket.socket):
            def connect_ex(self, address):
                self.bind(address)  # what the system does by chance for a port in its ephemeral range
                return super().connect_ex(address)

        with mock.patch.object(network.socket, "socket", SamePortSocket):
            report = network.tcp_scan("127.0.0.1", str(port))
        self.assertEqual(report["ports"][0]["state"], "closed_or_filtered")


if __name__ == "__main__":
    unittest.main()
