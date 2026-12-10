"""Exercise the guest's local sockets and check that it has no external routes."""

import errno
import os
import socket
import tempfile


def stream(family, address):
    with socket.socket(family, socket.SOCK_STREAM) as listener:
        listener.settimeout(2)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(address)
        listener.listen()
        with socket.socket(family, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(listener.getsockname())
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(2)
                client.sendall(b"x")
                assert peer.recv(1) == b"x"


def datagram(family, address):
    with socket.socket(family, socket.SOCK_DGRAM) as listener:
        listener.settimeout(2)
        listener.bind(address)
        with socket.socket(family, socket.SOCK_DGRAM) as client:
            assert client.sendto(b"x", listener.getsockname()) == 1
            assert listener.recvfrom(1)[0] == b"x"


with tempfile.TemporaryDirectory() as scratch:
    stream(socket.AF_UNIX, os.path.join(scratch, "socket"))
left, right = socket.socketpair()
with left, right:
    right.settimeout(2)
    left.getsockname()
    left.sendall(b"x")
    assert right.recv(1) == b"x"

for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    stream(family, (host, 0))
    datagram(family, (host, 0))

# UDP connect selects a route without sending a packet. The socket families
# already worked above, so filtering socket creation cannot satisfy this check.
for family, host in (
    (socket.AF_INET, "192.0.2.1"),
    (socket.AF_INET, "192.168.64.1"),
    (socket.AF_INET6, "2001:db8::1"),
):
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect((host, 443))
        except OSError as exc:
            if exc.errno != errno.ENETUNREACH:
                raise
        else:
            raise RuntimeError(f"guest has a route to {host}")

print("Unix, TCP and UDP loopback work; no external IPv4 or IPv6 route")
