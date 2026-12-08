import asyncio
import ipaddress
import socket
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from tcppeer.protocol import ControlMessage, parse_control, read_control
from tcppeer.server import Server


class FakeCoordinatorWriter:
    def __init__(self) -> None:
        self.data = bytearray()

    def is_closing(self) -> bool:
        return False

    def write(self, data: bytes) -> None:
        self.data.extend(data)

    async def drain(self) -> None:
        return None


def test_maintain_endpoint_mapping_answers_pings_immediately() -> None:
    async def run() -> None:
        server = Server.__new__(Server)
        server._endpoint_mapping_writers = {}

        async def handle_coordinator(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writer.write(ControlMessage("PING", {"Seq": "1"}).encode())
            await writer.drain()
            reply = await asyncio.wait_for(read_control(reader), timeout=1.0)
            assert reply.command == "PONG"
            assert reply.get("Seq") == "1"
            writer.close()
            await writer.wait_closed()

        srv = await asyncio.start_server(handle_coordinator, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            server._endpoint_mapping_writers[(socket.AF_INET, 7446)] = (reader, writer)
            with patch.object(server, "_refresh_endpoint_mapping", AsyncMock()):
                await asyncio.wait_for(
                    server._maintain_endpoint_mapping(socket.AF_INET, 7446, reader, writer),
                    timeout=2.0,
                )
        finally:
            srv.close()
            await srv.wait_closed()

    asyncio.run(run())


def test_refresh_endpoint_mapping_preserves_pool_and_primary_port() -> None:
    async def run() -> None:
        server = Server.__new__(Server)
        server.config = SimpleNamespace(
            peer_id="exit-1",
            direct_port=7444,
            server_ipv4=ipaddress.IPv4Address("10.50.0.1"),
            target_peer=None,
        )
        server.store = SimpleNamespace(metadata=lambda _k, default: default)
        server._active_server_ipv6 = ipaddress.IPv6Address("2001:db8:1::1")
        server._coordinator_writer = FakeCoordinatorWriter()
        server._registered_ipv4 = "198.51.100.1"
        server._registered_ipv6 = "2001:db8::1"
        server._registered_port_ipv4 = 50000
        server._registered_port_ipv6 = 50284
        server._direct_bind_ipv4 = "192.168.1.195"
        server._direct_bind_ipv6 = "2001:db8::1"
        server._ipv4_connect_ms = 50
        server._ipv4_port_pool = [(7444, 50000), (7445, 50001), (7446, 50002)]
        server._ipv6_port_pool = [(7444, 50284), (7445, 50285)]
        server._registration_role = lambda: "Exit-Node"
        server._registration_overlays = lambda: ("10.50.0.1", "2001:db8:1::1")

        with patch.object(
            server,
            "_query_observed_endpoint",
            AsyncMock(return_value=("198.51.100.1", 49892)),
        ):
            await server._refresh_endpoint_mapping(socket.AF_INET, local_port=7446)

        assert server._registered_port_ipv4 == 50000
        assert server._ipv4_port_pool == [(7444, 50000), (7445, 50001), (7446, 49892)]

        message = parse_control(bytes(server._coordinator_writer.data))
        assert message.command == "REGISTER"
        assert message.get("Mapped-IPv4-Port") == "50000"
        assert message.get("IPv4-Port-Pool") == "7444:50000,7445:50001,7446:49892"
        assert message.get("IPv6-Port-Pool") == "7444:50284,7445:50285"

    asyncio.run(run())

