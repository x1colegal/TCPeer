import asyncio
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from tcppeer.config import CoordinatorConfig
from tcppeer.coordinator import Coordinator, RegisteredPeer
from tcppeer.protocol import ControlMessage


class CoordinatorLivenessTests(unittest.IsolatedAsyncioTestCase):
    async def test_silent_authenticated_peer_is_marked_offline(self):
        config = CoordinatorConfig(
            listen_ipv4=None,
            listen_ipv6=None,
            port=7443,
            networks={"home": "secret"},
            state_db=self._state_path(),
            keepalive_seconds=0.01,
        )
        coordinator = Coordinator(config)
        coordinator._allocated_control_ports[("home", "phone")] = 25000
        reader = AsyncMock()
        writer = MagicMock()
        writer.drain = AsyncMock()
        writer.wait_closed = AsyncMock()
        writer.get_extra_info.side_effect = lambda key, default=None: ("2001:db8::10", 50000) if key == "peername" else default
        writer.is_closing.return_value = False

        # KEM-HELLO, encrypted AUTH, then both the normal read and liveness read time out.
        from tcppeer.pq_crypto import (
            CIPHER_ALG,
            KEM_ALG,
            AesGcmCipher,
            decode_b64,
            derive_session_keys,
            encode_b64,
            pq_decap,
            pq_keygen,
        )
        from tcppeer.protocol import ControlMessage
        client_pk, client_sk = pq_keygen()
        messages = [
            ControlMessage("KEM-HELLO", {
                "KEM-Alg": KEM_ALG,
                "KEM-Pub": encode_b64(client_pk),
                "Cipher": CIPHER_ALG,
                "Network": "home",
                "Peer-ID": "phone",
            }),
            ControlMessage("AUTH", {"Network": "home", "Peer-ID": "phone", "Password": "secret"}),
            ControlMessage("GET-PORT-POOL-INFO", {}),
        ]

        # Drive the connection into the authenticated loop.
        async def reads(*_args, **_kwargs):
            if messages:
                return messages.pop(0)
            await asyncio.Future()

        with (
            patch("tcppeer.coordinator.read_control", side_effect=reads),
            patch("tcppeer.coordinator.CONTROL_PONG_TIMEOUT_SECONDS", 0.01),
        ):
            await coordinator.handle_client(reader, writer)

        known = coordinator.known_peers[("home", "phone")]
        self.assertFalse(known.online)
        sent = b"".join(call.args[0] for call in writer.write.call_args_list)
        self.assertNotIn(b"TPCP/2 PING\r\n", sent)
        header_end = sent.index(b"\r\n\r\n") + 4
        kem_reply_text = sent[:header_end].decode("ascii")
        kem_ct_b64 = next(line.split(": ", 1)[1] for line in kem_reply_text.splitlines() if line.startswith("KEM-CT: "))
        kem_ct = decode_b64(kem_ct_b64)
        k_c2s, k_s2c = derive_session_keys(pq_decap(kem_ct, client_sk), "secret", client_pk, kem_ct)
        client_cipher = AesGcmCipher(send_key=k_c2s, recv_key=k_s2c)
        pos = header_end
        decrypted = bytearray()
        while pos < len(sent):
            length = int.from_bytes(sent[pos : pos + 4], "big")
            pos += 4
            decrypted.extend(client_cipher.decrypt_record(sent[pos : pos + length]))
            pos += length
        self.assertIn(b"TPCP/2 PING\r\n", decrypted)
        coordinator.store.close()

    async def test_pong_is_accepted_as_liveness_reply(self):
        config = CoordinatorConfig(
            listen_ipv4=None,
            listen_ipv6=None,
            port=7443,
            networks={"home": "secret"},
            state_db=self._state_path(),
        )
        coordinator = Coordinator(config)
        coordinator._allocated_control_ports[("home", "phone")] = 25000
        writer = MagicMock()
        writer.drain = AsyncMock()
        peer = RegisteredPeer("home", "phone", writer, "2001:db8::10", 50000)

        await coordinator.handle_message(peer, ControlMessage("PONG", {}))

        writer.write.assert_not_called()
        coordinator.store.close()

    def _state_path(self):
        self.addCleanup(self._cleanup_state)
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        from pathlib import Path
        return Path(self._tmp.name) / "coordinator.db"

    def _cleanup_state(self):
        self._tmp.cleanup()
