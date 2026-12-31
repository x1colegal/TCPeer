"""Unit tests for X25519MLKEM768 + HKDF-SHA256 + AES-256-GCM channel encryption."""

from __future__ import annotations

import asyncio
import unittest

from tcppeer.pq_crypto import (
    CT_BYTES,
    PK_BYTES,
    SK_BYTES,
    SS_BYTES,
    AesGcmCipher,
    EncryptedStreamReader,
    EncryptedStreamWriter,
    derive_session_keys,
    pq_decap,
    pq_encap,
    pq_keygen,
)


class PqCryptoTests(unittest.TestCase):
    def test_x25519mlkem768_roundtrip_and_key_sizes(self) -> None:
        pk, sk = pq_keygen()
        self.assertEqual(len(pk), PK_BYTES)
        self.assertEqual(len(sk), SK_BYTES)
        ct, ss_server = pq_encap(pk)
        self.assertEqual(len(ct), CT_BYTES)
        self.assertEqual(len(ss_server), SS_BYTES)
        ss_client = pq_decap(ct, sk)
        self.assertEqual(ss_client, ss_server)

    def test_mitm_wrong_password_or_tampered_ciphertext_fails_gcm(self) -> None:
        pk, sk = pq_keygen()
        ct, ss_server = pq_encap(pk)
        ss_client = pq_decap(ct, sk)

        k_c2s_good, k_s2c_good = derive_session_keys(ss_client, "real-password", pk, ct)
        k_c2s_srv, k_s2c_srv = derive_session_keys(ss_server, "real-password", pk, ct)
        self.assertEqual(k_c2s_good, k_c2s_srv)
        self.assertEqual(k_s2c_good, k_s2c_srv)

        k_c2s_mitm, _ = derive_session_keys(ss_server, "wrong-password", pk, ct)
        client_cipher = AesGcmCipher(send_key=k_c2s_good, recv_key=k_s2c_good)
        server_cipher = AesGcmCipher(send_key=k_s2c_srv, recv_key=k_c2s_srv)
        mitm_cipher = AesGcmCipher(send_key=k_s2c_srv, recv_key=k_c2s_mitm)

        frame = client_cipher.encrypt_frame(b"TPCP/2 AUTH\r\nPassword: secret\r\n\r\n")
        ct_body = frame[4:]
        self.assertEqual(
            server_cipher.decrypt_record(ct_body),
            b"TPCP/2 AUTH\r\nPassword: secret\r\n\r\n",
        )
        with self.assertRaises(Exception):
            mitm_cipher.decrypt_record(ct_body)

    def test_encrypted_stream_reader_writer_roundtrip(self) -> None:
        async def run() -> None:
            pk, sk = pq_keygen()
            ct, ss_s = pq_encap(pk)
            ss_c = pq_decap(ct, sk)
            k_c2s, k_s2c = derive_session_keys(ss_c, "pw", pk, ct)
            k_c2s_s, k_s2c_s = derive_session_keys(ss_s, "pw", pk, ct)

            raw_reader = asyncio.StreamReader()
            buf = bytearray()

            class FakeWriter:
                def write(self, data: bytes) -> None:
                    buf.extend(data)

                async def drain(self) -> None:
                    raw_reader.feed_data(bytes(buf))
                    buf.clear()

                def close(self) -> None:
                    raw_reader.feed_eof()

                def is_closing(self) -> bool:
                    return False

                async def wait_closed(self) -> None:
                    pass

                def get_extra_info(self, _name: str, default=None):
                    return default

            ew = EncryptedStreamWriter(FakeWriter(), AesGcmCipher(k_c2s, k_s2c))  # type: ignore[arg-type]
            er = EncryptedStreamReader(raw_reader, AesGcmCipher(k_s2c_s, k_c2s_s))
            msg = b"TPCP/2 PING\r\nID: 123\r\n\r\n"
            ew.write(msg)
            await ew.drain()
            self.assertEqual(await er.readexactly(len(msg)), msg)

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()

