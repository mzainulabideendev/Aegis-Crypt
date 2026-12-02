import os
import tempfile
import unittest
from pathlib import Path

from aegiscrypt import AegisError, AegisLibrary, Status


ROOT = Path(__file__).resolve().parents[3]
VECTORS = (
    ("aegis-file-v1-password-empty.hex", b""),
    ("aegis-file-v1-password-one-byte.hex", b"A"),
)


@unittest.skipUnless(os.environ.get("AEGISCRYPT_LIBRARY"), "native AegisCrypt library not configured")
class CompatibilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.aegis = AegisLibrary()

    def test_shared_password_vector_and_tamper_rejection(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "fixture.agc"
            output = Path(temp_dir) / "plain.bin"
            for name, plaintext in VECTORS:
                encoded = bytes.fromhex(
                    (ROOT / "tests" / "vectors" / name).read_text(encoding="ascii").strip()
                )
                source.write_bytes(encoded)
                self.aegis.decrypt_file_password(source, output, b"vector password")
                self.assertEqual(output.read_bytes(), plaintext)
                output.unlink()

            encoded = bytes.fromhex(
                (ROOT / "tests" / "vectors" / VECTORS[0][0])
                .read_text(encoding="ascii")
                .strip()
            )
            source.write_bytes(encoded[:-1] + bytes([encoded[-1] ^ 1]))
            with self.assertRaises(AegisError) as error:
                self.aegis.decrypt_file_password(source, output, b"vector password")
            self.assertEqual(error.exception.status, Status.AUTHENTICATION_FAILURE)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
