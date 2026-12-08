import base64
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

PYTHON_DIR = Path(__file__).resolve().parents[1]
if str(PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_DIR))

from dy_security import (
    clear_jwks_cache,
    require_env_secret,
    safe_resolve_path,
    validate_proxy_url,
    verify_api_key,
    verify_microsoft_jwt,
)


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_b64u(n: int) -> str:
    length = (n.bit_length() + 7) // 8
    return _b64u(n.to_bytes(length, "big"))


class TestDySecurityPython(unittest.TestCase):
    def setUp(self):
        clear_jwks_cache()
        self.priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_nums = self.priv.public_key().public_numbers()
        self.jwk = {
            "kty": "RSA",
            "kid": "py-kid-1",
            "use": "sig",
            "alg": "RS256",
            "n": _int_b64u(pub_nums.n),
            "e": _int_b64u(pub_nums.e),
        }
        self.tenant = "11111111-1111-1111-1111-111111111111"
        self.client_id = "22222222-2222-2222-2222-222222222222"

    def _make_jwt(self, overrides=None):
        now = int(time.time())
        header = {"alg": "RS256", "typ": "JWT", "kid": "py-kid-1"}
        payload = {
            "aud": self.client_id,
            "iss": f"https://login.microsoftonline.com/{self.tenant}/v2.0",
            "tid": self.tenant,
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 3600,
            "preferred_username": "operador@donyeyo.com.ar",
            "name": "Operador DY",
        }
        if overrides:
            payload.update(overrides)
        signing_input = f"{_b64u(json.dumps(header).encode())}.{_b64u(json.dumps(payload).encode())}"
        sig = self.priv.sign(signing_input.encode("utf-8"), padding.PKCS1v15(), hashes.SHA256())
        return f"{signing_input}.{_b64u(sig)}"

    def test_require_env_secret_and_api_key(self):
        with self.assertRaises(ValueError):
            require_env_secret("MISSING_SECRET_XYZ")
        os.environ["TEST_PY_API_KEY"] = "secret_api_key_at_least_24_chars"
        try:
            self.assertTrue(verify_api_key("secret_api_key_at_least_24_chars", env_name="TEST_PY_API_KEY"))
            self.assertFalse(verify_api_key("wrong", env_name="TEST_PY_API_KEY"))
        finally:
            os.environ.pop("TEST_PY_API_KEY", None)

    def test_validate_proxy_url_blocks_ssrf(self):
        allowed = ["donyeyo.sharepoint.com", "graph.microsoft.com"]
        self.assertEqual(
            validate_proxy_url("https://donyeyo.sharepoint.com/sites/docs/file.png", allowed),
            "https://donyeyo.sharepoint.com/sites/docs/file.png",
        )
        for bad in [
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1:8000/secret",
            "https://localhost/admin",
            "https://10.0.0.5/internal",
            "file:///etc/passwd",
            "https://evil.com/steal",
            "https://user:pass@donyeyo.sharepoint.com/x",
        ]:
            with self.assertRaises(ValueError, msg=f"Debió bloquear SSRF: {bad}"):
                validate_proxy_url(bad, allowed)

    def test_safe_resolve_path_blocks_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "remito_001.jpg"
            p.write_bytes(b"jpgdata")
            resolved = safe_resolve_path([tmp], "remito_001.jpg", allowed_extensions=[".jpg", ".png"])
            self.assertEqual(resolved, p.resolve())
            self.assertIsNone(safe_resolve_path([tmp], "inexistente.jpg", allowed_extensions=[".jpg"]))
            for bad in ["../secret.jpg", "..\\secret.jpg", "/etc/passwd", "sub/a.jpg", "evil.exe"]:
                with self.assertRaises(ValueError, msg=f"Debió bloquear path traversal: {bad}"):
                    safe_resolve_path([tmp], bad, allowed_extensions=[".jpg", ".png"])

    def test_verify_microsoft_jwt(self):
        tok = self._make_jwt()
        fetcher = lambda _url: {"keys": [self.jwk]}
        res = verify_microsoft_jwt(tok, tenant_id=self.tenant, client_ids=[self.client_id], jwks_fetcher=fetcher)
        self.assertEqual(res["email"], "operador@donyeyo.com.ar")

        bad_domain_tok = self._make_jwt({"preferred_username": "user@gmail.com"})
        with self.assertRaises(ValueError):
            verify_microsoft_jwt(bad_domain_tok, tenant_id=self.tenant, client_ids=[self.client_id], jwks_fetcher=fetcher)


if __name__ == "__main__":
    unittest.main()
