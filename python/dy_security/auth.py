import base64
import hmac
import json
import os
import time
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Iterable, List, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

_JWKS_CACHE_TTL_SECONDS = 3600
_jwks_cache: Dict[str, Dict[str, Any]] = {}


def clear_jwks_cache() -> None:
    """Limpia la caché en memoria de claves públicas JWKS."""
    _jwks_cache.clear()


def _decode_b64url(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def require_env_secret(env_name: str, min_length: int = 32) -> str:
    """
    Lee una variable de entorno secreta de manera obligatoria (fail-closed).
    Lanza ValueError si falta o no alcanza la longitud mínima.
    """
    val = os.getenv(env_name, "").strip()
    if not val:
        raise ValueError(f"[SECURITY] Variable de entorno obligatoria {env_name} no configurada.")
    if len(val) < min_length:
        raise ValueError(
            f"[SECURITY] El secreto {env_name} debe tener al menos {min_length} caracteres."
        )
    return val


def verify_api_key(
    provided_key: Optional[str],
    env_name: str = "API_SECRET_KEY",
    min_length: int = 16,
) -> bool:
    """
    Verifica en tiempo constante una API Key contra la variable de entorno configurada.
    """
    expected = require_env_secret(env_name, min_length=min_length)
    if not provided_key or not isinstance(provided_key, str):
        return False
    return hmac.compare_digest(provided_key.strip(), expected)


def get_microsoft_signing_keys(
    tenant_id: str,
    force_refresh: bool = False,
    jwks_fetcher: Optional[Callable[[str], Dict[str, Any]]] = None,
    cache_ttl_seconds: int = _JWKS_CACHE_TTL_SECONDS,
) -> List[Dict[str, Any]]:
    """Obtiene y cachea las claves públicas JWKS de Microsoft Entra ID."""
    clean_tenant = (tenant_id or "").strip()
    if not clean_tenant:
        raise ValueError("AZURE_AD_TENANT_ID no está configurado.")

    now = time.time()
    cached = _jwks_cache.get(clean_tenant)
    if (
        not force_refresh
        and cached
        and cached.get("keys")
        and (now - cached["fetched_at"]) < cache_ttl_seconds
    ):
        return cached["keys"]

    jwks_url = (
        f"https://login.microsoftonline.com/{urllib.parse.quote(clean_tenant)}/discovery/v2.0/keys"
    )
    if jwks_fetcher is not None:
        data = jwks_fetcher(jwks_url)
    else:
        req = urllib.request.Request(jwks_url, method="GET")
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status != 200:
                raise ValueError(f"Error consultando JWKS Entra ID (HTTP {resp.status}).")
            data = json.loads(resp.read().decode("utf-8"))

    keys = data.get("keys") if isinstance(data, dict) else []
    if not isinstance(keys, list):
        keys = []
    _jwks_cache[clean_tenant] = {"keys": keys, "fetched_at": now}
    return keys


def _rsa_public_key_from_jwk(jwk: Dict[str, Any]) -> rsa.RSAPublicKey:
    if jwk.get("kty") != "RSA" or "n" not in jwk or "e" not in jwk:
        raise ValueError("JWK RSA inválido.")
    n_int = int.from_bytes(_decode_b64url(jwk["n"]), "big")
    e_int = int.from_bytes(_decode_b64url(jwk["e"]), "big")
    return rsa.RSAPublicNumbers(e_int, n_int).public_key()


def verify_microsoft_jwt(
    token: str,
    tenant_id: Optional[str] = None,
    client_ids: Optional[Iterable[str]] = None,
    allowed_domain: Optional[str] = None,
    jwks_fetcher: Optional[Callable[[str], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Verifica criptográficamente un JWT RS256 emitido por Microsoft Entra ID."""
    parts = str(token or "").split(".")
    if len(parts) != 3:
        raise ValueError("Formato de token JWT inválido.")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_decode_b64url(header_b64).decode("utf-8"))
        payload = json.loads(_decode_b64url(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise ValueError("Token JWT malformado.") from exc

    if header.get("alg") != "RS256" or not header.get("kid"):
        raise ValueError("Algoritmo o kid JWT no soportado.")

    tid = (
        tenant_id
        or os.getenv("AZURE_AD_TENANT_ID")
        or os.getenv("AZURE_TENANT_ID")
        or ""
    ).strip()
    if not tid:
        raise ValueError("AZURE_AD_TENANT_ID no está configurado.")

    if client_ids is not None:
        allowed_auds = [str(c).strip().lower() for c in client_ids if str(c).strip()]
    else:
        raw_cids = os.getenv("AZURE_AD_CLIENT_ID") or os.getenv("AZURE_CLIENT_ID") or ""
        allowed_auds = [c.strip().lower() for c in raw_cids.split(",") if c.strip()]
    if not allowed_auds:
        raise ValueError("AZURE_AD_CLIENT_ID no está configurado.")

    keys = get_microsoft_signing_keys(tid, force_refresh=False, jwks_fetcher=jwks_fetcher)
    jwk = next((k for k in keys if k.get("kid") == header["kid"]), None)
    if jwk is None:
        keys = get_microsoft_signing_keys(tid, force_refresh=True, jwks_fetcher=jwks_fetcher)
        jwk = next((k for k in keys if k.get("kid") == header["kid"]), None)
    if jwk is None:
        raise ValueError("No se encontró clave pública de firma para el token.")

    public_key = _rsa_public_key_from_jwk(jwk)
    signed_data = f"{header_b64}.{payload_b64}".encode("utf-8")
    signature = _decode_b64url(sig_b64)
    try:
        public_key.verify(signature, signed_data, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature as exc:
        raise ValueError("Firma criptográfica del token inválida.") from exc

    now = int(time.time())
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or exp <= now:
        raise ValueError("El token de sesión ha expirado.")
    nbf = payload.get("nbf")
    if isinstance(nbf, (int, float)) and nbf - 60 > now:
        raise ValueError("El token aún no es válido.")

    if payload.get("tid") and str(payload["tid"]).lower() != tid.lower():
        raise ValueError("El token no pertenece al tenant corporativo autorizado.")

    allowed_issuers = {
        f"https://login.microsoftonline.com/{tid.lower()}/v2.0",
        f"https://sts.windows.net/{tid.lower()}/",
    }
    iss = str(payload.get("iss") or "").lower()
    if iss not in allowed_issuers:
        raise ValueError("Emisor del token no autorizado.")

    aud = str(payload.get("aud") or "").lower()
    normalized_aud = aud[6:] if aud.startswith("api://") else aud
    if aud not in allowed_auds and normalized_aud not in allowed_auds:
        raise ValueError("Audiencia del token no corresponde a esta aplicación.")

    email = str(
        payload.get("preferred_username") or payload.get("email") or payload.get("upn") or ""
    ).strip().lower()
    if not email or "@" not in email:
        raise ValueError("El token no contiene un email corporativo válido.")

    domain = (
        allowed_domain
        if allowed_domain is not None
        else os.getenv("ALLOWED_EMAIL_DOMAIN", "donyeyo.com.ar")
    ).strip().lower()
    if domain and not email.endswith(f"@{domain}"):
        raise ValueError(f"Acceso restringido exclusivamente a cuentas @{domain}.")

    return {
        "email": email,
        "name": payload.get("name") or email.split("@")[0],
        "oid": payload.get("oid") or payload.get("sub"),
        "roles": payload.get("roles") if isinstance(payload.get("roles"), list) else [],
        "claims": payload,
        "provider": "microsoft",
    }
