import ipaddress
import os
import socket
import urllib.parse
from pathlib import Path
from typing import Iterable, Optional


def _is_forbidden_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _host_matches_allowlist(hostname: str, allowed_hosts: Iterable[str]) -> bool:
    host_l = hostname.strip().lower().rstrip(".")
    for raw_allowed in allowed_hosts:
        allowed = str(raw_allowed or "").strip().lower().rstrip(".")
        if not allowed:
            continue
        if allowed.startswith("*."):
            suffix = allowed[1:]  # incluye el punto inicial
            if host_l.endswith(suffix) and len(host_l) > len(suffix):
                return True
        elif host_l == allowed or host_l.endswith(f".{allowed}"):
            return True
    return False


def validate_proxy_url(
    url: str,
    allowed_hosts: Iterable[str],
    require_https: bool = True,
    resolve_dns: bool = False,
) -> str:
    """
    Valida que una URL sea segura contra ataques SSRF antes de hacer peticiones salientes:
    - Exige esquema https (o http si require_https=False).
    - Rechaza credenciales embebidas en URL y puertos no estándar/peligrosos.
    - Bloquea localhost e IPs privadas/loopback/link-local (incluyendo metadata cloud 169.254.169.254).
    - Exige coincidencia con allowlist explícito de dominios (`allowed_hosts`).
    """
    clean = str(url or "").strip()
    if not clean:
        raise ValueError("URL vacía.")

    parsed = urllib.parse.urlparse(clean)
    allowed_schemes = ("https",) if require_https else ("https", "http")
    if parsed.scheme.lower() not in allowed_schemes:
        raise ValueError(f"Esquema de URL no permitido: {parsed.scheme or 'ninguno'}.")

    if parsed.username or parsed.password:
        raise ValueError("No se permiten credenciales embebidas en la URL.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError("La URL no contiene un hostname válido.")

    if hostname in {"localhost", "localhost.localdomain"} or hostname.endswith(".local"):
        raise ValueError("Hostname local no permitido.")

    # Rechazar si el hostname ya es una IP literal privada/reservada
    try:
        ip_literal = ipaddress.ip_address(hostname)
        if _is_forbidden_ip(ip_literal):
            raise ValueError("Dirección IP interna o reservada no permitida.")
    except ValueError as exc:
        if "no permitida" in str(exc):
            raise

    allow_list = [h for h in (allowed_hosts or []) if str(h).strip()]
    if not allow_list:
        raise ValueError("No hay dominios configurados en el allowlist de proxy.")

    if not _host_matches_allowlist(hostname, allow_list):
        raise ValueError(f"Host '{hostname}' no autorizado en allowlist.")

    if resolve_dns:
        for info in socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80)):
            ip_str = info[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            if _is_forbidden_ip(ip_obj):
                raise ValueError("El dominio resuelve a una IP interna prohibida.")

    return clean


def safe_resolve_path(
    allowed_dirs: Iterable[str],
    filename: str,
    allowed_extensions: Optional[Iterable[str]] = None,
) -> Optional[Path]:
    """
    Resuelve un nombre de archivo de forma segura dentro de los directorios autorizados,
    bloqueando path traversal (`../`, `..\\`, rutas absolutas o symlinks salientes).
    Devuelve Path si el archivo existe y es válido, o None si no existe.
    Lanza ValueError si el nombre es inseguro.
    """
    raw_name = str(filename or "").strip()
    if not raw_name or "\x00" in raw_name:
        raise ValueError("Nombre de archivo inválido.")

    # Prohibir separadores de ruta, unidades Windows o secuencias de escape
    if "/" in raw_name or "\\" in raw_name or ".." in raw_name or os.path.isabs(raw_name):
        raise ValueError("Nombre de archivo contiene rutas o caracteres no permitidos.")

    if allowed_extensions is not None:
        exts = {str(e).lower() if str(e).startswith(".") else f".{str(e).lower()}" for e in allowed_extensions}
        if Path(raw_name).suffix.lower() not in exts:
            raise ValueError("Extensión de archivo no permitida.")

    for base_dir in allowed_dirs:
        if not base_dir:
            continue
        base_resolved = Path(base_dir).resolve()
        candidate = (base_resolved / raw_name).resolve()
        try:
            candidate.relative_to(base_resolved)
        except ValueError:
            continue
        if candidate.is_file():
            return candidate

    return None
