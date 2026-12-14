"""Outbound URL validation helpers to prevent SSRF across LLM and remote witness HTTP clients."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

from app.core.exceptions import AegisMeshError

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.goog",
}


def _is_forbidden_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    )


def validate_outbound_url(
    url: str,
    *,
    allow_http: bool = False,
    allow_private: bool = False,
    allowed_ports: tuple[int, ...] = (443, 8443),
) -> str:
    """Validate and normalize an outbound HTTP(S) endpoint against SSRF targets."""
    cleaned = (url or "").strip().rstrip("/")
    parsed = urlparse(cleaned)

    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if parsed.scheme.lower() not in allowed_schemes:
        raise AegisMeshError(
            f"Outbound endpoint scheme '{parsed.scheme}' is not allowed (requires {', '.join(allowed_schemes)})",
            code="SSRF_SCHEME_BLOCKED",
            status_code=400,
        )

    if parsed.username or parsed.password:
        raise AegisMeshError(
            "Credentials embedded in outbound endpoint URL are forbidden",
            code="SSRF_USERINFO_BLOCKED",
            status_code=400,
        )

    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise AegisMeshError("Outbound endpoint hostname is required", code="SSRF_INVALID_HOST", status_code=400)

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    if not allow_http and port not in allowed_ports:
        raise AegisMeshError(
            f"Outbound HTTPS port {port} is not permitted",
            code="SSRF_PORT_BLOCKED",
            status_code=400,
        )

    if not allow_private:
        if host in _BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
            raise AegisMeshError(
                f"Outbound host '{host}' targets an internal/metadata address and is blocked",
                code="SSRF_PRIVATE_HOST_BLOCKED",
                status_code=403,
            )

        # If literal IP, inspect directly before DNS resolution.
        try:
            ipaddress.ip_address(host)
            is_literal = True
        except ValueError:
            is_literal = False

        if is_literal:
            if _is_forbidden_ip(host):
                raise AegisMeshError(
                    "Outbound endpoint resolves to a non-public IP address and is blocked",
                    code="SSRF_PRIVATE_IP_BLOCKED",
                    status_code=403,
                )
        else:
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise AegisMeshError(
                    "Outbound endpoint DNS resolution failed",
                    code="SSRF_DNS_FAILED",
                    status_code=400,
                ) from exc
            if not infos:
                raise AegisMeshError(
                    "Outbound endpoint resolved to zero addresses",
                    code="SSRF_DNS_FAILED",
                    status_code=400,
                )
            for info in infos:
                resolved_ip = info[4][0].split("%")[0]
                if _is_forbidden_ip(resolved_ip):
                    raise AegisMeshError(
                        "Outbound endpoint resolves to a private, loopback, or link-local IP and is blocked",
                        code="SSRF_PRIVATE_IP_BLOCKED",
                        status_code=403,
                    )

    return cleaned
