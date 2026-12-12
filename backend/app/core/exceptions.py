"""Domain exception hierarchy for AegisMesh fail-closed control plane."""


class AegisMeshError(Exception):
    """Base domain error."""

    def __init__(self, message: str, code: str = "AEGIS_ERROR", status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code


class ResourceNotFoundError(AegisMeshError):
    def __init__(self, message: str, code: str = "NOT_FOUND"):
        super().__init__(message, code=code, status_code=404)


class TenantIsolationError(AegisMeshError):
    def __init__(self, message: str = "Cross-tenant access denied", code: str = "TENANT_ISOLATION_VIOLATION"):
        super().__init__(message, code=code, status_code=403)


class SignatureVerificationError(AegisMeshError):
    def __init__(self, message: str = "Ed25519 signature verification failed", code: str = "SIGNATURE_INVALID"):
        super().__init__(message, code=code, status_code=403)


class CapabilityAttenuationError(AegisMeshError):
    def __init__(self, message: str, code: str = "ATTENUATION_VIOLATION"):
        super().__init__(message, code=code, status_code=403)


class ReplayAttackError(AegisMeshError):
    def __init__(self, message: str = "Capability nonce already consumed or expired", code: str = "REPLAY_DETECTED"):
        super().__init__(message, code=code, status_code=403)


class FailClosedAuthorizationError(AegisMeshError):
    def __init__(self, message: str, code: str = "DENY_FAIL_CLOSED"):
        super().__init__(message, code=code, status_code=403)


class AppendOnlyViolationError(AegisMeshError):
    def __init__(self, message: str = "Append-only audit table forbids UPDATE/DELETE", code: str = "APPEND_ONLY_VIOLATION"):
        super().__init__(message, code=code, status_code=403)
