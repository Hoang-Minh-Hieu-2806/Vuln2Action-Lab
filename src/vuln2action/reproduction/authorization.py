"""Short-lived capabilities for explicitly authorized real lab execution."""

from __future__ import annotations

import os
from weakref import WeakKeyDictionary

_AUTH_ENVIRONMENTS = {
    "cli": "V2A_REAL_EXECUTION_AUTHORIZED",
    "apache": "V2A_APACHE_LAB_RUNTIME_AUTHORIZED",
}


class RealExecutionAuthorization:
    """Opaque capability; instances are useful only when issued by this module."""

    __slots__ = ("__weakref__",)


_issued: WeakKeyDictionary[RealExecutionAuthorization, str] = WeakKeyDictionary()


def issue_real_execution_authorization(
    *, cli_opt_in: bool, lab_id: str, profile: str = "cli"
) -> RealExecutionAuthorization:
    """Issue a lab-scoped capability after explicit CLI and environment opt-ins."""
    if cli_opt_in is not True:
        raise PermissionError("real execution requires explicit --execute opt-in")
    if not lab_id:
        raise PermissionError("real execution authorization requires a lab ID")
    try:
        env_name = _AUTH_ENVIRONMENTS[profile]
    except KeyError as exc:
        raise PermissionError("invalid real execution authorization profile") from exc
    if os.environ.get(env_name) != "1":
        raise PermissionError(f"real execution requires {env_name}=1")

    capability = RealExecutionAuthorization()
    _issued[capability] = lab_id
    return capability


def require_real_execution_authorization(
    capability: object | None, *, lab_id: str
) -> None:
    """Reject absent, forged, or differently scoped capabilities."""
    if capability is None:
        raise PermissionError("real execution requested but authorization is missing")
    try:
        authorized_lab = _issued.get(capability)  # type: ignore[arg-type]
    except TypeError:
        authorized_lab = None
    if authorized_lab is None:
        raise PermissionError("invalid real execution authorization capability")
    if authorized_lab != lab_id:
        raise PermissionError("real execution authorization is scoped to another lab")
