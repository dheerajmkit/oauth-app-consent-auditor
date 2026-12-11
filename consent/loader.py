"""Load Entra ID / Microsoft 365 OAuth app consent grant exports (JSON).

Expected input: a JSON object with a "grants" list (a bare list is also
accepted). Each grant is an object with:

    app_name            display name of the consented app
    app_id              application (client) ID, as exported
    publisher           publisher display name
    publisher_verified  true/false — Entra publisher verification status
                        (missing counts as unverified: fail closed)
    consent_type        "admin" or "user"
    granted_on          YYYY-MM-DD, or empty when unknown
    permissions         list of {"name": ..., "type": ...} objects, where
                        type is "Application" or "Delegated"; a bare
                        permission-name string is read as Delegated

Missing optional fields get safe defaults; a missing app_name, an
unknown consent_type, or a malformed permissions list raises
ValueError naming the grant.
"""
import json

CONSENT_TYPES = ("admin", "user")
PERMISSION_TYPES = ("Application", "Delegated")

TRUE_VALUES = {"true", "1", "yes", "y"}
FALSE_VALUES = {"false", "0", "no", "n", ""}


def _parse_bool(raw, field, app_name):
    value = str(raw).strip().lower() if raw is not None else ""
    if value in TRUE_VALUES:
        return True
    if value in FALSE_VALUES:
        return False
    raise ValueError(
        f"grant {app_name!r}: unrecognized boolean for {field}: {raw!r}")


def _parse_permissions(raw, app_name):
    if not isinstance(raw, list):
        raise ValueError(f"grant {app_name!r}: permissions must be a list")
    permissions = []
    for entry in raw:
        if isinstance(entry, str):
            name, ptype = entry.strip(), "Delegated"
        elif isinstance(entry, dict):
            name = (entry.get("name") or "").strip()
            ptype = (entry.get("type") or "Delegated").strip()
        else:
            raise ValueError(
                f"grant {app_name!r}: permission must be an object or a "
                f"string, got {entry!r}")
        if not name:
            raise ValueError(f"grant {app_name!r}: permission with no name")
        if ptype not in PERMISSION_TYPES:
            raise ValueError(
                f"grant {app_name!r}: unknown permission type {ptype!r}")
        permissions.append({"name": name, "type": ptype})
    return permissions


def load_grants(path):
    """Read a JSON consent-grant export and return a list of grant dicts."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict):
        grants = data.get("grants")
        if grants is None:
            raise ValueError('JSON export is missing the "grants" list')
    elif isinstance(data, list):
        grants = data
    else:
        raise ValueError("JSON export must be an object or a list")
    if not isinstance(grants, list):
        raise ValueError('"grants" must be a list')
    parsed = []
    for index, raw in enumerate(grants):
        if not isinstance(raw, dict):
            raise ValueError(f"grant {index}: must be an object")
        app_name = (raw.get("app_name") or "").strip()
        if not app_name:
            raise ValueError(f"grant {index}: app_name is required")
        consent_type = (raw.get("consent_type") or "").strip().lower()
        if consent_type not in CONSENT_TYPES:
            raise ValueError(
                f"grant {app_name!r}: consent_type must be 'admin' or "
                f"'user', got {raw.get('consent_type')!r}")
        parsed.append({
            "app_name": app_name,
            "app_id": (raw.get("app_id") or "").strip(),
            "publisher": (raw.get("publisher") or "").strip() or "Unknown",
            "publisher_verified": _parse_bool(
                raw.get("publisher_verified"), "publisher_verified",
                app_name),
            "consent_type": consent_type,
            "granted_on": (raw.get("granted_on") or "").strip(),
            "permissions": _parse_permissions(
                raw.get("permissions"), app_name),
        })
    return parsed
