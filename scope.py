"""Scope allowlist, validation and hostname normalization."""
import re
from fnmatch import fnmatchcase
from urllib.parse import urlparse, urlsplit

# Exact allowlist: no wildcard expansion and no sibling subdomains.
APPROVED = {
    "affirm": {"sandbox.affirm.com"}
}


def validate_scope(program, config):
    if not isinstance(config, dict):
        raise SystemExit("SCOPE BLOCKED: invalid scope configuration.")

    if not isinstance(program, str) or not program.strip():
        raise SystemExit("SCOPE BLOCKED: invalid program name.")

    slug = program.lower()

    if slug not in APPROVED:
        raise SystemExit(f"Unknown program: {program}")

    configured = config.get("target", [])
    if not isinstance(configured, list) or not configured:
        raise SystemExit("No target host configured in scope.yml.")

    hosts = set()

    for item in configured:
        if not isinstance(item, str) or not item.strip():
            raise SystemExit("SCOPE BLOCKED: invalid target entry.")

        raw = item.strip()
        parsed = urlparse(raw if "://" in raw else "https://" + raw)

        try:
            host = (parsed.hostname or "").lower()
            port = parsed.port
        except ValueError:
            raise SystemExit(
                f"SCOPE BLOCKED: malformed target URL: {item}"
            )

        if (
            parsed.scheme.lower() != "https"
            or not host
            or parsed.netloc.lower() != host
            or port is not None
            or parsed.username
            or parsed.password
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise SystemExit(
                f"SCOPE BLOCKED: invalid target entry: {item}"
            )

        hosts.add(host)

    approved_hosts = APPROVED[slug]

    if hosts != approved_hosts:
        raise SystemExit(
            "SCOPE BLOCKED: config target must exactly match the approved "
            f"host allowlist: {', '.join(sorted(approved_hosts))}"
        )

    excluded = config.get("excluded", [])
    if not isinstance(excluded, list):
        raise SystemExit("SCOPE BLOCKED: excluded must be a list.")

    patterns = []

    for item in excluded:
        if not isinstance(item, str) or not item.strip():
            raise SystemExit("SCOPE BLOCKED: invalid excluded entry.")

        pattern = item.strip().lower()

        if "://" in pattern or "/" in pattern:
            raise SystemExit(f"SCOPE BLOCKED: invalid excluded pattern: {item}")

        patterns.append(pattern)

    for host in hosts:
        if (
            host not in approved_hosts
            and any(fnmatchcase(host, pattern) for pattern in patterns)
        ):
            raise SystemExit(f"SCOPE BLOCKED: excluded host: {host}")

    if config.get("mode") != "passive":
        raise SystemExit("Only passive mode is enabled in this build.")

    permissions = config.get("permissions", {})
    if not isinstance(permissions, dict):
        raise SystemExit("SCOPE BLOCKED: invalid permissions format.")

    blocked_flags = (
        "brute_force", "destructive_tests", "account_takeover",
        "data_extraction", "dos", "automatic_submission"
    )

    if any(permissions.get(flag, False) is not False for flag in blocked_flags):
        raise SystemExit("SCOPE BLOCKED: unsafe permission flag enabled.")

    tool_permissions = config.get("tool_permissions", {})
    if not isinstance(tool_permissions, dict):
        raise SystemExit("SCOPE BLOCKED: invalid tool_permissions format.")

    allowed_tools = {"httpx", "nmap", "nuclei", "burp", "ffuf"}
    unknown = set(tool_permissions) - allowed_tools

    if unknown:
        raise SystemExit(
            f"SCOPE BLOCKED: unknown tools: {', '.join(sorted(unknown))}"
        )

    enabled = [
        name for name, value in tool_permissions.items()
        if value is not False
    ]

    if enabled:
        raise SystemExit(
            "SCOPE BLOCKED: passive mode cannot enable tools: "
            + ", ".join(enabled)
        )

    return next(iter(hosts))


def normalize_hostname(value):
    value = value.strip()

    if not value or any(char.isspace() for char in value):
        raise ValueError("Hostname cannot be empty or contain spaces.")

    candidate = value if "://" in value else "https://" + value
    parsed = urlsplit(candidate)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP/HTTPS URL formats are accepted.")

    if parsed.username or parsed.password:
        raise ValueError("Credentials in URLs are not allowed.")

    if parsed.port is not None:
        raise ValueError("Ports are not accepted. Enter hostname only.")

    host = (parsed.hostname or "").lower().rstrip(".")

    if not host or not re.fullmatch(
        r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*",
        host,
    ):
        raise ValueError("Invalid hostname format.")

    return host
