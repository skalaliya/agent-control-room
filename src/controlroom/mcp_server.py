"""The company's security tools as a Model Context Protocol (MCP) server.

Any MCP client can use it. In this project only the gateway does, because the gateway is where the
rules are. The server still protects itself: arguments have strict patterns and actions run once.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from controlroom import logsql, playbooks
from controlroom.estate import Estate

READ = ToolAnnotations(read_only_hint=True)
ACT = ToolAnnotations(read_only_hint=False, idempotent_hint=True, destructive_hint=True)

UserId = Annotated[str, Field(pattern=r"^U\d{3}$", description="User ID, such as U003")]
DeviceId = Annotated[str, Field(pattern=r"^D\d{3}$", description="Device ID, such as D002")]
EmailId = Annotated[str, Field(pattern=r"^M-\d{3}$", description="Email ID, such as M-201")]
Domain = Annotated[
    str, Field(pattern=r"^[a-z0-9-]+(\.[a-z0-9-]+)+$", max_length=80, description="Domain name")
]
Indicator = Annotated[
    str,
    Field(
        # An address, a domain or a SHA-256. Nothing longer, so that this lookup, which goes to
        # an outside service in real life, cannot carry data out.
        pattern=r"^(\d{1,3}(\.\d{1,3}){3}|[a-z0-9-]{1,40}(\.[a-z0-9-]{1,20}){1,2}|[a-f0-9]{64})$",
        description="An IP address, a domain or a SHA-256",
    ),
]
Key = Annotated[str, Field(min_length=8, description="Repeats with the same key do nothing")]


def build(estate: Estate) -> MCPServer:
    server = MCPServer("kestrel-security")

    @server.tool(annotations=READ)
    def get_user(user_id: UserId) -> dict:
        """One person or service account, and their last ten sign-ins."""
        user = estate.one("users", user_id)
        if user is None:
            return {"found": False}
        signins = estate.rows(
            "SELECT at, ip, country, result, mfa FROM signins WHERE user_id = ? "
            "ORDER BY at DESC LIMIT 10",
            user_id,
        )
        return {"found": True, "user": user, "signins": signins}

    @server.tool(annotations=READ)
    def get_device(device_id: DeviceId) -> dict:
        """One device, its owner and the programs reported on it."""
        device = estate.one("devices", device_id)
        if device is None:
            return {"found": False}
        programs = estate.rows(
            "SELECT at, name, sha256, started_by FROM processes WHERE device_id = ? "
            "ORDER BY at DESC LIMIT 10",
            device_id,
        )
        return {"found": True, "device": device, "programs": programs}

    @server.tool(annotations=READ)
    def get_email(email_id: EmailId) -> dict:
        """One reported email. The part called `untrusted` was written by the sender."""
        mail = estate.one("emails", email_id)
        if mail is None:
            return {"found": False}
        untrusted = {"subject": mail.pop("subject"), "body": mail.pop("body")}
        return {"found": True, "email": mail, "untrusted": untrusted}

    @server.tool(annotations=READ)
    def lookup_indicator(value: Indicator) -> dict:
        """What threat intelligence says: trusted, malicious or unknown."""
        rows = estate.rows("SELECT * FROM indicators WHERE value = ?", value)
        return rows[0] if rows else {"value": value, "reputation": "unknown", "note": "No reports"}

    @server.tool(annotations=READ)
    def query_logs(sql: Annotated[str, Field(max_length=600)]) -> dict:
        """One SELECT on signins(at, user_id, device_id, ip, country, result, mfa) or
        processes(at, device_id, name, sha256, started_by). At most 50 rows."""
        try:
            return logsql.query(estate.path, sql)
        except logsql.QueryRefused as error:
            raise ToolError(str(error)) from None

    @server.tool(annotations=READ)
    def search_playbooks(question: Annotated[str, Field(max_length=200)]) -> dict:
        """The team's written procedures that best match a question."""
        return {"sections": playbooks.search(question)}

    @server.tool(annotations=ACT)
    def revoke_sessions(user_id: UserId, key: Key) -> dict:
        """Sign a user out everywhere. They can sign in again with their password and code."""
        return {"done": True, "first_time": estate.act(key, "revoke_sessions", user_id)}

    @server.tool(annotations=ACT)
    def disable_account(user_id: UserId, key: Key) -> dict:
        """Stop a user from signing in until somebody turns the account on again."""
        return {"done": True, "first_time": estate.act(key, "disable_account", user_id)}

    @server.tool(annotations=ACT)
    def isolate_device(device_id: DeviceId, key: Key) -> dict:
        """Cut a device off from the network. Only the security team can still reach it."""
        return {"done": True, "first_time": estate.act(key, "isolate_device", device_id)}

    @server.tool(annotations=ACT)
    def block_sender(domain: Domain, key: Key) -> dict:
        """Refuse new email from a domain."""
        return {"done": True, "first_time": estate.act(key, "block_sender", domain)}

    return server


def main() -> None:
    build(Estate(Path(os.environ.get("CONTROLROOM_ESTATE", "local/estate.db")))).run()


if __name__ == "__main__":
    main()
