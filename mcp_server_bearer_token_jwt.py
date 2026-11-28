"""
MCP Server with JWT authentication.

- All tool calls require Bearer JWT
- JWT payload contain: {"context": {"username": "<sales_person_name>"}}
"""
import base64
import hashlib
import hmac
import json
import os
import sqlite3
import time
from pathlib import Path

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_http_headers
from fastmcp.server.middleware import Middleware, MiddlewareContext

from dotenv import load_dotenv

load_dotenv(Path(__file__).parent / ".env")
load_dotenv()

MCP_JWT_SECRET = os.environ.get("MCP_JWT_SECRET")#, "your-256-bit-secret-key-change-in-production")
MCP_JWT_ALGORITHM = os.environ.get("MCP_JWT_ALGORITHM", "HS256")
MCP_SERVER_HOST = os.environ.get("MCP_SERVER_HOST", "0.0.0.0")
MCP_SERVER_PORT = int(os.environ.get("MCP_SERVER_PORT", "8000"))


def _base64url_decode(s: str) -> bytes:
    padding = 4 - len(s) % 4
    if padding != 4:
        s += "=" * padding
    return base64.urlsafe_b64decode(s)


def _verify_jwt_and_get_username(token: str) -> str:
    """Verify HS256 JWT and extract context.username. Raises ValueError if invalid."""
    if not MCP_JWT_SECRET:
        raise ValueError("MCP_JWT_SECRET not configured")
    
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT format")
    
    header_b64, payload_b64, sig_b64 = parts

    message = f"{header_b64}.{payload_b64}".encode()
    print("message  >>", message, type(message))
    
    secret_bytes = MCP_JWT_SECRET.encode() if isinstance(MCP_JWT_SECRET, str) else MCP_JWT_SECRET
    
    expected_sig = base64.urlsafe_b64encode(
                                            hmac.new(secret_bytes, message, hashlib.sha256).digest()
                                           ).rstrip(b"=").decode()
    
    if not hmac.compare_digest(sig_b64, expected_sig):
        raise ValueError("Invalid signature")

    payload_json = _base64url_decode(payload_b64).decode("utf-8")
    
    payload = json.loads(payload_json)
    
    exp = payload.get("exp")
    
    if exp is not None and exp < int(time.time()):
        raise ValueError("Token expired")

    context = payload.get("context") or {}
    
    username = context.get("username")
    
    if not username:
        raise ValueError("JWT context must contain username")
    
    return str(username).strip()


def _get_token_from_headers() -> str:
    headers = get_http_headers()
    if not headers:
        raise ToolError("Unauthorized: No HTTP headers available")

    auth_header = headers.get("authorization") or headers.get("Authorization")
    
    if not auth_header or not auth_header.lower().startswith("bearer "):
        raise ToolError("Unauthorized: Missing Authorization header")
    
    return auth_header[7:].strip()


class JwtAuthMiddleware(Middleware):
    """Require Bearer JWT for tool calls. Fallback: tool can receive auth_token argument."""

    async def on_call_tool(self, context: MiddlewareContext, call_next):

        print("Context >>", context)

        try:
            token = _get_token_from_headers()
        except ToolError:
            raise ToolError("Unauthorized: Invalid or missing JWT token")

        try:
            username =_verify_jwt_and_get_username(token)
        except ValueError as e:
            raise ToolError(f"Unauthorized: {e}") from e
        
        return await call_next(context)

mcp = FastMCP("SecureServer")
mcp.add_middleware(JwtAuthMiddleware())


@mcp.tool()
def get_private_data() -> str:
    """Get protected data."""
    return "This is protected data."


if __name__ == "__main__":
    mcp.run(transport="http", 
            host=MCP_SERVER_HOST, 
            port=MCP_SERVER_PORT)