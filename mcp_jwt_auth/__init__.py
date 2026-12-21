"""JWT (OAuth 2.0 bearer token) authentication middleware for MCP servers."""

from .config import AuthConfig, ConfigError
from .middleware import AuthMiddleware, HttpResult
from .validator import AuthError, Principal, TokenValidator

__all__ = ["AuthConfig", "ConfigError", "AuthMiddleware", "HttpResult", "AuthError", "Principal", "TokenValidator"]
__version__ = "0.1.0"
