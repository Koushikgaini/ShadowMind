"""Authorization framework — mandatory gate for all campaign operations."""
from .auth_framework import AuthorizationFramework, AuthorizationToken

__all__ = ["AuthorizationFramework", "AuthorizationToken"]
