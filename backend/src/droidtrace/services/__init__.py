"""Retention, deletion and audit services (Phase 02).

The service layer owns the *policy* for destructive operations so the rules do
not depend on the HTTP entry point. The routers are thin adapters.
"""
