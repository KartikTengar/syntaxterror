"""Synthetic test profiles for DroidTrace Phase 08.

Provides purpose-built test configurations for deterministic import and replay
testing. All profiles are synthetic, static data structures.

Each profile is a module-level dict with:
- name, description, origin, device_type, android_api_level
- network_policy, max_duration_seconds
- expected_event_count, expected_event_types
- expected_observed_capabilities
- profile_variability (what changes per run vs. what is stable)
"""

from __future__ import annotations

from typing import Any

BENIGN_PROFILE = {
    "name": "benign_test_app",
    "description": "Known-benign test application with limited observable events.",
    "origin": "synthetic",
    "device_type": "emulator",
    "android_api_level": 33,
    "network_policy": "isolated",
    "max_duration_seconds": 60,
    "expected_event_count": 4,
    "expected_event_types": ["app_launch", "log_marker", "network_connection", "app_termination"],
    "expected_observed_capabilities": (
        "process_termination",
        "network_connection",
        "file_operation",
    ),
    "profile_variability": {
        "pid": "varies per run (system-assigned)",
        "elapsed_timestamps": "varies; preserved as-is in deterministic replay",
        "sha256": "stable across runs (deterministic APK generation)",
    },
}


EMPTY_WINDOW_PROFILE = {
    "name": "empty_observation_window",
    "description": "Application launched and terminated within a short "
    "observation window. No events beyond launch/terminate are expected.",
    "origin": "synthetic",
    "device_type": "emulator",
    "android_api_level": 33,
    "network_policy": "offline",
    "max_duration_seconds": 15,
    "expected_event_count": 0,
    "expected_outcome": "NO_EVENTS_OBSERVED or PARTIAL",
    "profile_variability": {
        "pid": "varies per run",
        "elapsed_timestamps": "N/A (no events observed)",
        "sha256": "stable across runs",
    },
}


LONG_RUN_PROFILE = {
    "name": "long_running_app",
    "description": "Application with extended operation lifecycle. Produces "
    "a richer set of dynamic events including file operations, method calls, "
    "and network connections.",
    "origin": "synthetic",
    "device_type": "emulator",
    "android_api_level": 33,
    "network_policy": "isolated",
    "max_duration_seconds": 120,
    "expected_event_count": 6,
    "expected_event_types": [
        "app_launch",
        "file_operation",
        "method_call",
        "network_connection",
        "app_termination",
    ],
    "expected_observed_capabilities": (
        "process_termination",
        "network_connection",
        "file_operation",
        "method_call",
        "api_invocation",
    ),
    "profile_variability": {
        "pid": "varies per run (system-assigned)",
        "elapsed_timestamps": "varies; preserved as-is in deterministic replay",
        "sha256": "stable across runs (deterministic APK generation)",
        "method_ids": "JNI method names stable, PIDs variable",
    },
}


# Profile registry
_PROFILE_REGISTRY: dict[str, dict[str, Any]] = {
    "benign_test_app": BENIGN_PROFILE,
    "empty_observation_window": EMPTY_WINDOW_PROFILE,
    "long_running_app": LONG_RUN_PROFILE,
}


def get_profile(name: str) -> dict[str, Any] | None:
    """Retrieve a test profile by name."""
    return _PROFILE_REGISTRY.get(name)


def list_profiles() -> list[str]:
    """List all available profile names."""
    return sorted(_PROFILE_REGISTRY.keys())
