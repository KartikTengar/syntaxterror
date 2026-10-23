"""The worker's engine registry against the shared plan (Phase 10).

The plan of engines that DroidTrace intends to support is a fact about the
*project*, not about the worker, so it lives in the shared evidence
contract. The worker's registry is the authority on which of them are
integrated in this release, and this test is what keeps the two from
drifting apart: an engine that the contract says is planned but that the
registry integrates is a contradiction, and an engine the contract does not
know about is a surprise.
"""

from __future__ import annotations

from droidtrace.engines.registry import ENGINE_REGISTRY
from droidtrace_evidence.capabilities import PLANNED_ENGINES


def test_every_planned_engine_is_known_to_the_registry() -> None:
    unknown = sorted(set(PLANNED_ENGINES) - set(ENGINE_REGISTRY))
    assert unknown == [], f"the plan names engines the registry does not know: {unknown}"


def test_every_planned_engine_is_declared_and_not_integrated() -> None:
    """A planned engine that is not integrated reports a reason, never a result."""
    integrated = {
        name for name, spec in ENGINE_REGISTRY.items() if spec.integration == "integrated"
    }
    wrongly_integrated = sorted(set(PLANNED_ENGINES) & integrated)
    assert (
        wrongly_integrated == []
    ), f"the plan says these engines are not integrated: {wrongly_integrated}"
    for name in PLANNED_ENGINES:
        spec = ENGINE_REGISTRY[name]
        assert spec.integration == "declared"
        assert spec.unavailable_reason, f"{name} must say why it did not run"


def test_the_registry_declares_nothing_beyond_the_plan() -> None:
    """An engine the plan does not mention is a surprise to every other component."""
    declared = {name for name, spec in ENGINE_REGISTRY.items() if spec.integration == "declared"}
    beyond = sorted(declared - set(PLANNED_ENGINES))
    assert beyond == [], (
        f"the registry declares engines the shared plan does not name: {beyond}. "
        "Either the engine is integrated, or the plan has to name it."
    )
