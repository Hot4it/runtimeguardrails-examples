# Save as validate_guardrails.py. Python 3.10+ dependencies: python -m pip install pyyaml pydantic
# Validates the generated guardrails_config.yaml without modifying it or executing gates.
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from yaml.constructor import ConstructorError


class UniqueKeyLoader(yaml.SafeLoader):
    """Safe YAML loader that also rejects duplicate mapping keys."""


def construct_unique_mapping(
    loader: UniqueKeyLoader,
    node: yaml.nodes.MappingNode,
    deep: bool = False,
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            duplicate = key in mapping
        except TypeError as exc:
            raise ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "found an unhashable key",
                key_node.start_mark,
            ) from exc
        if duplicate:
            raise ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    construct_unique_mapping,
)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class GateConfig(StrictModel):
    name: str = Field(min_length=1)
    type: str = Field(min_length=1)
    severity: Literal["low", "medium", "high", "critical"]
    action: Literal["block", "redact"]
    config: dict[str, Any] = Field(default_factory=dict)
    modelled_latency_ms: float = Field(ge=0)


class PipelineConfig(StrictModel):
    mode: Literal["audit-only", "enforce", "bypass"]
    execution_order: Literal["parallel", "sequential"]
    base_model_latency_ms: float = Field(ge=0)
    gate_timeout_ms: int = Field(gt=0)


class GuardSection(StrictModel):
    enabled: bool
    gates: list[GateConfig] = Field(default_factory=list)

    @model_validator(mode="after")
    def enabled_section_has_gates(self) -> "GuardSection":
        if self.enabled and not self.gates:
            raise ValueError("enabled guard sections require at least one gate")
        return self


class PermittedTool(StrictModel):
    tool_name: str = Field(min_length=1)
    max_calls_per_turn: int = Field(ge=1)


class ToolGuards(StrictModel):
    enabled: bool
    policy: Literal["strict_allowlist"]
    permitted_tools: list[PermittedTool] = Field(default_factory=list)
    blocked_tools_default_action: Literal["abort"] | None = None
    modelled_latency_ms: float | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def enabled_allowlist_is_complete(self) -> "ToolGuards":
        if self.enabled:
            # An empty enabled allowlist deliberately denies every tool.
            if self.blocked_tools_default_action is None:
                raise ValueError("enabled tool guards require blocked_tools_default_action")
            if self.modelled_latency_ms is None:
                raise ValueError("enabled tool guards require modelled_latency_ms")
        elif self.permitted_tools:
            raise ValueError("disabled tool guards cannot contain permitted tools")
        return self


class Telemetry(StrictModel):
    log_overhead: bool
    header_injection: str = Field(min_length=1)
    alert_webhook: str = Field(min_length=1)
    alert_on_severity: list[Literal["high", "critical"]]


class GuardrailsConfig(StrictModel):
    version: Literal["1.0"]
    app_name: str = Field(min_length=1)
    environment: str = Field(min_length=1)
    pipeline: PipelineConfig
    input_guards: GuardSection
    output_guards: GuardSection
    tool_guards: ToolGuards
    telemetry: Telemetry


def load_and_validate_guardrail_config(file_path: str | Path) -> GuardrailsConfig:
    """Load and validate one YAML file; never writes to the filesystem."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {path}")
    if path.stat().st_size > 1_000_000:
        raise ValueError("Configuration file exceeds the 1 MB validation limit")

    try:
        raw_data = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML syntax: {exc}") from exc
    if not isinstance(raw_data, dict):
        raise ValueError("The YAML document must contain a top-level mapping")
    return GuardrailsConfig.model_validate(raw_data)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", type=Path, default=Path("guardrails_config.yaml"))
    args = parser.parse_args()
    try:
        config = load_and_validate_guardrail_config(args.file)
    except (OSError, ValueError, ValidationError) as exc:
        parser.exit(1, f"Configuration validation failed:\n{exc}\n")

    print(f"Valid configuration for app: {config.app_name!r}")
    print(f"Pipeline: {config.pipeline.mode} / {config.pipeline.execution_order}")
    print(f"Input gates: {len(config.input_guards.gates)}")
    print(f"Output gates: {len(config.output_guards.gates)}")
    print(f"Permitted tools: {len(config.tool_guards.permitted_tools)}")
    print("Validation only: no gate was executed or enabled.")


if __name__ == "__main__":
    main()
