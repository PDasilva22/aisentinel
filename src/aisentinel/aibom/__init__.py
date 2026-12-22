# This file is part of AISentinel.
#
# AISentinel is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# AISentinel is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with AISentinel. If not, see <https://www.gnu.org/licenses/>.
#


"""AI-BOM (AI Bill of Materials) generation module."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class AIComponent:
    """A discovered AI component."""

    name: str
    component_type: str  # model, framework, dataset, api_key, embedding
    version: str = "unknown"
    source: str = "unknown"
    license: str = "unknown"
    hash: str = ""
    location: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class AIBill:
    """AI Bill of Materials."""

    project_name: str = "unknown"
    project_path: str = ""
    components: list[AIComponent] = field(default_factory=list)
    scan_time_ms: float = 0.0

    @property
    def summary(self) -> dict[str, Any]:
        by_type: dict[str, int] = {}
        for c in self.components:
            by_type[c.component_type] = by_type.get(c.component_type, 0) + 1
        return {
            "project": self.project_name,
            "total_components": len(self.components),
            "by_type": by_type,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "aibom": {
                **self.summary,
                "components": [
                    {
                        "name": c.name,
                        "type": c.component_type,
                        "version": c.version,
                        "source": c.source,
                        "license": c.license,
                        "hash": c.hash,
                        "location": c.location,
                    }
                    for c in self.components
                ],
            }
        }

    def to_cyclonedx(self) -> dict[str, Any]:
        """Export in CycloneDX-compatible format."""
        components = []
        for c in self.components:
            comp: dict[str, Any] = {
                "type": "library",
                "name": c.name,
                "version": c.version,
                "description": f"AI component: {c.component_type}",
                "properties": [
                    {"name": "aisentinel:component_type", "value": c.component_type},
                    {"name": "aisentinel:source", "value": c.source},
                ],
            }
            if c.license and c.license != "unknown":
                comp["licenses"] = [{"license": {"id": c.license}}]
            if c.hash:
                comp["hashes"] = [{"alg": "SHA-256", "content": c.hash}]
            components.append(comp)

        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "tools": [
                    {"vendor": "AISentinel", "name": "aisentinel", "version": "0.1.0"}
                ],
            },
            "components": components,
        }

    def to_markdown(self) -> str:
        """Generate human-readable markdown report."""
        lines = [
            f"# AI Bill of Materials — {self.project_name}",
            "",
            f"**Components discovered:** {len(self.components)}",
            "",
            "## Summary",
            "",
        ]

        by_type: dict[str, list[AIComponent]] = {}
        for c in self.components:
            by_type.setdefault(c.component_type, []).append(c)

        for comp_type, comps in sorted(by_type.items()):
            lines.append(f"### {comp_type.title()} ({len(comps)})")
            lines.append("")
            for c in comps:
                lines.append(f"- **{c.name}** v{c.version} — {c.source}")
                if c.location:
                    lines.append(f"  - Location: `{c.location}`")
                if c.license and c.license != "unknown":
                    lines.append(f"  - License: {c.license}")
            lines.append("")

        return "\n".join(lines)


def generate_aibom(target: str) -> AIBill:
    """Generate an AI-BOM for a project.

    Args:
        target: Path to the project directory

    Returns:
        AIBill with discovered components
    """
    import time

    start = time.time()

    path = Path(target)
    bill = AIBill(
        project_name=path.name,
        project_path=str(path),
    )

    # Scan for AI components
    bill.components.extend(_scan_models(path))
    bill.components.extend(_scan_frameworks(path))
    bill.components.extend(_scan_api_keys(path))

    bill.scan_time_ms = (time.time() - start) * 1000
    return bill


def _scan_models(path: Path) -> list[AIComponent]:
    """Scan for model files."""
    components = []
    model_extensions = {
        ".gguf",
        ".ggml",
        ".safetensors",
        ".bin",
        ".pt",
        ".pth",
        ".onnx",
    }

    for file_path in path.rglob("*"):
        if file_path.is_file() and file_path.suffix.lower() in model_extensions:
            if ".venv" in file_path.parts or "node_modules" in file_path.parts:
                continue

            components.append(
                AIComponent(
                    name=file_path.stem,
                    component_type="model",
                    source="local",
                    location=str(file_path.relative_to(path)),
                    metadata={"size_bytes": file_path.stat().st_size},
                )
            )

    return components


_FRAMEWORK_INDICATORS = {
    "langchain": ("langchain", "LangChain"),
    "llamaindex": ("llama_index", "LlamaIndex"),
    "haystack": ("haystack", "Haystack"),
    "transformers": ("transformers", "HuggingFace Transformers"),
    "openai": ("openai", "OpenAI SDK"),
    "anthropic": ("anthropic", "Anthropic SDK"),
    "torch": ("torch", "PyTorch"),
    "tensorflow": ("tensorflow", "TensorFlow"),
    "keras": ("keras", "Keras"),
    "scikit-learn": ("sklearn", "scikit-learn"),
    "guardrails": ("guardrails", "Guardrails AI"),
    "semantic_kernel": ("semantic_kernel", "Semantic Kernel"),
}


def _scan_frameworks(path: Path) -> list[AIComponent]:
    """Scan for AI framework usage."""
    components = []
    found_frameworks: set[str] = set()

    for file_path in path.rglob("*.py"):
        if ".venv" in file_path.parts or "node_modules" in file_path.parts:
            continue

        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        for key, (indicator, name) in _FRAMEWORK_INDICATORS.items():
            if indicator in content and key not in found_frameworks:
                found_frameworks.add(key)
                components.append(
                    AIComponent(
                        name=name,
                        component_type="framework",
                        source="detected",
                        location=str(file_path.relative_to(path)),
                    )
                )

    return components


def _scan_api_keys(path: Path) -> list[AIComponent]:
    """Scan for API key references."""
    components = []
    import re

    key_patterns = {
        "openai": (r"sk-[a-zA-Z0-9]{20,}", "OpenAI"),
        "anthropic": (r"sk-ant-[a-zA-Z0-9]{20,}", "Anthropic"),
        "cohere": (r"co-[a-zA-Z0-9]{20,}", "Cohere"),
        "huggingface": (r"hf_[a-zA-Z0-9]{20,}", "HuggingFace"),
        "pinecone": (r"[a-zA-Z0-9]{20,}-[a-zA-Z0-9]{10}", "Pinecone"),
    }

    for file_path in path.rglob("*"):
        if file_path.is_file() and file_path.suffix in {
            ".py",
            ".env",
            ".yaml",
            ".yml",
            ".json",
            ".toml",
        }:
            if ".venv" in file_path.parts:
                continue

            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            for provider, (pattern, name) in key_patterns.items():
                if re.search(pattern, content):
                    components.append(
                        AIComponent(
                            name=f"{name} API Key",
                            component_type="api_key",
                            source=provider,
                            location=str(file_path.relative_to(path)),
                        )
                    )

    return components
