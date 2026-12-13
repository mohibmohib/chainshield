import json
from abc import ABC, abstractmethod
from typing import Any

import httpx
from pydantic import ValidationError

from app.ai.prompt_builder import SYSTEM_PROMPT, build_user_prompt
from app.ai.schemas import AIExplanationOutput
from app.core.config import get_settings


class AIProviderError(RuntimeError):
    """Raised when an AI provider fails, times out, or returns invalid output."""


class AIProvider(ABC):
    """Provider-agnostic interface for advisory vulnerability explanations."""

    provider_name: str
    model_name: str

    @abstractmethod
    def explain(self, context: dict[str, Any]) -> AIExplanationOutput:
        """Generate and schema-validate an explanation for a finding context."""


class MockAIProvider(AIProvider):
    """Deterministic advisory provider for local development and testing."""

    provider_name = "mock"
    model_name = "chainshield-advisory-mock-v1"

    def explain(self, context: dict[str, Any]) -> AIExplanationOutput:
        title = str(context.get("title", "Security Observation"))
        detector = str(context.get("detector_id", "unknown"))
        tool = str(context.get("tool_name", "analyzer"))
        severity = str(context.get("severity", "Informational"))
        line_info = context.get("start_line")
        loc = f" around line {line_info}" if line_info else ""

        return AIExplanationOutput(
            explanation=(
                f"The {tool} detector '{detector}' flagged '{title}' ({severity} severity){loc}. "
                "This advisory summary explains the reported pattern based on static context; "
                "it does not independently confirm exploitability."
            ),
            potential_impact=(
                f"If reachable in production, a {severity.lower()}-severity {title.lower()} "
                "issue could weaken access controls, contract invariants, or asset safety."
            ),
            preconditions=(
                "Impact depends on function visibility, caller privileges, state invariants, "
                "and surrounding checks not fully visible in the isolated snippet."
            ),
            suggested_remediation=(
                "Review the flagged logic, apply least-privilege checks (e.g., msg.sender / "
                "AccessControl), follow Checks-Effects-Interactions, and pin compiler versions."
            ),
            illustrative_fix=(
                "// Advisory example only — review and test before applying:\n"
                "// require(msg.sender == owner, \"Unauthorized\");"
            ),
            validation_steps=(
                "Write unit and negative-path Foundry/Hardhat tests covering unauthorized callers, "
                "boundary values, and reentrancy scenarios, then re-run Slither and custom rules."
            ),
            limitations=(
                "Generated from a bounded code snippet without full project inheritance, "
                "deployment state, or off-chain assumptions. Manual security review is required."
            ),
        )


class OpenAICompatibleAIProvider(AIProvider):
    """OpenAI-compatible chat completions adapter with timeout and strict JSON validation."""

    provider_name = "openai"

    def __init__(self, *, api_key: str, model: str, timeout_seconds: int = 30) -> None:
        if not api_key:
            raise AIProviderError("AI_API_KEY is required when AI_PROVIDER=openai.")
        self.api_key = api_key
        self.model_name = model or "gpt-4o-mini"
        self.timeout_seconds = timeout_seconds

    def explain(self, context: dict[str, Any]) -> AIExplanationOutput:
        user_prompt = build_user_prompt(context)
        payload = {
            "model": self.model_name,
            "response_format": {"type": "json_object"},
            "temperature": 0.1,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
        }
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

        try:
            with httpx.Client(timeout=self.timeout_seconds) as client:
                resp = client.post(
                    "https://api.openai.com/v1/chat/completions",
                    json=payload,
                    headers=headers,
                )
                resp.raise_for_status()
                body = resp.json()
                raw_content = body["choices"][0]["message"]["content"]
        except (httpx.HTTPError, KeyError, IndexError, TypeError, ValueError) as exc:
            raise AIProviderError(f"AI provider request failed: {exc}") from exc

        return validate_ai_json_response(raw_content)


def validate_ai_json_response(raw_content: str) -> AIExplanationOutput:
    """Parse and strictly validate AI provider JSON output."""
    try:
        parsed = json.loads(raw_content)
        return AIExplanationOutput.model_validate(parsed)
    except (json.JSONDecodeError, ValidationError, TypeError) as exc:
        raise AIProviderError(f"AI output failed schema validation: {exc}") from exc


def get_ai_provider() -> AIProvider:
    """Instantiate the configured AI provider adapter."""
    settings = get_settings()
    provider_key = settings.AI_PROVIDER.strip().lower()
    if provider_key == "mock":
        return MockAIProvider()
    if provider_key == "openai":
        return OpenAICompatibleAIProvider(
            api_key=settings.AI_API_KEY,
            model=settings.AI_MODEL,
            timeout_seconds=settings.AI_TIMEOUT_SECONDS,
        )
    raise AIProviderError(f"Unsupported AI_PROVIDER: {settings.AI_PROVIDER}")
