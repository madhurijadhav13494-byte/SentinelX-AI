from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.ai.orchestrator import LLMProviderConfig, LangChainSecurityLLMProvider, create_llm_provider
from app.ai.rag import EMBEDDING_DIM, get_embedding_model
from app.incidents.evidence import _evidence_root_dir
from app.main import app


def test_status_reports_approved_fullstack_technologies() -> None:
    client = TestClient(app)
    resp = client.get("/api/v1/status")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ready"
    stack = data["stack"]
    flattened = {item for group in stack.values() for item in group}
    for required in (
        "React",
        "TypeScript",
        "Tailwind CSS",
        "Recharts",
        "WebSockets",
        "Python",
        "FastAPI",
        "Pydantic",
        "SQLAlchemy",
        "PostgreSQL",
        "pgvector",
        "Redis",
        "OpenSearch",
        "Object Storage",
        "Apache Kafka",
        "Celery",
        "LangChain",
        "RAG",
        "Scikit-learn",
        "XGBoost",
        "Embedding Models",
    ):
        assert required in flattened


def test_langchain_provider_and_sklearn_embedding_model() -> None:
    provider = create_llm_provider(LLMProviderConfig(provider="openai", model_name="gpt-4o-mini"))
    assert isinstance(provider, LangChainSecurityLLMProvider)
    result = provider.generate(
        system_prompt="SOC analyst",
        user_prompt="Summarize alert",
        context_data={"findings": ["Brute force detected"]},
    )
    assert "Brute force detected" in result.text

    model = get_embedding_model("sklearn")
    assert model is not None
    vec = model.embed("suspicious lateral movement brute force")
    assert len(vec) == EMBEDDING_DIM
    assert any(v != 0.0 for v in vec)


def test_evidence_root_dir_honors_evidence_storage_dir_env(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.delenv("SENTINELX_EVIDENCE_DIR", raising=False)
    monkeypatch.setenv("EVIDENCE_STORAGE_DIR", str(tmp_path / "evidence_vol"))
    resolved = _evidence_root_dir()
    assert resolved == (tmp_path / "evidence_vol").resolve()
    assert resolved.is_dir()
