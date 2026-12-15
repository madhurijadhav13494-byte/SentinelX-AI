import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class TestDockerInfrastructureSetup(unittest.TestCase):
    def test_docker_compose_validates_with_compose_cli(self) -> None:
        result = subprocess.run(
            ["docker", "compose", "-f", str(ROOT / "docker-compose.yml"), "config", "--quiet"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            result.returncode,
            0,
            f"docker compose config failed: {result.stderr}",
        )

    def test_docker_compose_contains_all_required_services(self) -> None:
        compose_text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        required_services = [
            "frontend:",
            "backend:",
            "postgresql:",
            "redis:",
            "opensearch:",
            "kafka:",
            "background-worker:",
            "scheduler:",
        ]
        for svc in required_services:
            self.assertIn(svc, compose_text, f"Missing service {svc} in docker-compose.yml")

        for token in ["volumes:", "networks:", "sentinelx_net", "healthcheck:", "restart: unless-stopped"]:
            self.assertIn(token, compose_text, f"Missing {token} in docker-compose.yml")

    def test_docker_compose_uses_dynamic_host_ports(self) -> None:
        compose_text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        expected_ports = [
            "${AIDLC_FRONTEND_PORT:-0}:3000",
            "${AIDLC_BACKEND_PORT:-0}:8000",
            "${AIDLC_POSTGRESQL_PORT:-0}:5432",
            "${AIDLC_REDIS_PORT:-0}:6379",
            "${AIDLC_OPENSEARCH_PORT:-0}:9200",
            "${AIDLC_KAFKA_PORT:-0}:9092",
        ]
        for mapping in expected_ports:
            self.assertIn(mapping, compose_text, f"Missing dynamic port mapping {mapping}")

    def test_dockerfiles_have_healthchecks(self) -> None:
        backend_df = (ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
        frontend_df = (ROOT / "frontend" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("HEALTHCHECK", backend_df)
        self.assertIn("EXPOSE 8000", backend_df)
        self.assertIn("HEALTHCHECK", frontend_df)
        self.assertIn("EXPOSE 3000", frontend_df)

    def test_env_example_contains_required_keys(self) -> None:
        env_text = (ROOT / ".env.example").read_text(encoding="utf-8")
        required_keys = [
            "POSTGRES_DB=",
            "POSTGRES_USER=",
            "POSTGRES_PASSWORD=",
            "DATABASE_URL=",
            "REDIS_PASSWORD=",
            "REDIS_URL=",
            "OPENSEARCH_URL=",
            "KAFKA_BOOTSTRAP_SERVERS=",
            "SECRET_KEY=",
            "CELERY_BROKER_URL=",
        ]
        for key in required_keys:
            self.assertIn(key, env_text, f"Missing {key} in .env.example")

    def test_smoke_script_exists_and_is_executable(self) -> None:
        smoke_path = ROOT / "scripts" / "smoke.sh"
        self.assertTrue(smoke_path.is_file(), "scripts/smoke.sh does not exist")
        self.assertTrue(os.access(smoke_path, os.X_OK), "scripts/smoke.sh must be executable")


if __name__ == "__main__":
    unittest.main()
