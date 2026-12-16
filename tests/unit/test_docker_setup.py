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

    def test_docker_compose_has_migrations_volumes_dependencies_and_no_k8s(self) -> None:
        compose_text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertNotIn("$2", compose_text, "docker-compose.yml contains malformed $2 placeholder")
        self.assertIn("alembic upgrade head", compose_text, "Missing database migration command")
        self.assertIn("condition: service_healthy", compose_text, "Missing service_healthy dependency condition")
        for vol in ["postgres_data:", "redis_data:", "opensearch_data:", "kafka_data:", "evidence_data:"]:
            self.assertIn(vol, compose_text, f"Missing persistent volume {vol}")

        # Ensure Kubernetes, Helm, and Terraform are excluded at this stage
        for forbidden_dir in ["k8s", "kubernetes", "helm", "terraform", "charts"]:
            self.assertFalse((ROOT / forbidden_dir).exists(), f"Unexpected orchestration dir: {forbidden_dir}")

    def test_backup_restore_and_rollback_scripts_work_in_dry_run(self) -> None:
        import tempfile

        for name in ["backup.sh", "restore.sh", "rollback.sh"]:
            script_path = ROOT / "scripts" / name
            self.assertTrue(script_path.is_file(), f"scripts/{name} does not exist")
            self.assertTrue(os.access(script_path, os.X_OK), f"scripts/{name} must be executable")
            syntax = subprocess.run(["bash", "-n", str(script_path)], capture_output=True, text=True, check=False)
            self.assertEqual(syntax.returncode, 0, f"bash -n failed for {name}: {syntax.stderr}")

        with tempfile.TemporaryDirectory() as tmpdir:
            backup_res = subprocess.run(
                [str(ROOT / "scripts" / "backup.sh"), "--dry-run", "--output-dir", tmpdir],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(backup_res.returncode, 0, backup_res.stderr)
            self.assertTrue((Path(tmpdir) / "manifest.json").is_file())
            self.assertTrue((Path(tmpdir) / "SHA256SUMS").is_file())

            restore_res = subprocess.run(
                [str(ROOT / "scripts" / "restore.sh"), "--dry-run", "--input-dir", tmpdir],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(restore_res.returncode, 0, restore_res.stderr)

        rollback_res = subprocess.run(
            [str(ROOT / "scripts" / "rollback.sh"), "--dry-run", "--tag", "rollback-prev"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(rollback_res.returncode, 0, rollback_res.stderr)


if __name__ == "__main__":
    unittest.main()
