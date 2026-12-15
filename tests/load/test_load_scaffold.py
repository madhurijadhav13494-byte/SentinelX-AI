from concurrent.futures import ThreadPoolExecutor
import time

from fastapi.testclient import TestClient


def test_concurrent_api_status_burst(api_client: TestClient) -> None:
    """Verify baseline API endpoints sustain concurrent requests cleanly."""
    request_count = 20
    start = time.perf_counter()

    def _hit(_: int) -> int:
        return api_client.get("/api/v1/status").status_code

    with ThreadPoolExecutor(max_workers=5) as pool:
        statuses = list(pool.map(_hit, range(request_count)))

    elapsed = time.perf_counter() - start
    assert all(code == 200 for code in statuses)
    assert elapsed < 5.0
