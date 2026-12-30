import time
import httpx

def check_service_url(url: str) -> dict:
    start = time.perf_counter()
    try:
        response = httpx.get(url, timeout=5.0, follow_redirects=True)
        latency_ms = int((time.perf_counter() - start) * 1000)
        return {
            "status_code": response.status_code,
            "response_time_ms": latency_ms,
            "is_up": 200 <= response.status_code < 400,
            "error_message": None,
        }
    except httpx.RequestError as exc:
        latency_ms = int((time.perf_counter() - start) * 1000)
        return {
            "status_code": None,
            "response_time_ms": latency_ms,
            "is_up": False,
            "error_message": str(exc),
        }

