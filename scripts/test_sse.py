"""
scripts/test_sse.py — SSE endpoint + alert ingest test
=======================================================
Usage:
    python scripts/test_sse.py

What it does:
  1. Checks /api/v1/events/status (should return connected_clients count)
  2. Sends a test Wazuh-format alert to /api/v1/wazuh/webhook
  3. Prints the response (should include incident_id)
  4. Checks status again — if a dashboard is open the client count increases

Watch the browser DevTools Network tab for EventStream activity.
"""

import asyncio
import httpx

BASE = "http://localhost:8000"

SAMPLE_ALERT = {
    "timestamp": "2026-04-09T10:00:00Z",
    "rule": {
        "id": "5551",
        "level": 10,
        "description": "SSH brute force test",
        "groups": ["brute_force"],
        "mitre": {
            "id": ["T1110.001"],
            "tactic": ["Credential Access"],
        },
    },
    "data": {
        "srcip": "185.220.101.47",
        "dstip": "10.0.0.22",
        "dstport": "22",
        "protocol": "tcp",
    },
    "agent": {
        "name": "ubuntu-server",
        "id": "001",
        "ip": "10.0.0.22",
    },
}


async def main() -> None:
    async with httpx.AsyncClient(timeout=10.0) as client:
        # 1. Check SSE status before
        try:
            r = await client.get(f"{BASE}/api/v1/events/status")
            before = r.json()
            print(f"SSE status (before):  {before}")
        except Exception as e:
            print(f"Could not reach /api/v1/events/status: {e}")
            return

        # 2. Ingest a test alert
        print("\nSending test alert …")
        try:
            r = await client.post(f"{BASE}/api/v1/wazuh/webhook", json=SAMPLE_ALERT)
            print(f"Ingest status:  {r.status_code}")
            print(f"Response body:  {r.json()}")
        except Exception as e:
            print(f"Ingest failed: {e}")

        # 3. Check SSE status after
        try:
            r = await client.get(f"{BASE}/api/v1/events/status")
            after = r.json()
            print(f"\nSSE status (after):   {after}")
        except Exception as e:
            print(f"Status check failed: {e}")

    print(
        "\nIf the dashboard is open, you should see a toast notification "
        "for the new incident in the browser."
    )


if __name__ == "__main__":
    asyncio.run(main())
