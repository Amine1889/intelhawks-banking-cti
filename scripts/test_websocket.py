"""
scripts/test_websocket.py — Manual WebSocket connectivity test
===============================================================
Usage:
    pip install websockets
    python scripts/test_websocket.py
"""

import asyncio
import websockets


async def test() -> None:
    uri = "ws://localhost:8000/ws"
    print(f"Connecting to {uri} ...")
    try:
        # headers must be a list of tuples in websockets v11+
        async with websockets.connect(uri, extra_headers=[("Origin", "http://localhost")]) as ws:
            print("WebSocket connected successfully")
            await asyncio.sleep(2)
            print("Connection held for 2s — OK")
        print("Disconnected cleanly")
    except ConnectionRefusedError:
        print("FAILED: Connection refused — is the backend running on port 8000?")
    except Exception as e:
        print(f"FAILED: {e}")


if __name__ == "__main__":
    asyncio.run(test())