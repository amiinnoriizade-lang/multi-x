import asyncio
import json
import tempfile
import unittest
from pathlib import Path

import httpx
import gateway
import sales_engine


class ZarinPalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "gateway.sqlite")
        sales_engine.init_schema(self.db)
        customer = sales_engine.upsert_customer(self.db, "445566", "payer", "Payer")
        plan = sales_engine.create_plan(self.db, "Gateway plan", 30, None, 250000, "IRR")
        self.order = sales_engine.create_order(self.db, customer["id"], plan["id"], "gateway")

    def tearDown(self):
        self.tmp.cleanup()

    def test_request_and_verify_are_server_side_and_idempotent(self):
        seen = []
        def handler(request):
            body = json.loads(request.content)
            seen.append((request.url.path, body))
            if request.url.path.endswith("request.json"):
                return httpx.Response(200, json={"data": {"code": 100, "authority": "A-test-123"}, "errors": []})
            return httpx.Response(200, json={"data": {"code": 100, "ref_id": 987654}, "errors": []})
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        async def run():
            started = await gateway.start_zarinpal(self.db, self.order["id"], "merchant-id",
                "https://panel.example/payment/zarinpal/callback", client=client)
            verified = await gateway.verify_zarinpal(self.db, started["authority"], "merchant-id", client=client)
            repeated = await gateway.verify_zarinpal(self.db, started["authority"], "merchant-id", client=client)
            return started, verified, repeated
        try:
            started, verified, repeated = asyncio.run(run())
        finally:
            asyncio.run(client.aclose())
        self.assertIn("StartPay/A-test-123", started["payment_url"])
        self.assertEqual(verified["gateway_ref"], "987654")
        self.assertTrue(repeated["already_processed"])
        self.assertEqual(seen[0][1]["amount"], 250000)

    def test_verified_callback_during_fulfillment_is_idempotent(self):
        sales_engine.save_gateway_authority(self.db, self.order["id"], "A-processing")
        sales_engine.mark_gateway_paid(self.db, self.order["id"], "zarinpal", "A-processing", True, "ref-1")
        with sales_engine.connect(self.db) as conn:
            conn.execute("UPDATE orders SET status='fulfilling' WHERE id=?", (self.order["id"],))
        result = asyncio.run(gateway.verify_zarinpal(self.db, "A-processing", "merchant-id"))
        self.assertTrue(result["verified"])
        self.assertTrue(result["already_processed"])
        self.assertEqual(result["gateway_ref"], "ref-1")

    def test_non_success_gateway_verification_never_marks_paid(self):
        def handler(request):
            if request.url.path.endswith("request.json"):
                return httpx.Response(200, json={"data": {"code": 100, "authority": "A-test-123"}, "errors": []})
            return httpx.Response(200, json={"data": {"code": -9}, "errors": {"code": -9}})
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        async def run():
            await gateway.start_zarinpal(self.db, self.order["id"], "merchant-id",
                "https://panel.example/callback", client=client)
            with self.assertRaises(gateway.GatewayError):
                await gateway.verify_zarinpal(self.db, "A-test-123", "merchant-id", client=client)
        try:
            asyncio.run(run())
        finally:
            asyncio.run(client.aclose())
        self.assertEqual(sales_engine.get_order(self.db, self.order["id"])["status"], "pending")


if __name__ == "__main__":
    unittest.main()
