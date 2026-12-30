import hashlib
import hmac
import json
import unittest
from datetime import timedelta

from app import Actor, LoanCRMWhatsAppService, utc_now


def sign(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


class TestLoanCRMWhatsAppService(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = "meta_test_secret_99"
        self.svc = LoanCRMWhatsAppService(db_path=":memory:", verify_token="tok_verify", app_secret=self.secret)
        self.svc.register_waba_number("waba_personal_01", "+91 80412 01100", "Personal Loan")
        self.svc.register_waba_number("waba_msme_02", "+91 80412 02200", "MSME Business Loan")
        self.tl = Actor("tl_priya", "Priya Nair", "team_leader")
        self.exec_a = Actor("exec_arjun", "Arjun Mehta", "sales_executive")
        self.exec_b = Actor("exec_kavya", "Kavya Rao", "sales_executive")

    def _inbound_payload(self, wamid: str, wa_id: str, name: str, text: str, phone_id: str = "waba_personal_01") -> bytes:
        return json.dumps({
            "entry": [{
                "changes": [{
                    "value": {
                        "metadata": {"phone_number_id": phone_id},
                        "contacts": [{"wa_id": wa_id, "profile": {"name": name}}],
                        "messages": [{"id": wamid, "from": wa_id, "type": "text", "text": {"body": text}}],
                    }
                }]
            }]
        }).encode("utf-8")

    def test_webhook_challenge_and_hmac_guard(self) -> None:
        self.assertEqual(self.svc.verify_webhook_challenge("subscribe", "tok_verify", "chal_123"), "chal_123")
        self.assertIsNone(self.svc.verify_webhook_challenge("subscribe", "wrong", "chal_123"))
        body = self._inbound_payload("wamid.1", "919876543210", "Rohan", "Need 5L loan")
        with self.assertRaises(PermissionError):
            self.svc.handle_webhook_event(body, "sha256=bad")

    def test_idempotent_ingestion_and_multi_number_routing(self) -> None:
        body = self._inbound_payload("wamid.dup1", "919876500001", "Sneha Iyer", "Looking for MSME working capital 15L", "waba_msme_02")
        sig = sign(body, self.secret)
        r1 = self.svc.handle_webhook_event(body, sig)
        r2 = self.svc.handle_webhook_event(body, sig)
        self.assertEqual(r1["processed_messages"], 1)
        self.assertEqual(r2["processed_messages"], 0)
        self.assertEqual(r2["duplicates_ignored"], 1)
        lead = self.svc.conn.execute("SELECT * FROM leads WHERE customer_phone='919876500001'").fetchone()
        self.assertEqual(lead["loan_product"], "MSME Business Loan")

    def test_manual_tl_assignment_rbac_and_24h_window(self) -> None:
        body = self._inbound_payload("wamid.lead2", "919876500002", "Vikram Shah", "Personal loan 8L salaried")
        self.svc.handle_webhook_event(body, sign(body, self.secret))
        lead_id = self.svc.conn.execute("SELECT lead_id FROM leads WHERE customer_phone='919876500002'").fetchone()["lead_id"]

        # Sales exec cannot assign leads
        with self.assertRaises(PermissionError):
            self.svc.assign_lead(self.exec_a, lead_id, self.exec_a.user_id)

        # Team leader assigns lead to Arjun
        res = self.svc.assign_lead(self.tl, lead_id, self.exec_a.user_id, note="High-intent Bengaluru salaried lead")
        self.assertEqual(res["assigned_exec_id"], "exec_arjun")

        # Unassigned exec (Kavya) cannot message Arjun's lead
        with self.assertRaises(PermissionError):
            self.svc.send_crm_message(self.exec_b, lead_id, "Hi from wrong rep")

        # Arjun can send free-form inside 24h window
        out1 = self.svc.send_crm_message(self.exec_a, lead_id, "Hi Vikram, sharing your pre-qualification checklist.")
        self.assertEqual(out1["msg_type"], "text")

        # After 25h, free-form is blocked; approved Meta template succeeds
        future = utc_now() + timedelta(hours=25)
        with self.assertRaises(ValueError):
            self.svc.send_crm_message(self.exec_a, lead_id, "Following up", now=future)
        out2 = self.svc.send_crm_message(self.exec_a, lead_id, "KYC reminder", template_name="loan_kyc_followup_v2", now=future)
        self.assertEqual(out2["msg_type"], "template")
        self.assertEqual(len(self.svc.get_lead_timeline(lead_id)), 3)

    def test_delivery_status_webhook_sync(self) -> None:
        body = self._inbound_payload("wamid.lead3", "919876500003", "Meera Nair", "Home loan balance transfer")
        self.svc.handle_webhook_event(body, sign(body, self.secret))
        lead_id = self.svc.conn.execute("SELECT lead_id FROM leads WHERE customer_phone='919876500003'").fetchone()["lead_id"]
        self.svc.assign_lead(self.tl, lead_id, self.exec_a.user_id)
        out = self.svc.send_crm_message(self.exec_a, lead_id, "Please share last 3 salary slips.")
        status_body = json.dumps({
            "entry": [{"changes": [{"value": {"statuses": [{"id": out["wamid"], "status": "read"}]}}]}]
        }).encode()
        res = self.svc.handle_webhook_event(status_body, sign(status_body, self.secret))
        self.assertEqual(res["statuses_updated"], 1)
        timeline = self.svc.get_lead_timeline(lead_id)
        self.assertEqual(timeline[-1]["delivery_status"], "read")


if __name__ == "__main__":
    unittest.main()
