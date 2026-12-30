# LoanFlow — WhatsApp Business Cloud API × Loan CRM Integration (Python)

Live Interactive Console: https://ccfuture-lhy.github.io/whatsapp-loan-crm-demo/

## What This Includes
1. **Interactive Loan CRM × WhatsApp Console (`docs/index.html`)** — Test multi-number WABA routing, inbound Meta webhook simulation, Team Leader manual lead assignment (RBAC for 100–200 sales executives/TLs/admins), 24-hour customer-care window template guard, follow-up scheduling, and unified CRM interaction history.
2. **Production Python Service Core (`backend/app.py`)** — Clean framework-agnostic Python service ready to mount into FastAPI/Flask/Django:
   - Meta Webhook challenge verification (`hub.verify_token`)
   - Constant-time `X-Hub-Signature-256` HMAC verification
   - `wamid` idempotency guard against duplicate webhook deliveries
   - Multi-WABA `phone_number_id` routing across loan product desks
   - Strict RBAC for manual Team Leader lead assignment + immutable `assignment_audit` table
   - Meta 24-hour customer-care window enforcement (automatically requires approved templates past 24h)
   - Delivery receipt sync (`sent` -> `delivered` -> `read`)
3. **Automated Unit Tests (`backend/test_app.py`)** — Run `python -m unittest discover -s backend -v` (4/4 tests passing).
