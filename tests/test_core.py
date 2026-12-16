import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("HALT_AUDIT_LOG", os.path.join(tempfile.mkdtemp(), "audit.jsonl"))

from collectors.lookalike import generate, split_domain  # noqa: E402
from core.audit import AuditLog  # noqa: E402
from core.models import RawFinding  # noqa: E402
from core.privacy import k_anon_split, mask_email, redact  # noqa: E402
from triage.agent import TriageAgent  # noqa: E402
from triage.matcher import is_botswana_relevant, is_critical, match_text  # noqa: E402


class Privacy(unittest.TestCase):
    def test_redact_never_keeps_password(self):
        out = redact("leak: neo@demobank.co.bw:Sup3rSecret!")
        self.assertNotIn("Sup3rSecret", out)
        self.assertNotIn("neo@", out)
        self.assertIn("n***@demobank.co.bw", out)

    def test_k_anon(self):
        p, s = k_anon_split("  Test@Example.com ")
        self.assertEqual(len(p), 5)
        self.assertEqual(len(s), 35)
        self.assertEqual((p, s), k_anon_split("test@example.com"))

    def test_mask(self):
        self.assertEqual(mask_email("Kagiso@Bank.co.bw"), "k***@bank.co.bw")


class Matcher(unittest.TestCase):
    def test_bw_domain_and_phone(self):
        ms = match_text("dump of shop.co.bw users, call +267 71 234 567")
        rules = {m.rule for m in ms}
        self.assertIn("domain.bw", rules)
        self.assertIn("phone.bw", rules)

    def test_generic_zone_ignored(self):
        self.assertFalse(any(m.rule == "domain.bw" for m in match_text("all of co.bw")))

    def test_ambiguous_terms_need_context(self):
        self.assertFalse(is_botswana_relevant(match_text("BTC price is up, BSE news")))
        self.assertTrue(is_botswana_relevant(match_text("Mascom and BTC Botswana leak")))

    def test_critical_infra(self):
        self.assertTrue(is_critical(match_text("access to Air Botswana booking system")))
        self.assertTrue(is_critical(match_text("creds for portal.gov.bw")))
        self.assertFalse(is_critical(match_text("shop.co.bw combos")))

    def test_omang_needs_context(self):
        self.assertFalse(any(m.category == "national_id" for m in match_text("order 123419876 shipped")))
        self.assertTrue(any(m.category == "national_id" for m in match_text("Omang: 123419876, Botswana")))

    def test_client_domain(self):
        ms = match_text("combos for staff@demobank.co.bw", ["demobank.co.bw"])
        self.assertIn("client.domain", {m.rule for m in ms})


class Lookalike(unittest.TestCase):
    def test_split(self):
        self.assertEqual(split_domain("demobank.co.bw"), ("demobank", "co.bw"))
        self.assertEqual(split_domain("mail.btc.bw"), ("btc", "bw"))

    def test_generate(self):
        doms = {c.domain for c in generate("demobank.co.bw")}
        for expected in ("dem0bank.co.bw", "demobank.com", "demobank.org.bw", "demobank-login.co.bw",
                         "demobank-co-bw.com", "demobnak.co.bw"):
            self.assertIn(expected, doms)
        self.assertNotIn("demobank.co.bw", doms)


class Triage(unittest.TestCase):
    def test_end_to_end(self):
        audit = AuditLog(os.path.join(tempfile.mkdtemp(), "a.jsonl"))
        agent = TriageAgent(["demobank.co.bw"], audit)
        f = RawFinding("forum", "test", redact("Selling VPN access demobank.co.bw, 5,000 users, 2000 USD tg @seller_x"))
        r = agent.triage(f)
        self.assertIn(r.severity, ("high", "critical"))
        self.assertTrue(r.needs_analyst)
        self.assertEqual(r.entities["record_count"], 5000)
        self.assertEqual(r.entities["seller"], "@seller_x")
        self.assertIsNotNone(agent.triage(RawFinding("forum", "test", f.text)).duplicate_of)
        self.assertIsNone(agent.triage(RawFinding("forum", "t", "nice weather in Paris")))
        ok, n = audit.verify()
        self.assertTrue(ok)
        self.assertEqual(n, 3)

    def test_audit_tamper_detected(self):
        path = os.path.join(tempfile.mkdtemp(), "a.jsonl")
        a = AuditLog(path)
        a.write("x", "one")
        a.write("x", "two")
        lines = Path(path).read_text().splitlines()
        Path(path).write_text(lines[0].replace('"one"', '"ONE"') + "\n" + lines[1] + "\n")
        self.assertFalse(a.verify()[0])


if __name__ == "__main__":
    unittest.main()
