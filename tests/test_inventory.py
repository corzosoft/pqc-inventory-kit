import csv
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from pqc_inventory.cli import build_inventory

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class InventoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.output = self.root / "inventory.csv"

    def test_cli_and_golden_output(self):
        subprocess.run([sys.executable, "-m", "pqc_inventory.cli", str(EXAMPLES / "assets.csv"),
                        "--output", str(self.output)], check=True, capture_output=True)
        self.assertEqual(self.output.read_bytes(), (EXAMPLES / "inventory.csv").read_bytes())
        with self.output.open(newline="") as stream:
            rows = {r["asset_id"]: r for r in csv.DictReader(stream)}
        self.assertEqual(rows["partner-gateway"]["key_exchange"], "unknown")
        self.assertEqual(rows["partner-gateway"]["certificate_public_key"], "RSA 2048")
        self.assertEqual(rows["staff-access"]["key_exchange_evidence"], "lab-record-017")

    def test_der_and_bom(self):
        cert = x509.load_pem_x509_certificate((EXAMPLES / "certs/gateway.pem").read_bytes())
        (self.root / "cert.der").write_bytes(cert.public_bytes(Encoding.DER))
        src = self.root / "input.csv"
        src.write_text("asset_id,service,certificate_file\nb,Gateway,cert.der\n", encoding="utf-8-sig")
        self.assertEqual(build_inventory(src, self.output), 1)

    def test_invalid_input_preserves_previous_output(self):
        self.output.write_text("previous")
        src = self.root / "input.csv"
        (self.root / "bad.pem").write_text("-----BEGIN PRIVATE KEY-----\nsynthetic fixture\n")
        for sample in [
            "asset_id,service\na,Test\na,Other\n",
            "asset_id,service,key_exchange\na,Test,X25519\n",
            "asset_id,service,certificate_file\na,Test,../outside.pem\n",
            "asset_id,service,certificate_file\na,Test,bad.pem\n",
            "asset_id,service,key_exchange,key_exchange_evidence,observed_on\na,Test,X25519,ref,2026-02-30\n",
            "asset_id,service\n",
        ]:
            with self.subTest(sample=sample):
                src.write_text(sample)
                with self.assertRaises(ValueError):
                    build_inventory(src, self.output)
                self.assertEqual(self.output.read_text(), "previous")
