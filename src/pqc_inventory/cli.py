"""Build a local, evidence-based inventory from a CSV and public X.509 certificates."""

import argparse
import csv
import os
import re
import sys
import tempfile
from datetime import date
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa


UNKNOWN = "unknown"
INPUT = ("asset_id", "service", "environment", "owner", "vendor", "certificate_file",
         "key_exchange", "key_exchange_evidence", "observed_on")
CERT_FIELDS = ("certificate_file", "certificate_sha256", "certificate_public_key",
               "certificate_signature", "certificate_signature_oid", "certificate_expires_on")
OUTPUT = ("schema_version", *INPUT[:5], *CERT_FIELDS, *INPUT[6:], "inventory_gaps")
SIGNATURES = {
    "1.2.840.113549.1.1.5": "RSA PKCS#1 v1.5 with SHA-1",
    "1.2.840.113549.1.1.11": "RSA PKCS#1 v1.5 with SHA-256",
    "1.2.840.113549.1.1.12": "RSA PKCS#1 v1.5 with SHA-384",
    "1.2.840.113549.1.1.13": "RSA PKCS#1 v1.5 with SHA-512",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.3.2": "ECDSA with SHA-256",
    "1.2.840.10045.4.3.3": "ECDSA with SHA-384",
    "1.2.840.10045.4.3.4": "ECDSA with SHA-512",
    "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
}


def certificate_fields(path):
    """Extract public metadata. A signature OID describes the issuer's signature."""
    raw = path.read_bytes()
    if b"-----BEGIN" in raw:
        if (raw.count(b"-----BEGIN") != 1 or
                not raw.strip().startswith(b"-----BEGIN CERTIFICATE-----") or
                not raw.strip().endswith(b"-----END CERTIFICATE-----")):
            raise ValueError("supply one public PEM certificate per file")
        cert = x509.load_pem_x509_certificate(raw)
    else:
        cert = x509.load_der_x509_certificate(raw)
    oid = cert.signature_algorithm_oid.dotted_string
    label = "OID " + cert.public_key_algorithm_oid.dotted_string
    try:
        public = cert.public_key()
    except UnsupportedAlgorithm:
        public = None
    if isinstance(public, rsa.RSAPublicKey):
        label = f"RSA {public.key_size}"
    elif isinstance(public, ec.EllipticCurvePublicKey):
        label = f"EC {public.curve.name}"
    return {
        "certificate_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "certificate_public_key": label,
        "certificate_signature": SIGNATURES.get(oid, "OID " + oid),
        "certificate_signature_oid": oid,
        "certificate_expires_on": cert.not_valid_after_utc.date().isoformat(),
    }


def known(value):
    return bool(value and value.lower() != UNKNOWN)


def build_inventory(source, output):
    source = source.resolve()
    output = output.resolve()
    if source == output:
        raise ValueError("output must differ from the input CSV")
    records = []
    ids = set()
    with source.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        columns = reader.fieldnames or []
        if (len(columns) != len(set(columns)) or not {"asset_id", "service"} <= set(columns)
                or set(columns) - set(INPUT)):
            raise ValueError("invalid CSV header; expected fields: " + ", ".join(INPUT))
        for raw in reader:
            try:
                if None in raw or None in raw.values():
                    raise ValueError("row length differs from the header")
                row = {key: (raw.get(key, "").strip() or UNKNOWN) for key in INPUT}
                asset = row["asset_id"]
                if not known(asset) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", asset):
                    raise ValueError("asset_id must be an identifier such as partner-gateway")
                if asset in ids or not known(row["service"]):
                    raise ValueError("asset_id must be unique and service must be present")
                ids.add(asset)
                observation = [known(row[k]) for k in INPUT[6:]]
                if any(observation):
                    if not all(observation):
                        raise ValueError("observed key_exchange requires evidence and observed_on")
                    date.fromisoformat(row["observed_on"])
                    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", row["observed_on"]):
                        raise ValueError("observed_on must use YYYY-MM-DD")
                record = {**dict.fromkeys(CERT_FIELDS, UNKNOWN), **row, "schema_version": "1"}
                if known(row["certificate_file"]):
                    relative = Path(row["certificate_file"])
                    certfile = (source.parent / relative).resolve()
                    if relative.is_absolute() or not certfile.is_relative_to(source.parent) or certfile == output:
                        raise ValueError("certificate must be an input file inside the CSV directory")
                    record.update(certificate_fields(certfile))
                gaps = [k for k in ("owner", "vendor", "certificate_file", "key_exchange")
                        if not known(row[k])]
                record["inventory_gaps"] = "; ".join(gaps) or "none"
                records.append(record)
            except (ValueError, OSError, UnsupportedAlgorithm) as exc:
                raise ValueError(f"{source.name}, line {reader.line_num}: {exc}") from exc
    if not records:
        raise ValueError("inventory must contain at least one asset")
    output.parent.mkdir(parents=True, exist_ok=True)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="", dir=output.parent,
                                         delete=False) as stream:
            temp_path = Path(stream.name)
            writer = csv.DictWriter(stream, fieldnames=OUTPUT, lineterminator="\n")
            writer.writeheader()
            writer.writerows(sorted(records, key=lambda item: item["asset_id"]))
        os.replace(temp_path, output)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
    return len(records)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assets", type=Path, help="asset CSV with local certificate references")
    parser.add_argument("--output", required=True, type=Path, help="destination inventory CSV")
    args = parser.parse_args(argv)
    try:
        total = build_inventory(args.assets, args.output)
    except (ValueError, OSError, csv.Error) as exc:
        parser.exit(2, f"pqc-inventory: {exc}\n")
    print(f"Wrote {total} assets to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
