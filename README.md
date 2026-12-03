# PQC Inventory Kit

Build an evidence-based cryptographic inventory from an asset register and exported public X.509 certificates. The Python CLI reads local files and writes a deterministic UTF-8 CSV that the [PQC Migration Planner](https://github.com/corzosoft/pqc-migration-planner) can consume. [Guide en français](README.fr.md) · [Guía en español](README.es.md).

## Try it

Use Python 3.10 or newer in a virtual environment. From a clone of this repository:

```sh
python -m pip install .
pqc-inventory examples/assets.csv --output output/inventory.csv
```

The [sample register](examples/assets.csv) contains three fictional services. For the partner gateway, the output identifies an RSA 2048 subject public key and an RSA/SHA-256 certificate signature. Its negotiated key exchange stays `unknown`. A separate staging service has an X25519 observation linked to a dated lab record. See the [complete expected inventory](examples/inventory.csv).

## Prepare your register

Use one row per asset and certificate observation. Save the file as UTF-8 CSV. Give separate stable IDs to observations that must remain distinct.

| Column | What to supply |
| --- | --- |
| `asset_id` | Required unique ID starting with a letter or digit. Letters, digits, dots, underscores and hyphens are accepted. |
| `service` | Required name of the business or technical service. |
| `environment`, `owner`, `vendor` | Operational context. Blank or `unknown` records missing information. |
| `certificate_file` | Optional relative path to one exported public PEM or DER certificate inside the register directory. Split bundles into separate public certificate files before importing. |
| `key_exchange` | Optional negotiated group or mechanism reported by the operator. |
| `key_exchange_evidence`, `observed_on` | Evidence reference and ISO date (`YYYY-MM-DD`) for that observation. Supply all three observation fields together. |

The output has `schema_version=1`, a SHA-256 certificate fingerprint, public-key description, issuer signature algorithm and OID, UTC expiry date and evidence gaps. The OID is retained for unfamiliar algorithms. The source register and its referenced certificates stay intact. Invalid input fails before replacing an existing report.

## Interpret the result

A public certificate contains a subject key and an issuer signature. The negotiated key exchange is a separate property of a connection. The tool only records it when a dated reference is supplied. The inventory describes provided evidence; it does not validate trust chains, verify external references or certify a deployment as quantum-safe. Keep private keys and sensitive business registers outside public repositories. When importing free-form CSV fields into a spreadsheet, select text columns.

For planning, pass the resulting file as the planner’s `--inventory` input. Reuse its `asset_id` values in your business context CSV.

## Development and references

Run `python -m unittest discover -s tests -v` after installation. The MIT license covers the code and fictional examples.

- [CISA, NSA and NIST guidance on quantum readiness and inventories](https://www.nccoe.nist.gov/sites/default/files/2023-08/quantum-readiness-fact-sheet.pdf)
- [IETF TLS 1.3, key exchange and authentication](https://www.rfc-editor.org/rfc/rfc8446.html)
- [Public X.509 certificate API used by the importer](https://cryptography.io/en/latest/x509/reference/)
