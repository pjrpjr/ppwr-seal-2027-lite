# `ppwr-seal-2027-lite` — EU PPWR (EU) 2025/40 PFAS, Anti-Drift BOM & Art. 39 EU DoC Gate

[![CI](https://github.com/pjrpjr/ppwr-seal-2027-lite/actions/workflows/ci.yml/badge.svg)](https://github.com/pjrpjr/ppwr-seal-2027-lite/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B%20stdlib%20only-brightgreen.svg)](#3-second-quickstart)
[![Live Browser Demo](https://img.shields.io/badge/Demo-Interactive%20PPWR%20Auditor-38bdf8.svg)](https://pjrpjr.github.io/ppwr-seal-2027-lite/)

> **Stop "test clean Lot A, ship fluorinated Lot B" packaging fraud ahead of 2027-02-12 EU PPWR Art. 68 member-state fines — verify Art. 5 food-contact PFAS/heavy metals, compare Tested-vs-Shipped BOM SDS Merkle roots, check Art. 24 3D void space (`<=50%`), and export a validated Annex VIII EU Declaration of Conformity completely offline.**
> Single-file Python 3 stdlib CLI · Zero `pip` dependencies · Fail-closed exit code `2` · 100% client-side dark-mode browser auditor (`docs/index.html`).

> **Live Interactive Browser Demo**: https://pjrpjr.github.io/ppwr-seal-2027-lite/

---

## Why 2027-02-12 (Art. 68 Fines) & 2028-02-12 (Art. 24 Void Space) Are Hard EU Cliffs

1. **2026-08-12 (Already Active, Zero Sell-Through Buffer)**: **Regulation (EU) 2025/40 Article 5** enforces the strictest food-contact packaging chemical caps in the EU — **single targeted non-polymeric PFAS `<= 25 ppb`**, **sum of targeted non-polymeric PFAS `<= 250 ppb`**, **total fluorine / total PFAS (including polymeric) `< 50 ppm (mg/kg)`**, and **heavy metals (`Pb+Cd+Hg+Cr6+`) `<= 100 mg/kg`** — backed by **Art. 38–39 / Annex VIII EU DoC** (5-year single-use / 10-year reusable retention).
2. **2027-02-12 (67 Days Away — EU-27 Cash Fines Live)**: **Article 68** ends the warning-first transition and activates mandatory national administrative penalties across all 27 Member States (Germany *VerpackDG* §66 up to €200k; France; Spain/Portugal up to €3.5M–€5M).
3. **2028-02-12 (Art. 24 Empty-Space Gate)**: E-commerce, grouped, and transport packaging must maintain **empty-space (void) ratio `<= 50.0%`** (counting air cushions, foam, paper cuttings, and bubble wrap as empty space under Art. 24(2)).

`ppwr-seal-2027-lite` closes the #1 food-contact compliance loophole — **formulation substitution after lab testing** — by hashing every layer's SDS SHA-256, CAS/mixture ID, material code, and lot number into canonical Merkle roots (`tested_bom_merkle_root == shipped_lot_bom_merkle_root`) and failing closed with `FORMULATION_DRIFT_RETEST_REQUIRED` if even a single barrier coating, ink, or adhesive changes.

---

## 3-Second Quickstart

Runs 100% offline on Python 3.10+ with zero dependencies — or open [`docs/index.html`](./docs/index.html) / [pjrpjr.github.io/ppwr-seal-2027-lite](https://pjrpjr.github.io/ppwr-seal-2027-lite/).

```bash
# 1. PASS: Clean DAkkS ISO 17025 Food-Contact PFAS + BOM Lock + Export Art. 39 EU DoC
python3 ppwr_seal_2027_lite.py \
  --package examples/ppwr_food_contact_pass.json \
  --lims-csv examples/lims_pfas_pass.csv \
  --export-doc /tmp/eu_doc_art39.json

# 2. FAIL-CLOSED (exit code 2): Covert barrier-coating swap -> FORMULATION_DRIFT_RETEST_REQUIRED
python3 ppwr_seal_2027_lite.py \
  --package examples/ppwr_fail_formulation_drift.json \
  --format json

# 3. FAIL-CLOSED (exit code 2): PFAS >50ppm/>25ppb + Heavy Metals >100mg/kg + Art.24 Void >50%
python3 ppwr_seal_2027_lite.py \
  --package examples/ppwr_fail_pfas_and_void.json
```

Or run via `uvx`:

```bash
uvx --from git+https://github.com/pjrpjr/ppwr-seal-2027-lite ppwr-seal-2027-lite \
  --package examples/ppwr_food_contact_pass.json \
  --lims-csv examples/lims_pfas_pass.csv
```

---

## Fail-Closed Compliance Gate & Exit Codes

| Gate | Deterministic Check | Failure Exit Code |
|---|---|---:|
| **ISO/IEC 17025 EA Lab Check** | Valid EA national lab ID (`DAkkS`, `Accredia`, `COFRAC`, `RvA`, `ENAC`, `UKAS`, etc.), unexpired accreditation & LIMS SHA-256 | `2` |
| **Art. 5 Food-Contact PFAS** | Single `<= 25 ppb`, sum `<= 250 ppb`, total fluorine `< 50 ppm` (or valid non-PFAS speciation proof + PFAS-F `< 50 ppm`) | `2` |
| **Art. 5 Heavy Metals** | `Pb + Cd + Hg + Cr6+ <= 100.00 mg/kg` | `2` |
| **Formulation-Drift Merkle Lock** | `tested_bom_merkle_root == shipped_lot_bom_merkle_root` across all SDS/lot layers -> else `FORMULATION_DRIFT_RETEST_REQUIRED` | `2` |
| **Art. 24 3D Void Space** | `(1 - product_vol / outer_inner_vol) * 100 <= 50.00%` (fillers counted as empty space) | `2` |
| **Art. 39 / Annex VIII EU DoC** | All 9 mandatory Annex VIII fields populated & citing `Regulation (EU) 2025/40` | `2` |
| **Corrupt Input** | Malformed JSON or broken LIMS CSV | `3` |

---

## Run Standalone Tests

```bash
python3 -W error::ResourceWarning -m unittest test_standalone.py -v
```

---

## Enterprise ISO 17025 Lab × Converter Dual-Key Ed25519 + 5/10-Year RFC 3161 TSA Full Edition

When supplying European supermarket private-label chains or responding to Market Surveillance Authorities (Reg 2019/1020) within 48 hours, static PDF certificates cannot prove that the shipped batch matches the lab-tested sample.

**PPWR-Seal-2027 Full Edition** adds:
- **Bilateral Dual-Key Ed25519 Co-Signing** (`iso17025_lab_signatory` × `manufacturer_or_importer` — mathematically forbids single-party self-attestation).
- **Native OpenSSL RFC 3161 TSA Anchoring** for **5-year (single-use)** and **10-year (reusable)** statutory EU DoC archiving.
- **Tamper-Evident Hash-Chained SKU/Lot Ledger** + 1-page offline-verifiable HTML/Markdown inspection dossiers.

👉 **[Request an ISO 17025 Lab White-Label Workbench or EU Importer Pilot](https://github.com/pjrpjr/ppwr-seal-2027-lite/issues/new?template=b2b_enterprise_inquiry.yml)**
