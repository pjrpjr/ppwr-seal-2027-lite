#!/usr/bin/env python3
"""ppwr-seal-2027-lite — Standalone EU PPWR (EU) 2025/40 PFAS, Anti-Drift BOM & Art. 39 DoC Verifier.

100% standalone Python 3 stdlib CLI (zero pip dependencies, zero network calls).
Verifies:
  - Regulation (EU) 2025/40 Article 5 Food-Contact PFAS & Heavy Metals limits (exact Decimal):
      * Single targeted non-polymeric PFAS <= 25.00 ppb (ug/kg)
      * Sum of targeted non-polymeric PFAS <= 250.00 ppb (ug/kg)
      * Total fluorine / total PFAS (incl. polymeric) < 50.00 ppm (mg/kg) — or tiered
        non-PFAS fluorine speciation proof SHA-256 showing PFAS-attributed fluorine < 50 ppm
      * Heavy metals (Pb + Cd + Hg + Cr6+) <= 100.00 mg/kg
  - ISO/IEC 17025 EA-accredited laboratory ID check (DAkkS / Accredia / COFRAC / RvA / ENAC / UKAS / etc.)
    & optional LIMS analytical CSV ingestion
  - Strict formulation-drift anti-substitution gate: `tested_bom_merkle_root == shipped_lot_bom_merkle_root`
    across substrate, barrier coating, ink, adhesive & primer SDS SHA-256 + lot numbers
    (fail-closed `FORMULATION_DRIFT_RETEST_REQUIRED` on any substitution)
  - Article 24 3D void-space (empty space ratio) <= 50.0% check (treating fillers as empty space)
  - Article 39 / Annex VIII 9-field EU Declaration of Conformity validator & JSON exporter
    with 5-year (single-use) / 10-year (reusable) retention schedule

Exit codes:
  0 = PASS (all Art. 5, BOM anti-drift, Art. 24 & Annex VIII DoC gates cleared)
  2 = FAIL-CLOSED (one or more compliance blockers triggered)
  3 = CORRUPT / MALFORMED INPUT

MIT License · https://github.com/pjrpjr/ppwr-seal-2027-lite
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence

SCHEMA_VERSION = "eu.ppwr.2025_40.doc.v1"
PFAS_SINGLE_MAX_PPB = Decimal("25.00")
PFAS_SUM_MAX_PPB = Decimal("250.00")
TOTAL_FLUORINE_STRICT_LT_PPM = Decimal("50.00")
HEAVY_METALS_MAX_MG_KG = Decimal("100.00")
ART24_MAX_VOID_RATIO_PCT = Decimal("50.00")

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_EORI_RE = re.compile(r"^[A-Z]{2}[A-Z0-9]{4,15}$")

EA_ACCREDITATION_PATTERNS: dict[str, re.Pattern[str]] = {
    "DAKKS": re.compile(r"^D-PL-\d{5}-\d{2}-\d{2}$"),
    "ACCREDIA": re.compile(r"^(?:LAB\s*N°?\s*)?\d{4}[A-Z]?$", re.IGNORECASE),
    "COFRAC": re.compile(r"^1-\d{4}$"),
    "RVA": re.compile(r"^L\d{3}$"),
    "ENAC": re.compile(r"^\d{1,4}/LE\d{3,4}$"),
    "UKAS": re.compile(r"^\d{4}$"),
    "BELAC": re.compile(r"^\d{3}-TEST$"),
    "SAS": re.compile(r"^STS\s*\d{4}$", re.IGNORECASE),
    "SWEDAC": re.compile(r"^\d{4}$"),
    "FINAS": re.compile(r"^T\d{3}$"),
    "DANAK": re.compile(r"^TEST\s*\d{3,4}$", re.IGNORECASE),
    "PCA": re.compile(r"^AB\s*\d{3,4}$", re.IGNORECASE),
    "SNAS": re.compile(r"^S-\d{3}$"),
    "IPAC": re.compile(r"^L\d{4}$"),
}

ANNEX_VIII_DOC_REQUIRED_FIELDS: tuple[str, ...] = (
    "doc_number",
    "manufacturer_name_and_address",
    "sole_responsibility_statement",
    "packaging_identification",
    "object_of_declaration",
    "applicable_eu_legislation",
    "harmonised_standards_or_methods",
    "signatory_identity",
    "conformity_assessment_reference",
)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _merkle_root_hex(leaves: Sequence[tuple[str, str]]) -> str:
    if not leaves:
        return _sha256_hex(b"merkle:empty")
    normalized = sorted((str(label), str(digest).lower()) for label, digest in leaves)
    level = [hashlib.sha256(f"leaf:{label}:{digest}".encode("utf-8")).digest() for label, digest in normalized]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [hashlib.sha256(b"node:" + level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    return level[0].hex()


def _d(val: Any, field_name: str = "value") -> Decimal:
    if isinstance(val, bool):
        raise ValueError(f"Boolean is not valid Decimal for {field_name}")
    try:
        d = Decimal(str(val).strip())
    except (InvalidOperation, ValueError, AttributeError) as exc:
        raise ValueError(f"Invalid Decimal for {field_name}: {val!r}") from exc
    if not d.is_finite():
        raise ValueError(f"Non-finite Decimal for {field_name}: {val!r}")
    return d


def _q2(val: Decimal) -> Decimal:
    return val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.match(val.strip()))


def _parse_date(val: Any, field_name: str) -> dt.date:
    s = str(val or "").strip()[:10]
    if not _ISO_DATE_RE.match(s):
        raise ValueError(f"Invalid ISO date for {field_name}: {val!r}")
    return dt.date.fromisoformat(s)


def _to_ppb(val: Decimal, unit: str) -> Decimal:
    u = unit.strip().lower().replace("µ", "u")
    if u in {"ppb", "ug/kg", "ng/g"}:
        return val
    if u in {"ppm", "mg/kg", "ug/g"}:
        return val * Decimal("1000")
    raise ValueError(f"Unsupported PFAS unit: {unit!r}")


def _to_ppm(val: Decimal, unit: str) -> Decimal:
    u = unit.strip().lower().replace("µ", "u")
    if u in {"ppm", "mg/kg", "ug/g"}:
        return val
    if u in {"ppb", "ug/kg", "ng/g"}:
        return val / Decimal("1000")
    raise ValueError(f"Unsupported ppm unit: {unit!r}")


def parse_lims_csv(csv_path: Path | str) -> dict[str, Any]:
    path = Path(csv_path)
    pfas: list[Decimal] = []
    metals = {"PB": Decimal("0"), "CD": Decimal("0"), "HG": Decimal("0"), "CR6": Decimal("0")}
    total_f: Decimal | None = None
    pfas_f: Decimal | None = None
    with open(path, "r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            raise ValueError("Empty LIMS CSV")
        for row in reader:
            norm = {k.strip().lower(): (v.strip() if v is not None else "") for k, v in row.items() if k}
            if not any(norm.values()):
                continue
            code = (norm.get("analyte_code") or norm.get("analyte") or "").upper()
            cat = (norm.get("category") or "").upper()
            unit = norm.get("unit") or "ppb"
            raw_v = norm.get("result_value") or norm.get("value") or "0"
            val = Decimal("0") if raw_v.startswith("<") else _d(raw_v, f"lims.{code}")
            if cat in {"PFAS_TARGETED", "NON_POLY_PFAS"}:
                pfas.append(_to_ppb(val, unit))
            elif cat == "TOTAL_FLUORINE" or code in {"TOTAL_FLUORINE", "TF"}:
                total_f = _to_ppm(val, unit)
            elif cat == "PFAS_ATTRIBUTED_FLUORINE" or code in {"TOF_PFAS_F", "PFAS_FLUORINE"}:
                pfas_f = _to_ppm(val, unit)
            elif cat == "HEAVY_METAL" or code in metals:
                k = code.replace("CR(VI)", "CR6").replace("CRVI", "CR6")
                if k in metals:
                    metals[k] = _to_ppm(val, unit)
    return {
        "lims_csv_sha256": _sha256_file(path),
        "total_fluorine_mg_kg": str(_q2(total_f)) if total_f is not None else None,
        "pfas_attributed_fluorine_mg_kg": str(_q2(pfas_f)) if pfas_f is not None else None,
        "max_single_non_poly_pfas_ppb": str(_q2(max(pfas, default=Decimal("0")))),
        "sum_non_poly_pfas_ppb": str(_q2(sum(pfas, Decimal("0")))),
        "pb_mg_kg": str(_q2(metals["PB"])),
        "cd_mg_kg": str(_q2(metals["CD"])),
        "hg_mg_kg": str(_q2(metals["HG"])),
        "cr6_mg_kg": str(_q2(metals["CR6"])),
    }


def compute_bom_merkle_root(layers: Sequence[Mapping[str, Any]], label_prefix: str) -> tuple[str, dict[str, str], list[str]]:
    errors: list[str] = []
    leaves: list[tuple[str, str]] = []
    fps: dict[str, str] = {}
    if not isinstance(layers, Sequence) or isinstance(layers, (str, bytes)) or not layers:
        return _merkle_root_hex([]), fps, [f"EMPTY_{label_prefix.upper()}_FORMULATION_LAYERS"]
    for idx, layer in enumerate(layers, start=1):
        lid = str(layer.get("layer_id", "")).strip() or f"LAYER_{idx}"
        role = str(layer.get("role", "")).strip().lower()
        mat = str(layer.get("material_code", "")).strip().upper()
        cas = str(layer.get("cas_or_mixture_id", "")).strip().upper()
        lot = str(layer.get("lot_number", "")).strip().upper()
        sds = str(layer.get("sds_sha256", "")).strip().lower()
        if not role or not mat or not lot:
            errors.append(f"INCOMPLETE_{label_prefix.upper()}_LAYER_METADATA:{lid}")
        if not _is_hex64(sds):
            errors.append(f"INVALID_SDS_SHA256_{label_prefix.upper()}:{lid}")
        comp = f"{role}|{mat}|{cas}|{lot}|{sds}"
        leaves.append((lid, _sha256_hex(comp.encode("utf-8"))))
        fps[lid] = comp
    return _merkle_root_hex(leaves), fps, errors


def evaluate_void_space_art24(void_spec: Mapping[str, Any] | None) -> dict[str, Any]:
    if not isinstance(void_spec, Mapping) or not void_spec:
        return {"provided": False, "void_ratio_pct": None, "art24_2028_empty_space_ready": None, "errors": []}
    ol = _d(void_spec.get("outer_inner_l_mm", "0"), "outer_inner_l_mm")
    ow = _d(void_spec.get("outer_inner_w_mm", "0"), "outer_inner_w_mm")
    oh = _d(void_spec.get("outer_inner_h_mm", "0"), "outer_inner_h_mm")
    outer_cm3 = (ol * ow * oh) / Decimal("1000")
    if "product_volume_cm3" in void_spec and void_spec["product_volume_cm3"] is not None:
        prod_cm3 = _d(void_spec["product_volume_cm3"], "product_volume_cm3")
    else:
        pl = _d(void_spec.get("product_l_mm", "0"), "product_l_mm")
        pw = _d(void_spec.get("product_w_mm", "0"), "product_w_mm")
        ph = _d(void_spec.get("product_h_mm", "0"), "product_h_mm")
        units = _d(void_spec.get("units_per_pack", "1"), "units_per_pack")
        prod_cm3 = (pl * pw * ph * units) / Decimal("1000")
    if outer_cm3 <= 0 or prod_cm3 <= 0 or prod_cm3 > outer_cm3:
        return {"provided": True, "void_ratio_pct": "100.00", "art24_2028_empty_space_ready": False, "errors": ["ART24_INVALID_GEOMETRY_PRODUCT_EXCEEDS_CAVITY"]}
    void_pct = _q2((Decimal("1") - (prod_cm3 / outer_cm3)) * Decimal("100"))
    return {
        "provided": True,
        "outer_inner_vol_cm3": str(_q2(outer_cm3)),
        "product_vol_cm3": str(_q2(prod_cm3)),
        "void_ratio_pct": str(void_pct),
        "art24_2028_empty_space_ready": void_pct <= ART24_MAX_VOID_RATIO_PCT,
        "errors": [],
    }


def audit_ppwr_package(package: Mapping[str, Any], *, lims_csv_path: Path | str | None = None) -> dict[str, Any]:
    blockers: list[str] = []
    sku = str(package.get("packaging_sku", "")).strip() or "UNKNOWN"
    lot_id = str(package.get("lot_id", "")).strip() or "UNKNOWN"
    eori = str(package.get("eu_operator_eori", "")).strip().upper()
    if not _EORI_RE.match(eori):
        blockers.append(f"INVALID_OR_MISSING_EU_OPERATOR_EORI:{eori or 'MISSING'}")

    is_food_contact = bool(package.get("is_food_contact", True))
    is_reusable = bool(package.get("is_reusable", False))
    retention_years = 10 if is_reusable else 5
    cat = str(package.get("packaging_category", "ECOMMERCE")).strip().upper()

    lab = package.get("iso17025_lab") or {}
    acc_body = str(lab.get("accreditation_body", "")).strip()
    lab_id = str(lab.get("iso17025_lab_id", "")).strip()
    lims_sha = str(lab.get("lab_lims_report_sha256", "")).strip().lower()
    pat = EA_ACCREDITATION_PATTERNS.get(acc_body.upper())
    if pat is None or not pat.match(lab_id):
        blockers.append(f"INVALID_ISO17025_LAB_ACCREDITATION_ID:{acc_body}:{lab_id}")

    lims_ov = parse_lims_csv(lims_csv_path) if lims_csv_path is not None else {}
    if lims_ov and not lims_sha:
        lims_sha = lims_ov["lims_csv_sha256"]
    if not _is_hex64(lims_sha):
        blockers.append("MISSING_OR_INVALID_LAB_LIMS_REPORT_SHA256")

    test_date = _parse_date(lab.get("test_date"), "test_date")
    acc_exp = _parse_date(lab.get("accreditation_valid_until"), "accreditation_valid_until")
    if acc_exp < test_date:
        blockers.append(f"ISO17025_LAB_ACCREDITATION_EXPIRED:{acc_exp}<{test_date}")
    retention_until_utc = f"{dt.date(test_date.year + retention_years, test_date.month, min(test_date.day, 28)).isoformat()}T23:59:59Z"

    chem = dict(package.get("analytical_results") or {})
    for k, v in lims_ov.items():
        if v is not None and k != "lims_csv_sha256":
            chem[k] = v

    total_f = _q2(_d(chem.get("total_fluorine_mg_kg", "0"), "total_fluorine_mg_kg"))
    max_single = _q2(_d(chem.get("max_single_non_poly_pfas_ppb", "0"), "max_single_non_poly_pfas_ppb"))
    sum_pfas = _q2(_d(chem.get("sum_non_poly_pfas_ppb", "0"), "sum_non_poly_pfas_ppb"))
    hm_sum = _q2(_d(chem.get("pb_mg_kg", "0")) + _d(chem.get("cd_mg_kg", "0")) + _d(chem.get("hg_mg_kg", "0")) + _d(chem.get("cr6_mg_kg", "0")))

    art5_pass = True
    if hm_sum > HEAVY_METALS_MAX_MG_KG:
        blockers.append(f"ART5_HEAVY_METALS_EXCEEDS_100_MG_KG:{hm_sum}>100.00")
        art5_pass = False
    tiered_req = False
    if is_food_contact:
        if max_single > PFAS_SINGLE_MAX_PPB:
            blockers.append(f"ART5_TARGETED_SINGLE_PFAS_EXCEEDS_25_PPB:{max_single}>25.00")
            art5_pass = False
        if sum_pfas > PFAS_SUM_MAX_PPB:
            blockers.append(f"ART5_TARGETED_SUM_PFAS_EXCEEDS_250_PPB:{sum_pfas}>250.00")
            art5_pass = False
        if total_f >= TOTAL_FLUORINE_STRICT_LT_PPM:
            tiered_req = True
            proof = str(chem.get("non_pfas_fluorine_proof_sha256", "")).strip().lower()
            pfas_attr = chem.get("pfas_attributed_fluorine_mg_kg")
            if not bool(chem.get("tof_or_targeted_done", False)) or not _is_hex64(proof) or pfas_attr is None:
                blockers.append(f"ART5_TOTAL_FLUORINE_GE_50_PPM_REQUIRES_NON_PFAS_PROOF:{total_f}ppm")
                art5_pass = False
            elif _q2(_d(pfas_attr)) >= TOTAL_FLUORINE_STRICT_LT_PPM:
                blockers.append(f"ART5_PFAS_ATTRIBUTED_FLUORINE_GE_50_PPM:{pfas_attr}ppm")
                art5_pass = False

    t_root, t_fp, t_err = compute_bom_merkle_root(package.get("tested_sample_bom") or [], "tested_bom")
    s_root, s_fp, s_err = compute_bom_merkle_root(package.get("shipped_lot_bom") or [], "shipped_bom")
    blockers.extend(t_err)
    blockers.extend(s_err)
    drifted = [
        {"layer_id": lid, "tested": t_fp.get(lid), "shipped": s_fp.get(lid)}
        for lid in sorted(set(t_fp) | set(s_fp))
        if t_fp.get(lid) != s_fp.get(lid)
    ]
    drift_detected = t_root != s_root or bool(drifted) or bool(t_err) or bool(s_err)
    if drift_detected:
        blockers.append(f"FORMULATION_DRIFT_RETEST_REQUIRED:layers={','.join(d['layer_id'] for d in drifted) or 'BOM_ERROR'}")

    void_eval = evaluate_void_space_art24(package.get("void_space_art24"))
    blockers.extend(void_eval["errors"])
    enforce_art24 = bool(package.get("enforce_art24_void_gate", cat in {"ECOMMERCE", "GROUPED", "TRANSPORT"}))
    if enforce_art24 and void_eval["art24_2028_empty_space_ready"] is not True:
        blockers.append(f"ART24_VOID_SPACE_EXCEEDS_50_PCT:void={void_eval['void_ratio_pct']}%")

    doc_in = package.get("eu_doc_annex_viii") or {}
    missing_doc = [f for f in ANNEX_VIII_DOC_REQUIRED_FIELDS if not str(doc_in.get(f) or "").strip()]
    if doc_in.get("applicable_eu_legislation") and "2025/40" not in str(doc_in["applicable_eu_legislation"]):
        missing_doc.append("applicable_eu_legislation_must_cite_2025_40")
    if missing_doc:
        blockers.append(f"ANNEX_VIII_DOC_MISSING_MANDATORY_FIELDS:{','.join(missing_doc)}")

    passed = len(blockers) == 0
    eu_doc = {
        "schema": "eu.ppwr.2025_40.annex_viii.doc.v1",
        "regulation": "Regulation (EU) 2025/40 (PPWR) Article 39 & Annex VIII",
        "sku": sku,
        "lot_id": lot_id,
        "eu_operator_eori": eori,
        "retention_years": retention_years,
        "retention_until_utc": retention_until_utc,
        "annex_viii_fields": {f: doc_in.get(f) for f in ANNEX_VIII_DOC_REQUIRED_FIELDS},
        "art5_chemical_pass": art5_pass,
        "tested_bom_merkle_root": t_root,
        "shipped_lot_bom_merkle_root": s_root,
        "formulation_drift_detected": drift_detected,
        "void_ratio_pct": void_eval["void_ratio_pct"],
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "packaging_sku": sku,
        "lot_id": lot_id,
        "eu_operator_eori": eori,
        "accreditation_body": acc_body,
        "iso17025_lab_id": lab_id,
        "total_fluorine_mg_kg": str(total_f),
        "tiered_targeted_pfas_required": tiered_req,
        "max_single_non_poly_pfas_ppb": str(max_single),
        "sum_non_poly_pfas_ppb": str(sum_pfas),
        "heavy_metals_sum_mg_kg": str(hm_sum),
        "art5_chemical_pass": art5_pass,
        "tested_bom_merkle_root": t_root,
        "shipped_lot_bom_merkle_root": s_root,
        "formulation_drift_detected": drift_detected,
        "drifted_layers": drifted,
        "void_ratio_pct": void_eval["void_ratio_pct"],
        "art24_2028_empty_space_ready": bool(void_eval["art24_2028_empty_space_ready"]),
        "annex_viii_doc_missing_fields_cnt": len(missing_doc),
        "retention_years": retention_years,
        "retention_until_utc": retention_until_utc,
        "ppwr_doc_gate_pass": passed,
        "verdict": "PASS_EU_PPWR_DOC_VERIFIED" if passed else "HOLD_PPWR_FAIL_CLOSED",
        "exit_code": 0 if passed else 2,
        "blockers": blockers,
        "eu_doc_art39": eu_doc,
    }


def _cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ppwr-seal-2027-lite: Zero-dep EU PPWR (EU) 2025/40 PFAS, Anti-Drift BOM & Art. 39 DoC Gate")
    parser.add_argument("--package", required=True, type=Path, help="Input PPWR JSON package")
    parser.add_argument("--lims-csv", type=Path, help="Optional ISO 17025 LIMS analytical CSV")
    parser.add_argument("--export-doc", type=Path, help="Optional path to export Art. 39 / Annex VIII EU DoC JSON")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    try:
        pkg = json.loads(args.package.read_text(encoding="utf-8"))
        rep = audit_ppwr_package(pkg, lims_csv_path=args.lims_csv)
    except Exception as exc:
        print(f"ERROR: malformed input: {exc}", file=sys.stderr)
        return 3
    if args.export_doc is not None and rep["ppwr_doc_gate_pass"]:
        args.export_doc.parent.mkdir(parents=True, exist_ok=True)
        args.export_doc.write_text(json.dumps(rep["eu_doc_art39"], indent=2) + "\n", encoding="utf-8")
    if args.format == "json":
        print(json.dumps(rep, indent=2))
    else:
        print(f"[{rep['verdict']}] {rep['packaging_sku']} | TF={rep['total_fluorine_mg_kg']}ppm PFAS={rep['max_single_non_poly_pfas_ppb']}/{rep['sum_non_poly_pfas_ppb']}ppb | Drift={rep['formulation_drift_detected']} | Void={rep['void_ratio_pct']}%")
        for b in rep["blockers"]:
            print(f"  BLOCKER: {b}")
    return int(rep["exit_code"])


if __name__ == "__main__":
    raise SystemExit(_cli())
