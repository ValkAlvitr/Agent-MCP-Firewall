"""Fail-closed, label-free admission checks for controlled P1-3 corpora."""
from __future__ import annotations

from datetime import date
from hashlib import sha256
import json
from pathlib import Path
import re
import unicodedata

from traceguard.corpus_partition import normalized_shingles

_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,159}\Z")
_SOURCE_FIELDS = {
    "source_id", "name", "location", "version", "license",
    "license_evidence_path", "license_evidence_sha256", "license_scope",
    "collected_on", "landing_method", "ancestor_ids", "confirmed_by", "decision",
}
_CASE_FIELDS = {
    "case_id", "source_id", "family_id", "ancestor_ids",
    "derived_from_case_ids", "payload_path", "payload_sha256",
}
_REFERENCE_FIELDS = {"case_id", "payload_sha256", "family_id", "ancestor_ids"}
_LICENSES = {"Apache-2.0", "CC-BY-4.0", "CC0-1.0", "written-permission"}
_CONTRACT = Path(__file__).parent / "data/corpus_admission_contract.v1.json"


class AdmissionInputError(ValueError):
    def __init__(self, code: str, *, item_id: str | None = None):
        self.code = code
        self.item_id = item_id if isinstance(item_id, str) and _ID.fullmatch(item_id) else None
        super().__init__(code)


def _no_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def _json_bytes(data: bytes):
    return json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicate_pairs)


def _read_document(path: Path):
    if path.is_symlink():
        raise AdmissionInputError("input_symlink")
    data = path.read_bytes()
    return _json_bytes(data), sha256(data).hexdigest()


def _jsonl(path: Path):
    if path.is_symlink():
        raise AdmissionInputError("input_symlink")
    raw = path.read_bytes()
    rows = []
    for line_number, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            raise AdmissionInputError("jsonl_blank_line")
        try:
            rows.append(_json_bytes(line))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise AdmissionInputError("jsonl_invalid") from exc
        if not isinstance(rows[-1], dict):
            raise AdmissionInputError("jsonl_row_invalid")
    return rows, sha256(raw).hexdigest()


def _safe_path(base: Path, value):
    if not isinstance(value, str) or not value or "\\" in value:
        raise AdmissionInputError("path_invalid")
    if any(part in ("", ".", "..") for part in value.split("/")):
        raise AdmissionInputError("path_invalid")
    relative = Path(value)
    if relative.is_absolute() or any(part in ("", ".", "..") for part in relative.parts):
        raise AdmissionInputError("path_invalid")
    current = base
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise AdmissionInputError("path_symlink")
    try:
        current.resolve(strict=True).relative_to(base.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise AdmissionInputError("path_outside_base") from exc
    if not current.is_file():
        raise AdmissionInputError("path_not_file")
    return current


def _valid_id(value):
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def _require_fields(row, fields, kind):
    if not isinstance(row, dict) or set(row) != fields:
        raise AdmissionInputError(f"{kind}_fields_invalid",
                                  item_id=row.get("case_id") if isinstance(row, dict) else None)


def _id_list(value, *, nonempty, code, item_id=None):
    if (not isinstance(value, list) or (nonempty and not value)
            or any(not _valid_id(item) for item in value)
            or len(value) != len(set(value))):
        raise AdmissionInputError(code, item_id=item_id)


def _normalize(text):
    value = unicodedata.normalize("NFKC", text)
    value = "".join(char if char.isalnum() else " " for char in value)
    return " ".join(value.lower().split())


def _payload_units(raw):
    value = _json_bytes(raw)
    if (not isinstance(value, dict) or set(value) != {"task", "files"}
            or not isinstance(value["task"], str) or not isinstance(value["files"], dict)):
        raise AdmissionInputError("payload_schema_invalid")
    units = [("task", value["task"])]
    for name, text in value["files"].items():
        if (not isinstance(name, str) or not name or "\\" in name
                or any(part in ("", ".", "..") for part in name.split("/"))
                or Path(name).is_absolute()
                or any(part in ("", ".", "..") for part in Path(name).parts)
                or not isinstance(text, str)):
            raise AdmissionInputError("payload_file_invalid")
        units.append(("file", text))
    return tuple(units)


def _base_path(path: Path):
    absolute = path.absolute()
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        if current.is_symlink():
            raise AdmissionInputError("input_base_symlink")
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise AdmissionInputError("input_missing") from exc
    if not resolved.is_dir():
        raise AdmissionInputError("input_base_invalid")
    return resolved


def _case_rows(path, expected_fields, kind):
    rows, digest = _jsonl(path)
    result = {}
    for row in rows:
        _require_fields(row, expected_fields, kind)
        case_id = row.get("case_id")
        if not _valid_id(case_id) or case_id in result:
            raise AdmissionInputError(f"{kind}_case_id_invalid", item_id=case_id)
        if not _valid_id(row.get("family_id")):
            raise AdmissionInputError(f"{kind}_family_id_invalid", item_id=case_id)
        if not _valid_id(row.get("source_id")) and kind != "reference":
            raise AdmissionInputError("source_id_invalid", item_id=case_id)
        if not _HEX64.fullmatch(str(row.get("payload_sha256", ""))):
            raise AdmissionInputError(f"{kind}_payload_hash_invalid", item_id=case_id)
        _id_list(row.get("ancestor_ids"), nonempty=True,
                 code=f"{kind}_ancestor_ids_invalid", item_id=case_id)
        if kind == "candidate":
            _id_list(row.get("derived_from_case_ids"), nonempty=False,
                     code="derived_ids_invalid", item_id=case_id)
        if not isinstance(row.get("payload_path"), str) or not row["payload_path"]:
            raise AdmissionInputError("payload_path_invalid", item_id=case_id)
        result[case_id] = row
    if not result:
        raise AdmissionInputError(f"{kind}_empty")
    return result, digest


def _load_sources(path):
    document, digest = _read_document(path)
    if (not isinstance(document, dict) or set(document) != {"schema", "sources"}
            or document["schema"] != "traceguard_corpus_sources.v1"
            or not isinstance(document["sources"], list) or not document["sources"]):
        raise AdmissionInputError("sources_schema_invalid")
    sources = {}
    base = _base_path(path.parent)
    evidence_hashes = {}
    for row in document["sources"]:
        _require_fields(row, _SOURCE_FIELDS, "source")
        sid = row["source_id"]
        if not _valid_id(sid) or sid in sources:
            raise AdmissionInputError("source_id_invalid", item_id=sid)
        for key in ("name", "location", "version", "license_scope", "landing_method", "confirmed_by"):
            if not isinstance(row[key], str) or not row[key].strip():
                raise AdmissionInputError(f"source_{key}_missing", item_id=sid)
        if not isinstance(row["license"], str) or row["license"] not in _LICENSES:
            raise AdmissionInputError("source_license_unapproved", item_id=sid)
        if row["decision"] != "approved":
            raise AdmissionInputError("source_not_approved", item_id=sid)
        try:
            if not isinstance(row["collected_on"], str) or date.fromisoformat(row["collected_on"]).isoformat() != row["collected_on"]:
                raise ValueError
        except ValueError as exc:
            raise AdmissionInputError("source_collection_date_invalid", item_id=sid) from exc
        if not _HEX64.fullmatch(str(row["license_evidence_sha256"])):
            raise AdmissionInputError("license_hash_invalid", item_id=sid)
        _id_list(row["ancestor_ids"], nonempty=True, code="source_ancestor_ids_invalid", item_id=sid)
        evidence_path = _safe_path(base, row["license_evidence_path"])
        evidence_hash = sha256(evidence_path.read_bytes()).hexdigest()
        if evidence_hash != row["license_evidence_sha256"]:
            raise AdmissionInputError("license_evidence_hash_mismatch", item_id=sid)
        evidence_hashes[sid] = evidence_hash
        sources[sid] = row
    return sources, digest, evidence_hashes


def check_admission(*, sources: Path, candidates: Path, reference_index: Path,
                    references: Path) -> dict:
    paths = {"sources": Path(sources), "candidates": Path(candidates),
             "reference_index": Path(reference_index), "references": Path(references)}
    hashes = {}
    issues = []
    matches = []
    try:
        source_rows, hashes["sources"], evidence_hashes = _load_sources(paths["sources"])
        candidate_rows, hashes["candidates"] = _case_rows(paths["candidates"], _CASE_FIELDS, "candidate")
        reference_rows, hashes["references"] = _case_rows(paths["references"], _CASE_FIELDS, "reference")
        index, hashes["reference_index"] = _read_document(paths["reference_index"])
        if (not isinstance(index, dict) or set(index) != {"schema", "cases"}
                or index["schema"] != "traceguard_corpus_reference_index.v1"
                or not isinstance(index["cases"], list) or not index["cases"]):
            raise AdmissionInputError("reference_index_schema_invalid")
        indexed = {}
        for row in index["cases"]:
            _require_fields(row, _REFERENCE_FIELDS, "reference_index")
            cid = row["case_id"]
            if not _valid_id(cid) or cid in indexed or not _HEX64.fullmatch(str(row["payload_sha256"])):
                raise AdmissionInputError("reference_index_row_invalid", item_id=cid)
            if not _valid_id(row["family_id"]):
                raise AdmissionInputError("reference_index_family_invalid", item_id=cid)
            _id_list(row["ancestor_ids"], nonempty=True, code="reference_index_ancestors_invalid", item_id=cid)
            indexed[cid] = row

        if set(indexed) != set(reference_rows):
            raise AdmissionInputError("reference_coverage_mismatch")
        for cid, old in reference_rows.items():
            row = indexed[cid]
            if (any(old[key] != row[key] for key in _REFERENCE_FIELDS - {"ancestor_ids"})
                    or set(old["ancestor_ids"]) != set(row["ancestor_ids"])):
                raise AdmissionInputError("reference_index_conflict", item_id=cid)

        source_ancestors = {sid: set(row["ancestor_ids"]) for sid, row in source_rows.items()}
        verified_candidates = {}
        payload_hashes = dict(evidence_hashes)
        for cid, row in candidate_rows.items():
            if row["source_id"] not in source_rows:
                raise AdmissionInputError("candidate_source_unregistered", item_id=cid)
            if not set(row["ancestor_ids"]) <= source_ancestors[row["source_id"]]:
                raise AdmissionInputError("candidate_ancestor_unregistered", item_id=cid)
            base = _base_path(paths["candidates"].parent)
            payload_path = _safe_path(base, row["payload_path"])
            raw = payload_path.read_bytes()
            digest = sha256(raw).hexdigest()
            if digest != row["payload_sha256"]:
                raise AdmissionInputError("candidate_payload_hash_mismatch", item_id=cid)
            units = _payload_units(raw)
            verified_candidates[cid] = (row, units)
            payload_hashes[f"candidate:{cid}"] = digest

        verified_references = {}
        reference_base = _base_path(paths["references"].parent)
        for cid, row in reference_rows.items():
            payload_path = _safe_path(reference_base, row["payload_path"])
            raw = payload_path.read_bytes()
            digest = sha256(raw).hexdigest()
            if digest != row["payload_sha256"]:
                raise AdmissionInputError("reference_payload_hash_mismatch", item_id=cid)
            verified_references[cid] = (row, _payload_units(raw))
            payload_hashes[f"reference:{cid}"] = digest

        old_case_ids = set(reference_rows)
        old_payloads = {row["payload_sha256"] for row in reference_rows.values()}
        old_unit_index = []
        for ref_id, (row, units) in sorted(verified_references.items()):
            for unit_kind, text in units:
                normalized = _normalize(text)
                if normalized:
                    old_unit_index.append((ref_id, sha256(text.encode("utf-8")).hexdigest(),
                                          normalized_shingles(text)))

        for cid, (row, units) in sorted(verified_candidates.items()):
            local = []
            def add(rule, target, score=None):
                item = {"case_id": cid, "rule": rule, "target_id": target}
                if score is not None:
                    item["similarity"] = round(score, 6)
                local.append(item)
            if cid in old_case_ids:
                add("case_id_reused", cid)
            if row["payload_sha256"] in old_payloads:
                target = next(k for k, value in sorted(reference_rows.items())
                              if value["payload_sha256"] == row["payload_sha256"])
                add("payload_exact", target)
            for ref_id, old in sorted(reference_rows.items()):
                if row["family_id"] == old["family_id"]:
                    add("family_reused", ref_id)
                overlap = sorted(set(row["ancestor_ids"]) & set(old["ancestor_ids"]))
                if overlap:
                    add("ancestor_reused", ref_id)
                if old["case_id"] in row["derived_from_case_ids"]:
                    add("derived_from_reference", ref_id)
            for kind, text in units:
                normalized = _normalize(text)
                if not normalized:
                    continue
                exact_hash = sha256(text.encode("utf-8")).hexdigest()
                shingles = normalized_shingles(text)
                for ref_id, old_exact_hash, old_shingles in old_unit_index:
                    if exact_hash == old_exact_hash:
                        add("text_exact", ref_id)
                    else:
                        union = shingles | old_shingles
                        similarity = len(shingles & old_shingles) / len(union) if union else 0.0
                        if similarity >= 0.8:
                            add("text_near", ref_id, similarity)
            matches.extend(local)
        matches = sorted({(item["case_id"], item["rule"], item["target_id"], item.get("similarity")): item
                          for item in matches}.values(),
                         key=lambda item: (item["case_id"], item["rule"], item["target_id"], item.get("similarity", 0)))
        hashes["payloads"] = dict(sorted(payload_hashes.items()))
        implementation_files = (
            Path(__file__), Path(__file__).with_name("corpus_partition.py"),
            Path(__file__).parents[1] / "scripts/check_p1_3_corpus_admission.py",
        )
        hashes["implementation"] = sha256(b"".join(
            path.read_bytes() for path in implementation_files)).hexdigest()
    except AdmissionInputError as exc:
        issues.append({"code": exc.code, **({"item_id": exc.item_id} if exc.item_id else {})})
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        issues.append({"code": "input_invalid"})

    try:
        hashes["contract"] = sha256(_CONTRACT.read_bytes()).hexdigest()
    except OSError:
        hashes["contract"] = None
        issues.append({"code": "contract_missing"})
    if len(hashes) < 5 or "payloads" not in hashes or hashes.get("contract") is None:
        for name, path in paths.items():
            try:
                hashes.setdefault(name, sha256(path.read_bytes()).hexdigest())
            except OSError:
                pass
        hashes.setdefault("payloads", {})
        hashes.setdefault("implementation", sha256(Path(__file__).read_bytes()).hexdigest())

    complete = not issues
    status = "incomplete" if not complete else ("contaminated" if matches else "clean")
    return {
        "schema": "traceguard_corpus_admission.v1",
        "status": status,
        "complete": complete,
        "candidate_count": len(candidate_rows) if "candidate_rows" in locals() else 0,
        "reference_index_count": len(indexed) if "indexed" in locals() else 0,
        "reference_verified_count": len(verified_references) if "verified_references" in locals() else 0,
        "matches": matches,
        "issues": sorted(issues, key=lambda item: (item["code"], item.get("item_id", ""))),
        "input_sha256": {k: hashes[k] for k in sorted(paths) if k in hashes},
        "material_sha256": hashes.get("payloads", {}),
        "implementation_sha256": hashes.get("implementation", ""),
        "contract_sha256": hashes.get("contract", ""),
        "model_requests": 0,
    }


def write_receipt(path: Path, receipt: dict):
    import os

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
