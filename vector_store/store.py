"""
Vector Store — failure memory layer.

Stores every past failure + its fix as an embedding.
On new failures, retrieves the top-k most similar past incidents
so the LLM can say "this happened before, here's what fixed it."

Collections:
  failure_memory  — one doc per ErrorDetail / PinpointReport
  scan_memory     — one doc per ScanFinding (proactive patterns)
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Optional

CHROMA_DIR = os.getenv("CHROMA_DIR", str(Path(__file__).resolve().parent.parent / "data" / "chroma_db"))


def _client():
    import chromadb
    return chromadb.PersistentClient(path=CHROMA_DIR)


def _collection(name: str):
    return _client().get_or_create_collection(
        name=name,
        metadata={"hnsw:space": "cosine"},
    )


def _doc_id(text: str) -> str:
    """Stable ID from content hash."""
    return hashlib.sha256(text.encode()).hexdigest()[:16]


# ── Store a failure + fix ─────────────────────────────────────────────────────

def store_failure(
    execution_id: str,
    step: str,
    error_type: str,
    error_message: str,
    key_lines: list[str],
    root_cause: str,
    fix: str,
    pipeline: str = "",
    extra_meta: Optional[dict] = None,
) -> str:
    """
    Embed and store one failure record.
    The text that gets embedded combines error signal + root cause + fix
    so similarity search finds failures that are both similar AND have known fixes.
    Returns the doc_id.
    """
    # Build the text to embed — rich signal for similarity
    embed_text = (
        f"step:{step} error_type:{error_type}\n"
        f"error: {error_message}\n"
        f"log lines: {' | '.join(key_lines[:5])}\n"
        f"root cause: {root_cause}\n"
        f"fix: {fix}"
    )

    doc_id = _doc_id(f"{execution_id}:{step}:{error_type}")

    metadata = {
        "execution_id":  execution_id,
        "step":          step,
        "error_type":    error_type,
        "error_message": error_message[:500],
        "root_cause":    root_cause[:500],
        "fix":           fix[:500],
        "pipeline":      pipeline,
        **(extra_meta or {}),
    }

    col = _collection("failure_memory")
    # upsert = insert or replace if same doc_id
    col.upsert(
        ids=[doc_id],
        documents=[embed_text],
        metadatas=[metadata],
    )
    return doc_id


def store_scan_finding(
    file: str,
    line_no: Optional[int],
    pattern: str,
    problem: str,
    fix: str,
    severity: str,
    repo: str = "",
) -> str:
    """Store one proactive scan finding for future similarity lookup."""
    embed_text = (
        f"severity:{severity} file:{file}\n"
        f"pattern: {pattern}\n"
        f"problem: {problem}\n"
        f"fix: {fix}"
    )
    doc_id = _doc_id(f"{file}:{line_no}:{pattern}")
    metadata = {
        "file":     file,
        "line_no":  str(line_no or ""),
        "pattern":  pattern[:300],
        "problem":  problem[:300],
        "fix":      fix[:300],
        "severity": severity,
        "repo":     repo,
    }
    col = _collection("scan_memory")
    col.upsert(ids=[doc_id], documents=[embed_text], metadatas=[metadata])
    return doc_id


# ── Retrieve similar past failures ───────────────────────────────────────────

def find_similar_failures(
    error_type: str,
    error_message: str,
    key_lines: list[str],
    step: str = "",
    top_k: int = 3,
) -> list[dict]:
    """
    Query the failure memory for the most similar past incidents.
    Returns list of dicts with keys: execution_id, step, error_type,
    error_message, root_cause, fix, similarity_score.
    """
    query = (
        f"step:{step} error_type:{error_type}\n"
        f"error: {error_message}\n"
        f"log lines: {' | '.join(key_lines[:5])}"
    )
    col = _collection("failure_memory")
    if col.count() == 0:
        return []

    results = col.query(
        query_texts=[query],
        n_results=min(top_k, col.count()),
        include=["metadatas", "distances"],
    )

    hits = []
    for meta, dist in zip(
        results["metadatas"][0],
        results["distances"][0],
    ):
        similarity = round(1 - dist, 3)   # cosine distance → similarity score
        if similarity < 0.3:              # skip low-relevance matches
            continue
        hits.append({**meta, "similarity_score": similarity})
    return hits


def find_similar_scan_findings(pattern: str, file: str = "", top_k: int = 3) -> list[dict]:
    """Query scan memory for similar past findings."""
    col = _collection("scan_memory")
    if col.count() == 0:
        return []
    results = col.query(
        query_texts=[f"pattern: {pattern} file: {file}"],
        n_results=min(top_k, col.count()),
        include=["metadatas", "distances"],
    )
    hits = []
    for meta, dist in zip(results["metadatas"][0], results["distances"][0]):
        similarity = round(1 - dist, 3)
        if similarity < 0.3:
            continue
        hits.append({**meta, "similarity_score": similarity})
    return hits


# ── Bulk ingest from existing reports ────────────────────────────────────────

def ingest_failure_report(report: Any) -> int:
    """
    Ingest a FailureReport (Pydantic model) into the vector store.
    Stores every critical + recurring finding.
    Returns number of records stored.
    """
    count = 0
    findings = list(getattr(report, "critical_findings", []) or []) + \
               list(getattr(report, "recurring_findings", []) or [])
    for i, f in enumerate(findings):
        store_failure(
            execution_id=f"report:{getattr(report, 'program_id', 'unknown')}:{i}",
            step=getattr(f, "step", ""),
            error_type=getattr(f, "error_type", ""),
            error_message="",
            key_lines=[],
            root_cause=getattr(f, "root_cause", ""),
            fix=getattr(f, "recommended_fix", ""),
            pipeline=getattr(report, "program_id", ""),
        )
        count += 1
    return count


def ingest_pinpoint_report(report: Any) -> str:
    """Ingest a PinpointReport into the vector store."""
    return store_failure(
        execution_id=getattr(report, "execution_id", "unknown"),
        step=getattr(report, "failed_step", ""),
        error_type=getattr(report, "error_type", ""),
        error_message="",
        key_lines=[],
        root_cause=getattr(report, "explanation", ""),
        fix=f"{getattr(report, 'fix_after', '') or getattr(report, 'prevention', '')}",
    )


def ingest_risk_report(report: Any, context: Optional[dict] = None) -> int:
    """
    Ingest a RiskReport prediction into failure_memory so future risk analyses
    can retrieve it as a relevant past example.

    One record is stored per step_risk entry that has a historical_failure_count > 0
    or a level of High / Medium.  This lets the similarity search surface concrete
    step-level evidence rather than one opaque risk-report blob.
    """
    context = context or {}
    commit_sha: str = (
        getattr(report, "commit_sha", None)
        or context.get("commit_sha", "")
        or "risk-prediction"
    )
    commit_profile = context.get("commit_profile") or {}
    changed_files: list = (
        context.get("changed_files")
        or commit_profile.get("changed_files")
        or []
    )
    file_signal = " | ".join(changed_files[:6])

    count = 0
    for sr in getattr(report, "step_risks", []) or []:
        level = getattr(sr, "level", "")
        hist  = getattr(sr, "historical_failure_count", 0) or 0
        step  = getattr(sr, "step", "")
        if level not in ("High", "Medium") and hist == 0:
            continue   # Low / no history — not worth storing

        store_failure(
            execution_id=f"risk-{commit_sha[:8]}-{step}",
            step=step,
            error_type=f"risk_prediction_{step}",
            error_message=file_signal,
            key_lines=changed_files[:5],
            root_cause=getattr(sr, "rationale", "")[:400],
            fix="; ".join(getattr(report, "recommended_actions", [])[:3])[:400],
            pipeline="risk_analysis",
        )
        count += 1
    return count


def ingest_scan_report(report: Any, repo: str = "") -> int:
    """Ingest all findings from a ScanReport into the scan memory."""
    count = 0
    for f in getattr(report, "findings", []) or []:
        store_scan_finding(
            file=getattr(f, "file", ""),
            line_no=getattr(f, "line_no", None),
            pattern=getattr(f, "pattern", ""),
            problem=getattr(f, "problem_explanation", ""),
            fix=getattr(f, "fix_code_example", ""),
            severity=getattr(f, "severity", ""),
            repo=repo,
        )
        count += 1
    return count


# ── Stats ─────────────────────────────────────────────────────────────────────

def memory_stats() -> dict:
    """Return counts for the dashboard."""
    try:
        client = _client()
        cols = {c.name: c.count() for c in client.list_collections()}
        return {
            "failure_memory": cols.get("failure_memory", 0),
            "scan_memory":    cols.get("scan_memory", 0),
            "db_path":        CHROMA_DIR,
        }
    except Exception as e:
        return {"failure_memory": 0, "scan_memory": 0, "error": str(e)}
