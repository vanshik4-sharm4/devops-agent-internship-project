"""
Offline smoke tests.

These tests must run without Splunk, Azure, Cloud Manager Git, or LLM
credentials. They validate the CSV fallback, parser contracts, Pydantic models,
failure history, and deterministic risk rules.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

from analysis.aem_modules import detect_env_references_in_diff, get_changed_modules
from analysis.failure_history import build_failure_history
from analysis.ingest import build_base_bundle
from analysis.risk_rules import compute_rule_scores
from connectors.splunk_csv_reader import (
    get_failed_executions,
    load_failed_steps,
    load_pipeline_list,
    summarize_failures,
)
from models.bundle import AnalysisBundle, ErrorDetail, ExecutionSummary, GitContext
from models.risk_report import RiskReport
from parsers.log_parser import parse_build_log, parse_deploy_log, parse_security_test_log


PIPELINE_CSV = ROOT / "data/splunk_exports/pipelines-list.csv"
FAILED_STEP_CSV = ROOT / "data/splunk_exports/first-failed-steps.csv"

SAMPLE_BUILD_LOG = """
Module not found: Error: Can't resolve '@react-pdf-viewer/core' in '/build_root/build/idfc/idfcfirst-academy/ui.frontend/src/component/NewComicIframe'
BUILD FAILURE
"""

SAMPLE_SECURITY_LOG = """author1
  CRXDE Support - Failed
    WARN - The com.adobe.granite.crx-explorer bundle is active.
"""

SAMPLE_DEPLOY_LOG = """
Config variables are not defined: PUBLISH_IDFC_HOSTNAME_NEW
Syntax error on line 2039 of /etc/httpd/conf.d/rewrites/rewrite-onpremises-migration.conf: RewriteRule: bad flag delimiters
"""


def _load_csv_bundle():
    pipeline_df = load_pipeline_list(str(PIPELINE_CSV))
    failed_steps_df = load_failed_steps(str(FAILED_STEP_CSV))
    merged_df = get_failed_executions(pipeline_df, failed_steps_df)
    summary = summarize_failures(merged_df)
    return pipeline_df, failed_steps_df, merged_df, summary


def test_csv_fallback_has_execution_data():
    pipeline_df, failed_steps_df, merged_df, summary = _load_csv_bundle()

    assert len(pipeline_df) > 0
    assert len(failed_steps_df) > 0
    assert len(merged_df) > 0
    assert len(summary) > 0
    assert "executionId" in pipeline_df.columns


def test_log_parsers_return_pydantic_models():
    build = parse_build_log(SAMPLE_BUILD_LOG)
    assert build.error_type == "missing_npm_module"
    assert "react-pdf-viewer" in build.error_message

    security = parse_security_test_log(SAMPLE_SECURITY_LOG)
    assert security.error_type == "security_failure"
    assert len(security.errors) > 0

    deploy = parse_deploy_log(SAMPLE_DEPLOY_LOG)
    assert deploy.error_type == "missing_env_variable"
    assert len(deploy.errors) >= 1


def test_pydantic_models_accept_minimal_valid_payloads():
    bundle = AnalysisBundle(
        execution_summary=ExecutionSummary(
            total_executions=100,
            finished=7,
            failed_or_error=16,
            cancelled=77,
            success_rate_pct=7.0,
        ),
        failure_patterns=[],
    )
    assert bundle.program_id == "19905"
    assert "summary" in bundle.to_findings_dict()

    report = RiskReport(
        risk_level="High",
        confidence_score=70,
        most_likely_failure_step="build",
        recommended_actions=["Fix npm deps"],
    )
    assert report.risk_level == "High"


def test_aem_module_and_env_detection():
    files = [
        "ui.frontend/src/component/NewComicIframe/index.js",
        "dispatcher/src/conf.d/rewrite-onpremises-migration.conf",
    ]
    modules = get_changed_modules(files)

    assert "ui.frontend" in modules
    assert "dispatcher" in modules
    assert "PUBLISH_IDFC_HOSTNAME_NEW" in detect_env_references_in_diff(
        "PUBLISH_IDFC_HOSTNAME_NEW"
    )


def test_failure_history_and_rule_scores():
    pipeline_df, _, merged_df, summary = _load_csv_bundle()
    errors = [
        ErrorDetail(
            execution_id="1",
            failed_step="build",
            parsed_error={
                "error_type": "missing_npm_module",
                "error_message": "Missing npm package: @react-pdf-viewer/core",
                "module": "NewComicIframe",
            },
        )
    ]
    history = build_failure_history(merged_df, summary, errors, pipeline_df)

    bundle = AnalysisBundle(
        execution_summary=ExecutionSummary(
            total_executions=113,
            finished=8,
            failed_or_error=16,
            cancelled=89,
            success_rate_pct=7.0,
        ),
        failure_history=history,
        git_context=GitContext(
            commit_sha="offline-smoke",
            changed_files=["ui.frontend/src/component/NewComicIframe/index.js"],
            aem_modules_touched=["ui.frontend"],
            diff_excerpt="import from '@react-pdf-viewer/core'",
        ),
    )
    scores = compute_rule_scores(bundle)

    assert scores.build in ("HIGH", "MEDIUM", "LOW")
    assert scores.deploy in ("HIGH", "MEDIUM", "LOW")
    assert len(scores.reasons) > 0


def test_base_bundle_uses_csv_without_logs():
    bundle, _, _, _ = build_base_bundle(fetch_logs=False, include_history=True)

    assert bundle.execution_summary.total_executions > 0
    assert bundle.failure_history is not None


def main() -> None:
    tests = [
        test_csv_fallback_has_execution_data,
        test_log_parsers_return_pydantic_models,
        test_pydantic_models_accept_minimal_valid_payloads,
        test_aem_module_and_env_detection,
        test_failure_history_and_rule_scores,
        test_base_bundle_uses_csv_without_logs,
    ]
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print("ALL OFFLINE SMOKE TESTS PASSED")


if __name__ == "__main__":
    main()
