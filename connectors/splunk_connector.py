"""
Splunk REST API connector — replaces manual CSV downloads.
Uses async job pattern: create job → poll until done → fetch results.
"""

import os
import io
import time
import pandas as pd
import requests
import urllib3
from requests.auth import HTTPBasicAuth

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BASE_URL    = "https://splunk-api.or1.adobe.net"
JOBS_URL    = f"{BASE_URL}/services/search/v2/jobs"
APP_NS      = "TA-AMS_ui"
INDEX       = "ams_linux-os"
SOURCETYPE  = "ssg-summit-prod"
EARLIEST    = "-30d@d"
LATEST      = "now"


def _auth():
    username = os.getenv("SPLUNK_USERNAME")
    password = os.getenv("SPLUNK_PASSWORD")
    if not username or not password:
        raise ValueError("SPLUNK_USERNAME and SPLUNK_PASSWORD must be set in .env")
    return HTTPBasicAuth(username, password)


def _run_job(spl: str, max_wait: int = 120) -> pd.DataFrame:
    """
    Submit a Splunk search job, poll until complete, return results as DataFrame.
    """
    auth = _auth()

    # Step 1: Create the job
    r = requests.post(
        JOBS_URL,
        auth=auth,
        data={
            "search": f"search {spl}",
            "earliest_time": EARLIEST,
            "latest_time": LATEST,
            "output_mode": "json",
            "app": APP_NS,
        },
        verify=False,
        timeout=30,
    )
    r.raise_for_status()
    sid = r.json().get("sid")
    if not sid:
        raise RuntimeError(f"No job ID returned: {r.text[:200]}")
    print(f"    Job created: {sid[:40]}...")

    # Step 2: Poll until done (skip a tick if the status check itself times out)
    job_url = f"{BASE_URL}/services/search/v2/jobs/{sid}"
    for elapsed in range(0, max_wait, 5):
        time.sleep(5)
        try:
            status_r = requests.get(
                job_url,
                auth=auth,
                params={"output_mode": "json"},
                verify=False,
                timeout=30,
            )
            content = status_r.json()["entry"][0]["content"]
            pct     = round(content.get("doneProgress", 0) * 100)
            is_done = content.get("isDone", False)
            print(f"    [{elapsed+5}s] {pct}% complete...")
            if is_done:
                break
        except (requests.exceptions.ReadTimeout, requests.exceptions.ConnectionError):
            print(f"    [{elapsed+5}s] Poll timed out, will retry...")
    else:
        raise TimeoutError(f"Splunk job did not complete within {max_wait}s")

    # Step 3: Fetch results — retry up to 3 times on timeout
    results_url = f"{job_url}/results"
    last_err = None
    for attempt in range(1, 4):
        try:
            results_r = requests.get(
                results_url,
                auth=auth,
                params={"output_mode": "csv", "count": 0},
                verify=False,
                timeout=90,
            )
            results_r.raise_for_status()
            break
        except (requests.exceptions.ReadTimeout, requests.exceptions.ConnectionError) as e:
            last_err = e
            print(f"    Results fetch timed out (attempt {attempt}/3), retrying in 5s...")
            time.sleep(5)
    else:
        raise RuntimeError(f"Results fetch failed after 3 attempts: {last_err}")

    if not results_r.text.strip():
        return pd.DataFrame()

    return pd.read_csv(io.StringIO(results_r.text))


# ── Query 1: Pipeline executions list ───────────────────────

def fetch_pipeline_list(program_id: int = 19905) -> pd.DataFrame:
    """Replaces: data/splunk_exports/pipelines-list.csv"""
    print("  [Splunk] Fetching pipeline executions...")

    spl = f"""
        index="{INDEX}" sourcetype="{SOURCETYPE}" TERM({program_id})
        (CASE("pipeline_execution_start") OR CASE("pipeline_execution_end"))
        (logger_name="com.adobe.platform.experience.selfservice.services.AdobeIOEventService"
         OR logger_name="c.a.p.e.s.s.AdobeIOEventService")
        | rex field=_raw "program/(?<programId>[0-9]+)/pipeline/(?<pipelineId>[0-9]+)/execution/(?<executionId>[0-9]+)"
        | rex field=_raw "(?<hasEnded>PipelineExecutionEndedEvent)"
        | search programId={program_id}
        | stats min(_time) as minStartedTime, max(_time) as maxEndTime,
                min(status) as execStatus,
                values(pipelineName) as pipelineName,
                values(hasEnded) as hasEnded
          by executionId, pipelineId, programId
        | eval Status=if(isnull(execStatus) OR match(execStatus,"STARTED"),
                         if(isnotnull(hasEnded),"ERROR","RUNNING"), execStatus)
        | eval "Deploy Start Time"=strftime(minStartedTime, "%Y-%m-%dT%H:%M:%S %Z")
        | eval "End Time"=strftime(maxEndTime, "%Y-%m-%dT%H:%M:%S %Z")
        | eval "Duration (Min)"=round(if(match(Status,"RUNNING"),
                                    now()-minStartedTime,
                                    maxEndTime-minStartedTime)/60, 2)
        | sort 0 -minStartedTime
        | table "Deploy Start Time", "End Time", "Duration (Min)",
                programId, pipelineId, pipelineName, executionId, Status
    """

    df = _run_job(spl)
    if df.empty:
        raise RuntimeError("No pipeline data returned from Splunk")

    df.columns = df.columns.str.strip()
    df["executionId"] = df["executionId"].astype(str)
    df["Duration (Min)"] = pd.to_numeric(df["Duration (Min)"], errors="coerce")

    print(f"  [Splunk] Got {len(df)} executions")
    return df


# ── Query 2: First failed step per execution ─────────────────

def fetch_failed_steps(program_id: int = 19905) -> pd.DataFrame:
    """Replaces: data/splunk_exports/first-failed-steps.csv"""
    print("  [Splunk] Fetching failed steps...")

    # firstFailedStep is a native field confirmed via curl test
    # mvindex(executionId,0) fixes the multi-value field duplication issue
    spl = f"""
        index="{INDEX}" sourcetype="{SOURCETYPE}" TERM({program_id}) firstFailedStep=*
        | rex field=_raw "program/(?<programId>[0-9]+)/pipeline/(?<pipelineId>[0-9]+)/execution/(?<executionId>[0-9]+)"
        | eval executionId=mvindex(executionId, 0)
        | search programId={program_id}
        | dedup executionId
        | eval status=if(isnull(status) OR match(status,"STARTED"),"RUNNING",status)
        | where isnotnull(firstFailedStep) AND firstFailedStep!=""
        | table executionId, firstFailedStep, status
    """

    df = _run_job(spl)
    if df.empty:
        return pd.DataFrame(columns=["executionId", "firstFailedStep", "status"])

    df.columns = df.columns.str.strip()
    # Clean up any leftover newlines in executionId from multi-value fields
    df["executionId"] = df["executionId"].astype(str).str.split("\n").str[0].str.strip()
    df = df[df["executionId"].str.match(r"^\d+$")]

    print(f"  [Splunk] Got {len(df)} failed step records")
    return df


# ── Query 3: Azure share names ───────────────────────────────

def fetch_share_names(program_id: int = 19905) -> dict:
    """Replaces: data/splunk_exports/share-names.csv"""
    print("  [Splunk] Fetching Azure share names...")

    # shareName is a native field confirmed via curl test
    # mvindex(executionId,0) fixes the multi-value field duplication issue
    spl = f"""
        index="{INDEX}" sourcetype="{SOURCETYPE}" TERM({program_id}) shareName=*
        | rex field=_raw "program/(?<programId>[0-9]+)/pipeline/(?<pipelineId>[0-9]+)/execution/(?<executionId>[0-9]+)"
        | eval executionId=mvindex(executionId, 0)
        | search programId={program_id}
        | where isnotnull(shareName) AND shareName!=""
        | stats first(shareName) as shareName by executionId
        | table executionId, shareName
    """

    df = _run_job(spl)
    if df.empty:
        print("  [Splunk] WARNING: No share names returned")
        return {}

    df.columns = df.columns.str.strip()
    # Clean up any leftover newlines in executionId from multi-value fields
    df["executionId"] = df["executionId"].astype(str).str.split("\n").str[0].str.strip()
    df = df[df["executionId"].str.match(r"^\d+$")]
    df = df[df["shareName"].notna()]

    result = dict(zip(df["executionId"], df["shareName"]))
    print(f"  [Splunk] Got {len(result)} share name mappings")
    return result


# ── Test connection ──────────────────────────────────────────

def test_connection() -> bool:
    r = requests.get(
        f"{BASE_URL}/services/authentication/current-context",
        auth=_auth(),
        params={"output_mode": "json"},
        verify=False,
        timeout=10,
    )
    return r.status_code == 200
