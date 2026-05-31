import os
from azure.storage.fileshare import ShareClient, ShareFileClient
from dotenv import load_dotenv

load_dotenv()

AZURE_CONNECTION_STRING = (
    os.getenv("AZURE_CONNECTION_STRING")
    or os.getenv("AZURE_STORAGE_CONNECTION_STRING")
)


def _connection_string() -> str:
    if not AZURE_CONNECTION_STRING:
        raise ValueError(
            "AZURE_CONNECTION_STRING or AZURE_STORAGE_CONNECTION_STRING must be set"
        )
    return AZURE_CONNECTION_STRING


def get_file_from_share(share_name: str, file_path: str) -> str:
    """Download a file from an Azure File Share and return its contents."""
    file_client = ShareFileClient.from_connection_string(
        conn_str=_connection_string(),
        share_name=share_name,
        file_path=file_path
    )
    return file_client.download_file().readall().decode("utf-8", errors="replace")


def list_files_in_share(share_name: str, directory: str = "") -> list:
    """List all files inside a directory of an Azure File Share."""
    share_client = ShareClient.from_connection_string(
        conn_str=_connection_string(),
        share_name=share_name
    )
    directory_client = share_client.get_directory_client(directory)
    items = []
    for item in directory_client.list_directories_and_files():
        items.append({"name": item["name"], "is_directory": item["is_directory"]})
    return items


def get_log_for_execution(share_name: str, failed_step: str) -> str:
    """
    Given an Azure share name and the step that failed,
    fetch the relevant log file for that step.
    """
    log_map = {
        "build":        "build_debug_logs_{eid}/build.log",
        "securityTest": "securityTests.log",
        "deploy":       "deploy/deploy.log",
        "loadTest":     "load-test.log",
        "codeQuality":  "build_debug_logs_{eid}/build.log",
    }

    # For steps where we don't know the execution ID from the share name, try root level
    file_path = log_map.get(failed_step, "build.log")

    # Remove execution ID placeholder if present — caller should resolve it
    file_path = file_path.replace("_{eid}", "")

    try:
        return get_file_from_share(share_name, file_path)
    except Exception as e:
        return f"ERROR: Could not fetch log for step '{failed_step}' from share '{share_name}': {e}"
