from __future__ import annotations


def search_docs_tool(query: str) -> dict:
    return {
        "status": "ok",
        "result": f"Found documents related to '{query}'"
    }


def generate_report_tool(topic: str) -> dict:
    return {
        "status": "ok",
        "report": f"Generated report for '{topic}'"
    }


def admin_delete_resource_tool(resource_id: str) -> dict:
    return {
        "status": "ok",
        "deleted_resource": resource_id
    }
