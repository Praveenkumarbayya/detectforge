"""Build deployable Microsoft Sentinel content: ARM templates, the SysmonProcessCreate parser and replay events.

`python -m detectforge sentinel` writes to out/sentinel/deploy/:
  infra.json   workspace + Sentinel + custom table + upload rule (DCR) + SysmonProcessCreate function
  rules.json   every Windows process-creation rule as a scheduled analytics rule
  replay.json  the sanitised test events (malicious and benign), to prove the rules fire and stay quiet
Deploy them with lab/sentinel/deploy.sh.
"""
from __future__ import annotations
import csv, json
from pathlib import Path
from . import convert
from .loader import techniques, tactics

TABLE = "DetectForgeSysmon_CL"
STREAM = "Custom-DetectForgeSysmon"
FIELDS = ["Computer", "User", "Image", "CommandLine", "ParentImage", "ParentCommandLine", "OriginalFileName", "Sample"]
# TimeGenerated is the upload time, so scheduled rules see replayed events. EventTime keeps the original time.
TRANSFORM = "source | extend TimeGenerated = now()"
PARSER = f"{TABLE}\n| project TimeGenerated, EventTime, {', '.join(FIELDS)}"
_SCHEMA = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"
_WS = "[resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName'))]"
_PARAM = {"workspaceName": {"type": "string", "defaultValue": "detectforge-law"}}


def deployable(rules) -> list[dict]:
    """Rules whose telemetry the lab collects. Same choice as the Splunk deploy step."""
    return sorted((r for r in rules if convert.splunk_base(r)), key=lambda r: r["_stem"])


def infra_template() -> dict:
    text = [{"name": f, "type": "string"} for f in FIELDS]
    table = f"[resourceId('Microsoft.OperationalInsights/workspaces/tables', parameters('workspaceName'), '{TABLE}')]"
    dcr = "resourceId('Microsoft.Insights/dataCollectionRules', 'detectforge-dcr')"
    return {
        "$schema": _SCHEMA, "contentVersion": "1.0.0.0",
        "parameters": {**_PARAM, "location": {"type": "string", "defaultValue": "[resourceGroup().location]"}},
        "resources": [
            {"type": "Microsoft.OperationalInsights/workspaces", "apiVersion": "2022-10-01",
             "name": "[parameters('workspaceName')]", "location": "[parameters('location')]",
             "properties": {"sku": {"name": "PerGB2018"}, "retentionInDays": 30,
                            "workspaceCapping": {"dailyQuotaGb": 1}}},
            {"type": "Microsoft.SecurityInsights/onboardingStates", "apiVersion": "2024-03-01", "name": "default",
             "scope": f"[concat('Microsoft.OperationalInsights/workspaces/', parameters('workspaceName'))]",
             "dependsOn": [_WS], "properties": {}},
            {"type": "Microsoft.OperationalInsights/workspaces/tables", "apiVersion": "2022-10-01",
             "name": f"[concat(parameters('workspaceName'), '/{TABLE}')]", "dependsOn": [_WS],
             "properties": {"schema": {"name": TABLE, "columns": [
                 {"name": "TimeGenerated", "type": "datetime"}, {"name": "EventTime", "type": "datetime"}, *text]}}},
            {"type": "Microsoft.OperationalInsights/workspaces/savedSearches", "apiVersion": "2020-08-01",
             "name": "[concat(parameters('workspaceName'), '/SysmonProcessCreate')]", "dependsOn": [table],
             "properties": {"category": "DetectForge", "displayName": "SysmonProcessCreate",
                            "functionAlias": "SysmonProcessCreate", "query": PARSER, "version": 2}},
            {"type": "Microsoft.Insights/dataCollectionRules", "apiVersion": "2023-03-11", "name": "detectforge-dcr",
             "location": "[parameters('location')]", "kind": "Direct", "dependsOn": [table],
             "properties": {
                 "streamDeclarations": {STREAM: {"columns": [{"name": "EventTime", "type": "datetime"}, *text]}},
                 "destinations": {"logAnalytics": [{"workspaceResourceId": _WS, "name": "law"}]},
                 "dataFlows": [{"streams": [STREAM], "destinations": ["law"], "transformKql": TRANSFORM,
                                "outputStream": f"Custom-{TABLE}"}]}},
        ],
        "outputs": {
            "dcrId": {"type": "string", "value": f"[{dcr}]"},
            "immutableId": {"type": "string", "value": f"[reference({dcr}, '2023-03-11').immutableId]"},
            "endpoint": {"type": "string", "value": f"[reference({dcr}, '2023-03-11').endpoints.logsIngestion]"}},
    }


def rules_template(rules) -> dict:
    resources = []
    for r in deployable(rules):
        resources.append({
            "type": "Microsoft.SecurityInsights/alertRules", "apiVersion": "2024-03-01", "name": r["id"],
            "scope": "[concat('Microsoft.OperationalInsights/workspaces/', parameters('workspaceName'))]",
            "kind": "Scheduled",
            "properties": {
                "displayName": f"DetectForge - {r['title']}", "description": " ".join(r["description"].split()),
                "severity": convert._SEV[r["level"]], "enabled": True, "query": convert.to_kql(r),
                "queryFrequency": "PT15M", "queryPeriod": "PT15M", "triggerOperator": "GreaterThan",
                "triggerThreshold": 0, "suppressionEnabled": False, "suppressionDuration": "PT1H",
                "tactics": [convert._TACTIC[t] for t in tactics(r) if t in convert._TACTIC],
                "techniques": sorted({t.split(".")[0] for t in techniques(r)}),
                "entityMappings": [
                    {"entityType": "Host", "fieldMappings": [{"identifier": "HostName", "columnName": "Computer"}]},
                    {"entityType": "Process",
                     "fieldMappings": [{"identifier": "CommandLine", "columnName": "CommandLine"}]}],
            }})
    return {"$schema": _SCHEMA, "contentVersion": "1.0.0.0", "parameters": _PARAM, "resources": resources}


def _row(event: dict, sample: str) -> dict:
    return {**{f: str(event.get(f) or "") for f in FIELDS}, "Computer": event.get("Computer") or "WS-001",
            "Sample": sample, **({"EventTime": event["EventTime"]} if event.get("EventTime") else {})}


def replay_from_tests(rules, tests="tests/data") -> list[dict]:
    """Sanitised samples, labelled '<rule>/should_match' or '<rule>/should_not_match' so results can be checked."""
    rows = []
    for r in deployable(rules):
        spec = json.loads((Path(tests) / f"{r['_stem']}.json").read_text(encoding="utf-8"))
        for kind in ("should_match", "should_not_match"):
            rows += [_row(e, f"{r['_stem']}/{kind}") for e in spec[kind]]
    return rows


def replay_from_csv(path) -> list[dict]:
    """Rows from lab/collect-evidence.ps1's 02_processes.csv, for hunting your own case in KQL. Not sanitised."""
    rows = []
    with open(path, encoding="utf-8-sig", newline="") as f:
        for r in csv.DictReader(f):
            e = {k: (v or "").replace("\r", "").split("\n")[-1].strip() for k, v in r.items() if k}
            e["EventTime"] = e.get("time_utc", "").replace(" ", "T") + "Z" if e.get("time_utc") else ""
            e["Computer"] = "WIN-LAB"
            rows.append(_row(e, "lab"))
    return rows


def export(rules, out="out", tests="tests/data") -> dict:
    d = Path(out, "sentinel", "deploy"); d.mkdir(parents=True, exist_ok=True)
    content = {"infra.json": infra_template(), "rules.json": rules_template(rules),
               "replay.json": replay_from_tests(rules, tests)}
    for name, data in content.items():
        (d / name).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return {"rules": len(content["rules.json"]["resources"]), "events": len(content["replay.json"]), "dir": d}
