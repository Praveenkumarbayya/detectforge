import json
from pathlib import Path
import pytest
from detectforge import loader, evaluator, hunt

RULES = loader.load_rules("rules")

@pytest.mark.parametrize("rule", RULES, ids=lambda r: r["_stem"])
def test_rule_quality_gate(rule):
    assert loader.lint(rule) == []

@pytest.mark.parametrize("rule", RULES, ids=lambda r: r["_stem"])
def test_rule_detects_attack_and_ignores_benign(rule):
    spec = json.loads(Path(f"tests/data/{rule['_stem']}.json").read_text())
    assert spec["should_match"], "every rule needs at least one true-positive sample"
    assert all(evaluator.matches(rule, e) for e in spec["should_match"])
    assert not any(evaluator.matches(rule, e) for e in spec["should_not_match"])

def test_no_false_positives_on_benign_corpus():
    events = [json.loads(l) for l in Path("tests/data/benign_corpus.jsonl").read_text().splitlines() if l.strip()]
    assert hunt.replay(RULES, events) == []

def test_ransomware_scenario_is_correlated_into_one_multistage_incident():
    events = [json.loads(l) for l in Path("data/scenarios/ransomware_chain.jsonl").read_text().splitlines() if l.strip()]
    inc = hunt.correlate(hunt.replay(RULES, events))
    assert inc[0]["host"] == "WS-042" and inc[0]["multi_stage"] and inc[0]["score"] >= 50

def test_all_rules_compile_to_splunk_and_kql():
    from detectforge import convert
    for r in RULES:
        assert convert.to_splunk(r) and "| where" in convert.to_kql(r)

def test_aggregation_conditions_fail_loudly():
    rule = {"detection": {"sel": {"a": 1}, "condition": "sel | count() > 5"}}
    with pytest.raises(NotImplementedError):
        evaluator.matches(rule, {"a": 1})

def test_importer_sanitises_and_appends(tmp_path):
    from detectforge import importer
    f = tmp_path / "e.json"
    f.write_text(json.dumps({"result": {"Computer": "REALHOST", "User": "REALHOST\\bob", "Image": "C:\\Users\\bob\\x.exe",
                                        "CommandLine": "x.exe bob", "junk": 1}}))
    ev = importer.sanitise(importer.read_events(f), ["bob"])
    assert ev == [{"Image": "C:\\Users\\user\\x.exe", "CommandLine": "x.exe user", "User": "LAB\\user", "Computer": "WS-001"}]
    p = importer.add_to_tests("demo", ev, "should_match", tmp_path)
    assert json.loads(p.read_text())["should_match"] == ev

def test_splunk_alerts_cover_every_windows_rule():
    from detectforge import convert
    conf, skipped = convert.to_splunk_savedsearches(RULES)
    win = [r for r in RULES if r["logsource"].get("product") == "windows"]
    assert conf.count("\n[DetectForge - ") + conf.startswith("[") == len(win)
    assert all(r["logsource"].get("product") != "windows" for r in RULES if r["_stem"] in skipped)
    for line in conf.splitlines():  # conf values must be single-line, searches must be index-scoped
        if line.startswith("search = "):
            assert line.startswith("search = index=sysmon EventCode=1 ")
    assert "dispatch.index_earliest = -5m@m" in conf and "alert.track = 1" in conf

def test_native_detections_pass_lint_and_compile():
    from detectforge import native, convert
    nat = native.load_native("detections_native")
    assert nat, "expected at least one native detection"
    for d in nat:
        assert native.lint(d) == [], d["_stem"]
    conf, _ = convert.to_splunk_savedsearches([], nat)
    bf = conf.split("[DetectForge - Windows Brute Force")[1]
    assert "where failures >= 10 OR distinct_users >= 5" in bf          # thresholds substituted
    assert "alert.suppress.fields = host,src_ip" in bf and "alert.digest_mode = 0" in bf

def test_native_lint_catches_bad_threshold():
    from detectforge import native
    d = {"title": "x", "id": "925dfa64-6a35-4a6e-88ea-e958a77df4c3", "kind": "splunk_native", "description": "x",
         "level": "low", "tags": ["attack.t1110"], "falsepositives": ["x"], "schedule": {"cron": "* * * * *"},
         "search": "index=x | where c > {missing}"}
    assert any("undefined threshold" in e for e in native.lint(d))

def test_importer_keeps_shared_profile_paths():
    # Regression: real lab telemetry. C:\Users\Public is not personal data and rules depend on it.
    from detectforge import importer
    ev = importer.sanitise([{
        "Image": "C:\\Windows\\System32\\rundll32.exe",
        "CommandLine": "\"C:\\WINDOWS\\system32\\rundll32.exe\" C:\\Users\\Public\\x.dll,Run C:\\Users\\alice\\AppData\\y.dll",
    }])
    assert ev[0]["CommandLine"] == "\"C:\\WINDOWS\\system32\\rundll32.exe\" C:\\Users\\Public\\x.dll,Run C:\\Users\\user\\AppData\\y.dll"

def test_sentinel_templates_cover_windows_rules_and_resolve_the_parser():
    from detectforge import sentinel
    win = [r for r in RULES if r["logsource"].get("product") == "windows"]
    res = sentinel.rules_template(RULES)["resources"]
    assert {x["name"] for x in res} == {r["id"] for r in win}
    infra = {x["type"].split("/", 1)[1]: x for x in sentinel.infra_template()["resources"]}
    assert infra["workspaces/savedSearches"]["properties"]["functionAlias"] == "SysmonProcessCreate"
    cols = {c["name"] for c in infra["workspaces/tables"]["properties"]["schema"]["columns"]}
    for x in res:
        p = x["properties"]
        assert p["query"].startswith("SysmonProcessCreate\n") and p["tactics"] and p["techniques"]
        assert all(m["columnName"] in cols for e in p["entityMappings"] for m in e["fieldMappings"])
    for r in win:  # every field a rule reads must exist in the uploaded table
        for sel in r["detection"].values():
            for d in (sel if isinstance(sel, list) else [sel]):
                if isinstance(d, dict):
                    assert {k.split("|")[0] for k in d} <= cols, r["_stem"]

def test_sentinel_replay_triggers_each_rule_and_only_on_malicious_samples():
    from detectforge import sentinel
    rows = sentinel.replay_from_tests(RULES)
    for r in sentinel.deployable(RULES):
        own = [e for e in rows if e["Sample"].startswith(r["_stem"] + "/")]
        assert own and all(evaluator.matches(r, e) == e["Sample"].endswith("/should_match") for e in own), r["_stem"]

def test_sentinel_replay_from_lab_csv_keeps_the_real_value(tmp_path):
    from detectforge import sentinel
    f = tmp_path / "p.csv"
    f.write_text('time_utc,User,Image,CommandLine\n2026-12-20 17:07:01,"NOT_TRANSLATED\nLAB\\user",C:\\a.exe,a.exe /x\n', encoding="utf-8")
    assert sentinel.replay_from_csv(f)[0] == {
        "Computer": "WIN-LAB", "User": "LAB\\user", "Image": "C:\\a.exe", "CommandLine": "a.exe /x", "ParentImage": "",
        "ParentCommandLine": "", "OriginalFileName": "", "Sample": "lab", "EventTime": "2026-12-20T17:07:01Z"}
