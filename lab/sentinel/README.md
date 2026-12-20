# DetectForge in Microsoft Sentinel

Deploys a workspace, Sentinel, the `SysmonProcessCreate` parser and 17 analytics rules, then replays sanitised
Sysmon events so you can watch the rules raise incidents. The two Linux rules and the native brute-force detection are not
included: the lab collects no Linux logs, and the brute-force detection is written for Splunk.

**Status:** templates are generated and unit-tested offline. Not yet deployed to a live Azure subscription.

## Cost
A new Sentinel workspace is free for 31 days up to 10 GB a day
([Microsoft](https://learn.microsoft.com/en-us/azure/sentinel/billing)). This upload is a few kilobytes and the template
caps the workspace at 1 GB a day. Set a budget alert in **Cost Management** first, and delete everything when finished.

## Steps
1. Sign in at https://portal.azure.com and open **Cloud Shell** (the `>_` icon) in **Bash** mode.
2. Deploy:
   ```bash
   git clone https://github.com/Praveenkumarbayya/detectforge.git && cd detectforge && bash lab/sentinel/deploy.sh
   ```
3. In Sentinel's **Logs**, check that the data arrived:
   ```kusto
   SysmonProcessCreate | summarize Events = count() by Sample
   ```
4. After the next rule run (up to 15 minutes, plus a few for processing), open **Incidents**.
5. Investigate one incident: open the entities, read the command line, set a severity and status, and write a closing comment.
   Take a screenshot of the incident and of the rules list.
6. Delete everything: `bash lab/sentinel/deploy.sh delete`

## Hunt your own case in KQL
On your PC: `python -m detectforge sentinel --events <path to 02_processes.csv>`. This writes `sentinel-replay.json` next to
the CSV. It holds real host and user names, so do not commit it. Upload it through Cloud Shell's file button, then:
```bash
bash lab/sentinel/deploy.sh upload ~/sentinel-replay.json
```
Use `EventTime` for the original time. `TimeGenerated` is the upload time.
