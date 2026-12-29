# 02 — Splunk SOC detection lab (SPL)

Searches consume the same synthetic sign-in events as the Sentinel project. They assume a CSV sourcetype with TimeGenerated, UserPrincipalName, IPAddress and ResultType fields.

1. In your authorized personal Splunk instance, upload fixtures/signins.csv with an index called soc_lab and sourcetype soc:signin. Configure TimeGenerated as UTC event time and ensure field extraction.
2. Set the search time picker to include the historical fixture (or All Time). Verify fields before executing the searches.
3. Run [repeated failures](repeated-failures.spl) and [password spray](password-spray.spl). Compare the result sets with the offline reference output.
4. Record true/false positives, then tune lab thresholds. Do not assume all failures signify compromise.

The search rules use fixed buckets; a rolling window can catch adjacent-bucket events. No Splunk instance is connected here, so native execution is pending.

Reference: [Splunk stats command](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.2/search-commands/stats).
