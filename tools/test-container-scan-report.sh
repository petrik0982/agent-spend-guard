#!/usr/bin/env bash
# Independent fixtures for the CI report gate: lower-severity CVEs are reported; any secret or HIGH/CRITICAL CVE fails.
set -euo pipefail
report() {
  jq -n --arg severity "$1" --argjson secret "$2" '{
    Metadata: {ImageConfig: {Env: ["fixture-not-for-public-report"]}},
    Results: [{Target: "mock", Vulnerabilities: [{VulnerabilityID:"MOCK-1",Severity:$severity}],
      Secrets: (if $secret then [{RuleID:"fixture",Severity:"LOW",Match:"fixture-not-for-public-report",Code:"fixture-not-for-public-report"}] else [] end)}]
  }' | jq -e -f tools/container-scan-report.jq
}
for severity in UNKNOWN LOW MEDIUM HIGH CRITICAL; do
  actual=$(report "$severity" false)
  expected=true
  if [[ "$severity" == HIGH || "$severity" == CRITICAL ]]; then expected=false; fi
  jq -e --argjson expected "$expected" '.Gate.passed == $expected and .Gate.vulnerabilities == 1 and .Gate.secrets == 0' <<< "$actual" >/dev/null
done
secret=$(report LOW true)
jq -e '.Gate.passed == false and .Gate.highCritical == 0 and .Gate.secrets == 1 and .Results[0].Secrets[0].RuleID == "fixture"' <<< "$secret" >/dev/null
if grep -q "fixture-not-for-public-report" <<< "$secret"; then
  echo "Unsafe report contains raw fixture data" >&2
  exit 1
fi
for invalid in '{}' '{"Results":[]}' '{"Results":null}'; do
  if jq -e -f tools/container-scan-report.jq <<< "$invalid" >/dev/null 2>&1; then
    echo "Missing result inventory accepted" >&2
    exit 1
  fi
done
echo "PASS: severity gate, all-severity secret gate, report redaction, invalid inventory rejection"
