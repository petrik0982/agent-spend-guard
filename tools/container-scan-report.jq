# Public CI evidence: preserve all vulnerability/secret finding counts and IDs, not image Env/history or secret snippets.
if (.Results | type) != "array" or (.Results | length) == 0 then error("missing Trivy result inventory") else
  {SchemaVersion, CreatedAt, ArtifactName, ArtifactType,
   Metadata: (.Metadata | {OS, ImageID, RepoDigests}),
   Results: [.Results[] | {Target, Class, Type,
     Vulnerabilities: [(.Vulnerabilities // [])[] | {VulnerabilityID, PkgName, InstalledVersion, FixedVersion, Severity, Status, PrimaryURL, Title}],
     Secrets: [(.Secrets // [])[] | {RuleID, Category, Severity, StartLine, EndLine}]}]}
end
| .Gate = {
    vulnerabilities: ([.Results[].Vulnerabilities[]] | length),
    highCritical: ([.Results[].Vulnerabilities[] | select(.Severity == "HIGH" or .Severity == "CRITICAL")] | length),
    secrets: ([.Results[].Secrets[]] | length)
  }
| .Gate.passed = (.Gate.highCritical == 0 and .Gate.secrets == 0)
