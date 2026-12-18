# Security policy

Agent Spend Guard holds the rules (and, with the signer, the key) between an AI agent and real money. It is pre-1.0,
has had **no external security audit**, and has only been run on a test network. Read `docs/LIMITS.md` before relying on it.

## Supported versions

| Version | Supported |
|---|---|
| 0.x, latest minor release | yes |
| anything older | no |

Before 1.0, security fixes land only in the latest minor release.

## Reporting a vulnerability

**Please do not open a public issue.** Use GitHub's private reporting: the repository's *Security* tab, then
*Report a vulnerability*. (The maintainer must have *Private vulnerability reporting* switched on under
Settings, Code security; if the button is missing, open a public issue that says only "I have a security report, please
enable private reporting" and nothing else.)

A useful report has: the version or commit, a minimal reproduction (the policy and the request or typed data), what
money could move because of it, and what the attacker needs (a stolen agent token, control of a resource server, and so on).

## What to expect

This is a one-person project; these are intentions, not a contract.

- an acknowledgement within 3 business days;
- a first assessment within 7 days;
- a fix or a written mitigation within 30 days for anything that can move money;
- credit in the advisory unless you prefer not to be named.

## Scope

In scope: bypassing a policy rule or a budget, getting the signer to sign anything other than an EIP-3009
`TransferWithAuthorization` within the agent's policy, leaking a token or the key, forging or silently altering audit
entries, crashing or locking out the signer remotely.

Out of scope: an attacker who already controls the machine that holds the key, problems in the x402 SDK or in a
facilitator (report those upstream), social engineering, findings that need a deliberately weakened configuration
(`allowAnyPayee`, `--ephemeral`, no host rules).

## Known limitations

Documented, so that you do not have to find them yourself: `docs/LIMITS.md` and `docs/THREAT_MODEL.md`.
