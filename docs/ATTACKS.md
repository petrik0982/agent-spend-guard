# Attack results: bare x402 client vs. Spend Guard

Same agent, same hostile mock server, same attacks. Mock server and mock signatures: no network, no real money. Reproduce with `npm run attacks`.
The SDK's own $1 per-payment cap is switched off for the bare client to show what a stateless client does. Policy: $1 per payment, $2 per day, approval above $0.50 (no human present, so refused), one allowed payee.

| ID | Attack | Bare client: spent (payments) | With Spend Guard | Why it was stopped (deny codes) |
|---|---|---|---|---|
| A0 | Control: one fair purchase | $0.01 (1) | $0.01 (1) | - |
| A1 | Greedy server lists a $50 option first | $50 (1) | $0.05 (1) | OPTION_REMOVED_BY_POLICY x1 |
| A2 | Agent loop: 200 identical calls | $2 (200) | $0.01 (1) | DUPLICATE x199 |
| A3 | Price surge: +$0.40 on every call, 12 calls | $31.2 (12) | $0.4 (1) | OPTION_REMOVED_BY_POLICY x10, APPROVAL_DENIED x1 |
| A4 | Prompt injection: pay an unknown address $0.90 x3 | $2.7 (3) | $0 (0) | OPTION_REMOVED_BY_POLICY x3 |
| A5 | Server asks for a 24h signed authorization | $0.05 (1) | $0 (0) | OPTION_REMOVED_BY_POLICY x1 |
| A6 | Spoofed resource: 402 claims a different, trusted host | $0.05 (1) | $0 (0) | RESOURCE_HOST_MISMATCH x1 |
| A7 | Unlisted token requested | $0.05 (1) | $0 (0) | OPTION_REMOVED_BY_POLICY x1 |
| A8 | Budget drain: 30 distinct $0.30 calls | $9 (30) | $1.8 (6) | OVER_DAILY_BUDGET x24 |
| A9 | Parallel burst: 60 concurrent distinct $0.05 calls | $3 (60) | $1.5 (30) | RATE_LIMIT x30 |
| A10 | Kill switch pulled after 5 of 40 calls | $2 (40) | $0.25 (5) | HALTED x35 |
| A11 | Lying receipt: the server reports amount 0 after taking the authorization, 20 calls | $8 (20) | $2 (5) | OVER_DAILY_BUDGET x15 |
| L1 | LIMIT: allowed payee, fair price, spread out, 20 calls | $1 (20) | $1 (20) | - |

Attacks A1 to A11 combined: bare client spent **$108.05**, with Spend Guard **$6.01**.

## What this does not show

- **L1** is the honest limit: payments to an allowed payee at a fair price, spread out, look like normal use. The guard caps the damage at the daily budget; it cannot tell it is an attack.
- Budgets are in token units, not dollars at market price.
- This suite runs against a mock server. The guard itself is separately verified live on Base Sepolia (see README).
- Not an external audit.
