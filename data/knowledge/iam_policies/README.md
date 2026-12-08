# Sample IAM policies

Policies the access agent compares with real CloudTrail usage.

| File | Identity | Provenance |
|---|---|---|
| `flaws_Level6_MySecurityAudit.json` | `arn:aws:iam::811596193553:user/Level6` (flaws.cloud) | The CTF's level 6 walkthrough shows `Level6` with a customer-managed copy of AWS's **SecurityAudit** policy (`MySecurityAudit`) and `list_apigateways`. The copy's exact 2017 content is not public, so this file is the *current* AWS managed `SecurityAudit` (version v95, 2026-11-13, via the MAMIP archive of AWS managed policies). It grants more actions than the 2017 version did, which inflates the measured reduction; see EVALUATION.md. |
| `flaws_Level6_list_apigateways.json` | same | As shown in the flaws.cloud level 6 walkthrough: `apigateway:GET` on the us-west-2 REST APIs. |
