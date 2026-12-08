# Test fixtures

Small, **synthetic** files committed for tests. They are not real logs.

| File | Contents |
|---|---|
| `cloudtrail_sample.json` | 12 hand-written CloudTrail records in the S3 delivery format (`{"Records": [...]}`). Covers every identity type (IAMUser, AssumedRole, Root, AWSService, AnonymousPrincipal, AWSAccount, FederatedUser), an `AccessDenied` error, NUL characters in attacker-controlled fields, a record without `eventID`, and two invalid records (no `eventTime`; no `eventName`). Expected result: 10 normalised, 2 rejected. |

Conventions: account `123456789012` is AWS's documentation example account, IPs come from
the documentation ranges (`198.51.100.0/24`, `203.0.113.0/24`, RFC 5737), and access key IDs
are deliberately not valid key formats.
