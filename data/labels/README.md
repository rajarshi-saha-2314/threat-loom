# Labels: how ground truth is produced

The flaws.cloud CloudTrail logs carry **no labels**, and they cannot be labelled reliably by hand:

* they are anonymised (IPs, keys and account IDs replaced), so threat-intel matching is impossible;
* most of the traffic is CTF players abusing deliberately leaked keys, so "real" does not mean "benign".

ThreatLoom therefore labels by **attack injection** (`src/threatloom/ml/labels.py`, run by
`make dataset`). Realistic attack sequences, modelled on MITRE ATT&CK cloud techniques and the
Stratus Red Team catalogue, are written into the real event stream. Each one is hosted on a real
identity during an hour when that identity was really active. The unit of labelling is the
**identity-hour window** `(identity_key, window_start)` used by the features:

| label | meaning |
|---|---|
| 1 | the window contains at least one injected attack event |
| 0 | no injected attack. This **includes real CTF probing**, so some "negatives" are genuinely malicious. Measured precision is therefore a *lower bound*. |

## Scenarios

Seed 42 and 800 attacks are the defaults (`python -m threatloom.ml.dataset --seed 42 --n-attacks 800`).

| Scenario | MITRE ATT&CK | What the attacker does | Attacks | Positive windows |
|---|---|---|---|---|
| `recon_burst` | T1087.004, T1580, T1526 | 25–120 discovery calls across many regions, 30–80% denied | 208 | 249 |
| `privilege_escalation` | T1098.003, T1098.001 | discovery, then `CreatePolicyVersion`/`AttachUserPolicy`/`PutUserPolicy`, then `CreateAccessKey` | 119 | 134 |
| `persistence_backdoor_user` | T1136.003, T1098.001 | creates a user, a login profile and an access key; the **new backdoor identity** is then used 1–48 h later | 120 | 286 |
| `defense_evasion` | T1562.008, T1562.001 | inspects CloudTrail/GuardDuty/Config, then `StopLogging`/`DeleteTrail`/`DeleteDetector` | 79 | 76 |
| `cryptomining` | T1496, T1098.004 | `RunInstances`/`CreateKeyPair`/security-group changes in regions the identity has never used | 127 | 156 |
| `s3_exfiltration` | T1530, T1537 | bucket enumeration, then `PutBucketPolicy`/`PutBucketAcl` to open a bucket | 68 | 64 |
| `credential_access_low_and_slow` | T1552, T1555.006 | 2–5 calls to `GetSecretValue`/`GetParameters` spread over 20–59 minutes, using the **victim's own user agent and home region** | 79 | 101 |

An attack can span two windows, and a backdoor user adds windows of its own, so there are
more positive windows (1,066) than attacks (800). Some attacks share a window with an earlier
attack on the same identity.

## Design choices that keep the evaluation honest

* **Mixed, not separate:** attack events share windows with the victim's real activity, so
  models cannot just detect "an identity that only does attacks".
* **Varied difficulty:** volume, error rate, regions and user agents vary by scenario. The
  low-and-slow scenario is deliberately hard to tell apart from a quiet normal hour.
* **Time-based split:** attacks are spread uniformly over 2017-02 → 2020-10. Windows are then
  split chronologically 70/15/15 (train / validation / test), so models are always evaluated
  on a later period than they were trained on, with no shuffling across time.
* **Thresholds chosen on validation:** alert thresholds come from the validation period
  (80% recall) and are applied unchanged to the test period.
* **Reproducible:** injection is seeded, and the injected attacks are saved to
  `data/processed/injected_attacks.parquet` for inspection.

## Resulting dataset (seed 42, measured)

| split | windows | attack windows | rate | period |
|---|---|---|---|---|
| train | 39,146 | 713 | 1.82% | 2017-02-12 → 2019-10-01 |
| val | 8,389 | 164 | 1.95% | 2019-10-01 → 2020-04-08 |
| test | 8,389 | 189 | 2.25% | 2020-04-08 → 2020-10-07 |
| total | 55,924 | 1,066 | 1.91% | 455 identities (336 real + backdoor users) |

## Limitations

* The injected attacks are synthetic. Their shapes are realistic, but they come from the
  author's model of these techniques, so the scores measure how well the detectors find
  *these* patterns, not real-world recall.
* Real malicious activity in the background is labelled 0. This understates precision, and
  the supervised model may learn to ignore real attack patterns that look like the CTF noise.
* The planned `scripts/demo_attack.py` (Phase 10, sandbox account, only with approval) will
  replay the same scenarios against a live account, as an end-to-end check on real CloudTrail.

Raw label files (anything else in this folder) are git-ignored; regenerate them with `make dataset`.
