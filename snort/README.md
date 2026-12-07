# ARTEX: Snort 2.9 and Snort 3

> ⚠️ **Use at your own risk.** No warranty and no guarantee of detection. Test in a non-production environment first. See [DISCLAIMER.md](../DISCLAIMER.md).

| Folder | Files | SIDs |
|---|---|---|
| `snort2/` | `artex.rules`, `artex-iocs.rules` (generated) | 9100201–9100207, 9100500+, 9101000+ |
| `snort3/` | `artex.rules`, `artex-iocs.rules` (generated) | 9100301–9100307, 9100500+, 9101000+ |

Same detections as Suricata: user-agents, 4xx burst, `/etc/shadow` or private key in a response,
Chisel tunnel, FBI IPs, DNS and TLS SNI for webhook/OAST services.

## Snort 2.9

```sh
python3 tools/build_iocs.py
sudo cp snort/snort2/artex*.rules /etc/snort/rules/
```
In `snort.conf`:
```
include $RULE_PATH/artex.rules
include $RULE_PATH/artex-iocs.rules
```
Requirements: `http_inspect_server` with `extended_response_inspection` (response rules) and the `ssl` preprocessor (SNI).
```sh
sudo snort -T -c /etc/snort/snort.conf && sudo systemctl restart snort
```

## Snort 3

```sh
sudo cp snort/snort3/artex*.rules /usr/local/etc/rules/
```
In `snort.lua`:
```lua
ips = { include = RULE_PATH .. '/artex.rules', variables = default_variables }
-- or add to an existing "rules = [[ include ... ]]" list, including artex-iocs.rules
```
```sh
snort -c /usr/local/etc/snort/snort.lua -T
```

Rollback: remove the `include` lines and restart or reload.
Blocking (inline): change `alert` to `drop` only on tuned rules.

## Tests

- **Snort 2.9:** rule loading and detection validated with Snort 2.9.20 over simulated traffic (`tests/run_tests.py`).
- **Snort 3:** **not tested** (no Snort 3 binary in the simulation). Validate with `snort -T` before use.
