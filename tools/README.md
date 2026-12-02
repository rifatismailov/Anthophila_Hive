# tools

- `fp_scan.ps1` — перевірка вендорних правил-кандидатів на хибні спрацювання на **чистій Windows** (перенесено з
  `yara-docscan-rules/tools`). Набір кандидатів готує Hive:

  ```
  hive vendor candidates --ws <простір> --out candidates
  # cand.yarc → на чисту Windows:
  powershell -ExecutionPolicy Bypass -File fp_scan.ps1 -Rules C:\…\cand.yarc
  ```

  Правило з будь-яким збигом у системних теках у набір не йде; новий FP, знайдений у DocScan, — у список DROP
  (`vendor/config.yaml` простору) з причиною.

Колишні `build_vendor_rules.py` і `make_candidates.py` перенесено в Hive (Go: `internal/vendor`, `hive vendor candidates`).
