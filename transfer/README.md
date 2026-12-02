# transfer/

`workspace.tar.gz.enc` — простір організації для першого встановлення (списки, критичні й власні правила, тести з
файлами, налаштування стрічок), **зашифрований** AES-256 (openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -md sha256).
Пароль — не в git: його знає адміністратор.

    sudo deploy/install.sh --company fortuna --ip 10.10.67.10 --import transfer/workspace.tar.gz.enc --import-key ПАРОЛЬ

Загальне (база DocScan, вендори, вибір, рішення) — у шаблоні Hive (internal/hive/template/default), архів для нього
не потрібен.
