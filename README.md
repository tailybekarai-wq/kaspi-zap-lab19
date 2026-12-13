# kaspi-zap-lab19 — DevSecOps: OWASP ZAP + GitHub Actions

![ZAP](https://github.com/tailybekarai-wq/kaspi-zap-lab19/actions/workflows/zap.yml/badge.svg)

19-зертханалық жұмыс («Талдау, тестілеу және түзету қосымшалары», Дәріс 12).

* `app/kaspi_secure_server.py` — Kaspi Demo Secure оқу сайты (нақты Kaspi емес). `app/version.txt`: `v1` — әдейі осал, `v2` — қорғалған.
* `.github/workflows/zap.yml` — pipeline: функционалдық тестілер → сайтты runner-де іске қосу → OWASP ZAP (Automation Framework: spider, passive, active scan) → қауіпсіздік қақпасы (High = 0) → HTML/JSON/SARIF есеп.
* `.zap/plan.yaml` — ZAP жоспары (кіру арқылы аутентификацияланған сканерлеу).
* `ci/zap_gate.py` — қауіпсіздік қақпасы, Job Summary және аннотациялар.

Сканерлеу тек GitHub runner ішіндегі `localhost` сайтына жүргізіледі.
