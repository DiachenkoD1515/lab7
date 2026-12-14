# ЛР №7. Розробка програмного брандмауера

Програмний брандмауер у просторі користувача (*user-space* L3/L4-проксі) на Python із підтримкою фільтрації **TCP** та **UDP** за IP-адресами (CIDR), портами і протоколами, пріоритетами правил, динамічним керуванням через **Admin API** без перезапуску, виявленням конфліктів/дублікатів і журналюванням у **JSONL**.

## Структура проєкту
- `firewall.py` — `Rule`, `RuleSet` (пріоритети, конфлікти/дублікати), TCP/UDP-проксі та HTTP Admin API (`GET/POST /rules`, `PATCH/DELETE /rules/{id}`, `POST /reload`).
- `config.json` — конфігурація інтерфейсів Admin API, журналів, проксованих сервісів і початкових правил.
- `analyze_logs.py` — аналізатор журналу `logs/events.jsonl` із фільтрацією (`--action`, `--proto`, `--src`) та виявленням повторюваних патернів.
- `tests/test_firewall.py` — модульні тести логіки правил, пріоритетів і конфліктів.

## Швидкий старт
```bash
# 1. Запуск брандмауера та Admin API
python firewall.py --config config.json

# 2. Додати правило блокування TCP (пріоритет 20)
curl -s http://127.0.0.1:8081/rules -X POST -H "Content-Type: application/json" \
  -d "{\"action\":\"deny\",\"src_ip_cidr\":\"127.0.0.1/32\",\"dst_ip_cidr\":\"127.0.0.1/32\",\"src_port\":0,\"dst_port\":19000,\"proto\":\"TCP\",\"priority\":20,\"enabled\":true}"

# 3. Динамічно додати правило allow із вищим пріоритетом (5) без перезапуску
curl -s http://127.0.0.1:8081/rules -X POST -H "Content-Type: application/json" \
  -d "{\"action\":\"allow\",\"src_ip_cidr\":\"127.0.0.1/32\",\"dst_ip_cidr\":\"127.0.0.1/32\",\"src_port\":0,\"dst_port\":19000,\"proto\":\"TCP\",\"priority\":5,\"enabled\":true}"

# 4. Перевірити правила та проаналізувати логи
curl -s http://127.0.0.1:8081/rules
python analyze_logs.py logs/events.jsonl
```
