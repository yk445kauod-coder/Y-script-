# 03 — Policy Schema & Decision API

## 1. Policy-as-Data

السياسة ملف JSON واحد، موقّع (Phase 2) ومُحمَّل محلياً. المرجع الكامل:
[`schema/policy.schema.json`](../schema/policy.schema.json).

```json
{
  "version": "2026.12.1",
  "tenant": { "id": "school-demo", "name": "Demo School", "kind": "school" },
  "settings": {
    "timezone": "Africa/Cairo",
    "reset_at": "06:00",
    "default_action": "allow",
    "fail_mode": "open",
    "retention_days": 90,
    "quota": {
      "daily_down_bytes": 2000000000,
      "daily_up_bytes": 500000000,
      "throttle_at_pct": 80,
      "block_at_pct": 100,
      "throttle_rate_kbps": 512
    },
    "dns": {
      "upstreams": ["1.1.1.1:53", "8.8.8.8:53"],
      "block_response": "nxdomain",
      "strip_ech": true,
      "block_dot": true
    },
    "datapath": {
      "mode": "nftables",
      "lan_interface": "eth1",
      "wan_interface": "eth0",
      "block_quic": false,
      "block_dot": true,
      "force_dns": true
    },
    "api": { "listen": "127.0.0.1:8080", "token": "change-me-16-chars" },
    "dhcp": {
      "enabled": true,
      "interface": "eth1",
      "range_start": "192.168.50.100",
      "range_end": "192.168.50.200",
      "subnet_mask": "255.255.255.0",
      "gateway": "192.168.50.1",
      "dns_server": "192.168.50.1",
      "lease_hours": 8
    }
  },
  "groups": [
    {
      "id": "students",
      "name": "Students",
      "default_action": "allow",
      "quota": { "daily_down_bytes": 1000000000, "throttle_at_pct": 80, "block_at_pct": 100, "throttle_rate_kbps": 256 },
      "block_domains": ["tiktok.com", "roblox.com"]
    }
  ],
  "devices": [
    { "id": "dev-1", "mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.50.100", "name": "Lab PC", "group": "students" }
  ],
  "rules": [
    {
      "id": "allow-classroom",
      "priority": 10,
      "action": "allow",
      "match": { "groups": ["students"], "domains": ["classroom.google.com"] }
    },
    {
      "id": "block-games",
      "priority": 20,
      "action": "block",
      "match": { "groups": ["students"], "categories": ["games"] }
    },
    {
      "id": "night-off",
      "priority": 30,
      "action": "block",
      "match": { "groups": ["students"] },
      "schedule": { "days": [1, 2, 3, 4, 5], "from": "22:00", "to": "06:00" }
    }
  ],
  "lists": { "games": ["store.steampowered.com", "epicgames.com"] }
}
```

### ترتيب التقييم (مطابق لـ `policy.Evaluate`)

1. **Runtime kill switches:** الشبكة كلها → المجموعة → الجهاز.
2. `device.blocked` في السياسة.
3. **IP learned from blocked DNS** (`rt.BlockedIPs`).
4. **Rules** مرتبة بـ `priority` (الأقل يفوز):
   - `allow` مع `bypass_quota` → return فوراً.
   - `allow` عادي → يُحفظ كمرشح، والتقييم يكمل (ممكن quota تمنع).
   - `block` / `throttle` / `verify` → return فوراً.
5. **Quota:** `>= block_at_pct` → block، ثم `>= throttle_at_pct` → throttle.
6. `allow` rule محفوظ، ثم `group.default_action`، ثم `settings.default_action`.

> مجموعة `allow_domains` تُترجم إلى rule بـ priority `-1000`، و`block_domains`
> إلى priority `1000`، فالتخصيص الصريح في `rules` يستطيع تجاوزهما.

### حدود الحصة (resolution)

`settings.quota` → `group.quota` → `device.quota`، وكل حقل غير صفري في المستوى
الأخص يتجاوز العام. مثال: جهاز في مجموعة بحد 1GB يمكن أن يكون له 500MB.

### التصفير اليومي

`reset_at` بتوقيت `settings.timezone`. `DayKey` يطرح ساعات `reset_at` قبل أخذ
التاريخ، فـ `06:00` يعني أن `05:59` ما زال ضمن اليوم السابق.

## 2. Decision API

نقطة قرار واحدة، محلية، ولا تحتاج سحابة:

```
POST /v1/decision
Authorization: Bearer <token>
Content-Type: application/json
```

```json
{
  "device": { "id": "dev-1", "mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.50.100", "group": "students" },
  "destination": { "host": "youtube.com", "ip": "142.250.200.14", "port": 443, "protocol": "tcp", "sni": "youtube.com" },
  "traffic": { "down": 812000000, "up": 40000000 },
  "at": "2026-12-02T10:00:00Z"
}
```

الرد:

```json
{ "action": "throttle", "rule_id": "quota:throttle", "reason": "daily quota above throttle threshold", "rate_kbps": 256, "quota_pct": 81 }
```

`action` ∈ `allow | block | throttle | verify`. أي adapter (WinDivert، Router API،
DNS) يترجمها إلى تنفيذ:

| Action | DNS | nftables | RouterOS (Mode B) |
|---|---|---|---|
| `allow` | forward | accept | remove from address-list |
| `block` | NXDOMAIN | add to `blocked` set | address-list drop |
| `throttle` | forward | HTB class | `/queue/simple` |
| `verify` | redirect to portal | drop + HTTP redirect | hotspot |

## 3. Admin API

كل المسارات تحت `Authorization: Bearer`، ما عدا `/healthz` و`/` (UI).

| Method | Path | الغرض |
|---|---|---|
| GET | `/healthz` | فحص حياة |
| GET | `/api/status` | إصدار، policy، mode، إحصاءات |
| GET | `/api/devices` | جرد + stage + counters |
| POST | `/api/devices/{id}/block` | `{"blocked":true}` |
| POST | `/api/network/block` | `{"blocked":true}` |
| GET/POST | `/api/blocklist` | عرض/إضافة دومين |
| GET | `/api/events` | أحداث (static IP، block، …) |
| POST | `/api/reload` | إعادة تحميل السياسة |
| POST | `/api/emergency` | مسح الفرض وإيقافه |
| POST | `/v1/decision` | قرار سياسة |

أمثلة:

```bash
curl -s -H "Authorization: Bearer $NAMES_TOKEN" http://127.0.0.1:8080/api/status | jq

curl -s -X POST -H "Authorization: Bearer $NAMES_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"blocked":true}' \
  http://127.0.0.1:8080/api/devices/dev-1/block
```

## 4. التوقيع وmTLS (Phase 2)

- السحابة توقّع السياسة بمفتاح خاص (Ed25519)، والبوابة تتحقق بمفتاح عام مثبّت.
- `policy.version` يمنع rollback؛ البوابة تحتفظ بآخر نسخة موقّعة.
- الاتصال السحابي mTLS؛ لا يمر أي ترافيك مستخدم.
- إن انقطع الاتصال: البوابة تكمل بآخر سياسة موقّعة، وتضع `policy_stale` في `/api/status`.

## 5. إضافة Policy Pack جديد

1. انسخ `config/policy.school.json`.
2. غيّر `tenant.kind` و`groups` و`rules`.
3. تحقق: `bin/namesd -config config/names.<pack>.json -check`.
4. اختبره في `lab` قبل النشر.
