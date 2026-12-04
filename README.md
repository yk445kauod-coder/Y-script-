# NAMES — Network Access & Management System

منصة لإدارة وصول مؤسسة للإنترنت **مركزياً** على الشبكة الموجودة: حصص بيانات يومية،
whitelist/blacklist، قطع كامل للشبكة أو لمجموعة أو لجهاز، مع لوحة محلية.
أول نشر مستهدف: **مدرسة/جامعة**، لكن الـ Policy Pack والـ API عامّان لأي مؤسسة.

> **حالة المشروع: Phase 1 — vertical slice مُختبَر معملياً + لوحة سحابية منشورة.**
> الأساس (DHCP + DNS + forwarding/SNAT + حصص + blocklist + kill switch) يعمل على
> Linux lab. **الواجهة** منشورة على Cloudflare Pages:
> <https://names-ui.pages.dev>، و**الـ API** Worker منفصل:
> <https://names-cloud.yk445kauod.workers.dev>. نسخة Windows
> Service موجودة كهيكل تشغيل، لكن **data plane على Windows (WinDivert) لم يُنفَّذ
> بعد**؛ التفاصيل والحدود في [docs/08-limits.md](docs/08-limits.md). لا يوجد أي
> رقم أداء في هذا المستودع غير مأخوذ من قياس فعلي (`lab/bench-results.csv`).

## الثوابت المعمارية

- **Agentless**: لا تطبيق على الموبايل/اللابتوب. الفرض من البوابة.
- **شبكة موجودة، بدون تغيير توصيل**: كارت واحد، الوضع A (DHCP + default gateway + DNS).
- **Data plane محلي**: الترافيك لا يمر على السحابة. السحابة للتحكم فقط (Phase 2).
- **Privacy by design**: لا فك تشفير، ولا قراءة محتوى؛ عدّادات تجميعية فقط.
- **Open-core**: النواة GPLv3، والطبقة المدفوعة عملية منفصلة تتكلم عبر API.

## الوضع A على راوتر ZTE

راوترات ZTE (الموديلات المنزلية/المكتبية الشائعة) لا توفّر RouterOS-style API، لذلك
المسار الواقعي هو **الوضع A**:

1. يتم تعطيل DHCP على ZTE (إعداد، ليس تغيير توصيل).
2. جهاز NAMES يأخذ IP ثابتاً على LAN، ويشغّل DHCP/DNS/gateway.
3. الأجهزة تاخد `default gateway = NAMES` و`DNS = NAMES`.
4. NAMES يعمل SNAT ويعيد الترافيك إلى ZTE.
5. الـ Access Points تفضل **bridged** (ZTE هو الراوتر/الـ AP؛ NAMES node على نفس الـ L2).

**Mode B اختياري:** NAMES يخاطب واجهة ZTE الويب (login + CSRF + مسارات DHCP
قابلة للضبط) لتشغيل/إيقاف DHCP من اللوحة. لا يوجد API عام موحّد، لذلك اختبره على
موديلك؛ الوضع A يظل الافتراضي. التفاصيل وخطوات الطوارئ:
[docs/04-deployment-zte.md](docs/04-deployment-zte.md).

## لوحة الويب

- **السحابة (UI)**: `https://names-ui.pages.dev` — تدخل بـ `ADMIN_TOKEN`.
- **السحابة (API)**: `https://names-cloud.yk445kauod.workers.dev` — Worker لا يقدّم HTML.
- **محلياً**: `http://127.0.0.1:8080` بعد تشغيل `namesd` — تدخل بـ `api_token`.
- كل الإعدادات من الواجهة: quota، DHCP، DNS، blocklist، datapath، ZTE، AI،
  المجموعات، القواعد والجداول، تعديل الأجهزة، والتقارير/CSV.
- الـ node يسحب السياسة من السحابة، ويرفع الحالة؛ الترافيك نفسه لا يمر عليها.
- التفاصيل: [docs/09-cloud.md](docs/09-cloud.md).

## تشغيل سريع (Linux lab)

```bash
make build                 # bin/namesd, bin/namesctl, bin/names-probe
sudo bash lab/run.sh       # 15 فحص E2E على namespaces + veth
sudo bash lab/bench.sh     # throughput/CPU/RTT بعدد أجهزة متزايد
```

نتيجة الـ lab الحالية: **15 passed, 0 failed**. القياسات في
[`lab/bench-results.csv`](lab/bench-results.csv).

## الاستخدام اليدوي

```bash
# تحقق من السياسة
bin/namesd -config config/names.school.json -check

# تشغيل الخدمة (Linux)
sudo bin/namesd -config config/names.school.json

# من جهاز الإدارة
export NAMES_TOKEN=...
bin/namesctl -api http://127.0.0.1:8080 status
bin/namesctl -api http://127.0.0.1:8080 block-device aa:bb:cc:dd:ee:ff
bin/namesctl -api http://127.0.0.1:8080 block-network
bin/namesctl -api http://127.0.0.1:8080 emergency
```

## هيكل المستودع

```
cmd/namesd/        daemon (Windows Service + Linux)
cmd/namesctl/      CLI للإدارة
cmd/names-probe/   أدوات lab: DHCP/DNS/HTTP client + fake WAN servers
internal/
  api/             HTTP API + web UI
  blocklist/       domain lists + DNS-learned IPs
  config/          config loader
  daemon/          orchestration, quota tick, watchdog hooks
  datapath/        Controller interface + nftables/tc + sim
  decision/        Phase 2 AI interfaces (classifiers, review queue)
  dhcp/            DHCP server + allocator
  dns/             DNS proxy, ECH strip, block response
  identity/        Identity Source interface (device now, portal/802.1X later)
  policy/          Policy-as-Data + evaluation
  quota/           daily counters + stages
  store/           SQLite
web/               local dashboard (embedded)
cloud/             Cloudflare Worker: control-plane API + AI proxy (no HTML)
cloud-ui/          Cloudflare Pages: static dashboard (talks to cloud API)
schema/            policy JSON Schema
config/            sample policies + runtime configs
lab/               E2E lab + benchmark
docs/              architecture, threat model, deployment, privacy
windows/           service install / watchdog / emergency scripts
```

## الوثائق

| الملف | المحتوى |
|---|---|
| [docs/01-architecture.md](docs/01-architecture.md) | معمارية Mermaid للطبقتين والأوضاع A/B/C |
| [docs/02-threat-model.md](docs/02-threat-model.md) | كل تحايل، الكشف/المنع، والحدود |
| [docs/03-policy-and-decision-api.md](docs/03-policy-and-decision-api.md) | Policy Schema + Decision API |
| [docs/04-deployment-zte.md](docs/04-deployment-zte.md) | النشر على ZTE، AP mode، الطوارئ |
| [docs/05-windows.md](docs/05-windows.md) | Windows Service، WinDivert، watchdog |
| [docs/06-privacy.md](docs/06-privacy.md) | PDPL 151/2020 + 816/2025 + DPIA |
| [docs/07-lab-and-benchmark.md](docs/07-lab-and-benchmark.md) | التوبولوجيا، النتائج، القياس |
| [docs/08-limits.md](docs/08-limits.md) | حدود النظام بصراحة |
| [docs/09-cloud.md](docs/09-cloud.md) | اللوحة السحابية، الـ tokens، ربط الـ node، AI |
| [LICENSES-THIRD-PARTY.md](LICENSES-THIRD-PARTY.md) | تراخيص كل مكوّن |

## الترخيص

النواة: **GPLv3** (`LICENSE`). الطبقة المدفوعة (multi-tenant cloud, AI models,
advanced reporting) تُشغَّل كعملية/خدمة منفصلة وتتصل بالنواة عبر API؛ لا كود مدفوع
داخل كود GPL. راجع [LICENSES-THIRD-PARTY.md](LICENSES-THIRD-PARTY.md).

> هذا ليس رأياً قانونياً. لازم محامٍ يراجع قبل البيع، خصوصاً لتوزيع WinDivert
> (LGPLv3) وnDPI/npcap على Windows.

---

Built by [Egytronic](https://egytronic.pages.dev/) — Youssef Khamis Ibrahim
