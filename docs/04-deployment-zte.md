# 04 — النشر على شبكة ZTE (Mode A)

## 1. لماذا Mode A مع ZTE

راوترات ZTE الشائعة (F660/F670/H298A/ZXHN…) لا توفّر API عاماً مستقراً مثل
RouterOS، ولا نعتمد على تخمين واجهاتها أو استغلالها. لذلك NAMES يعمل **بجوار**
الراوتر على نفس الـ L2، ويصبح هو:

- DHCP server الوحيد،
- default gateway للأجهزة،
- DNS الداخلي،
- نقطة العدّ والفرض (nftables/WinDivert لاحقاً).

**لا تغيير في التوصيل:** كارت واحد على السويتش/الـ AP، والراوتر يظل راوتر الإنترنت.

## 2. التوبولوجيا

```mermaid
flowchart LR
  INET["Internet"] --> Z["ZTE router<br/>192.168.1.1<br/>DHCP OFF"]
  Z --- SW["Switch / bridged APs"]
  SW --- N["NAMES host<br/>192.168.1.2 (static)<br/>one NIC"]
  SW --- C1["Clients<br/>192.168.1.100+<br/>gw/DNS = .2"]
  SW --- C2["Phones / laptops"]
```

- ZTE يظل `192.168.1.1` (أو أي subnet موجودة).
- NAMES يأخذ IP ثابتاً على نفس الـ subnet: `192.168.1.2`.
- NAMES يوزّع `192.168.1.100–200` مع:
  - `gateway = 192.168.1.2`
  - `dns = 192.168.1.2`
- NAMES يعمل SNAT إلى `192.168.1.1` ثم الإنترنت.

> يمكن استخدام subnet مختلف (مثل `192.168.50.0/24`) إذا كانت المؤسسة تفضّل ذلك،
> لكن يجب أن يكون NAMES وكل العملاء على نفس الـ L2، والراوتر قادراً على التوجيه.

## 3. خطوات التركيب

### 3.1 على ZTE

1. ادخل لوحة الراوتر (`http://192.168.1.1`).
2. **LAN → DHCP Server → Disable**. (هذا إعداد، وليس تغيير توصيل.)
3. تأكد أن LAN IP ثابت (مثلاً `192.168.1.1/24`).
4. أوقف أي **Guest Network** منفصلة أو ادمجها في نفس الـ L2؛ شبكة ضيوف معزولة
   لن يراها NAMES.
5. إن كان ZTE يعمل كـ **Access Point**: وصّله LAN-to-LAN، وعطّل DHCP عليه،
   واسمح للـ SSID بالـ bridging (بدون NAT محلي).

### 3.2 على جهاز NAMES (Windows)

1. IP ثابت: `192.168.1.2/24`، gateway `192.168.1.1`، DNS مؤقت `1.1.1.1`.
2. عطّل IPv6 على كارت LAN مؤقتاً (Phase 1 لا يفرض IPv6).
3. ثبّت NAMES:
   ```powershell
   .\windows\install-service.ps1 -Config C:\names\config\names.school.json
   ```
4. افتح المنافذ في Windows Firewall:
   ```powershell
   New-NetFirewallRule -DisplayName "NAMES DHCP" -Direction Inbound -Protocol UDP -LocalPort 67 -Action Allow
   New-NetFirewallRule -DisplayName "NAMES DNS"  -Direction Inbound -Protocol UDP -LocalPort 53 -Action Allow
   New-NetFirewallRule -DisplayName "NAMES DNS TCP" -Direction Inbound -Protocol TCP -LocalPort 53 -Action Allow
   ```
   لا تفتح `8080` للشبكة؛ الـ API محلي (`127.0.0.1`).
5. عدّل `config/policy.school.json`:
   - `datapath.lan_interface` = اسم كارت Ethernet (مثلاً `Ethernet`).
   - `datapath.wan_interface` = نفس الكارت (وضع one-armed).
   - `dhcp.interface` = نفس الكارت.
   - `dhcp.gateway` و`dhcp.dns_server` = `192.168.1.2`.
   - `dhcp.range_start/end` = `192.168.1.100/200`.
6. شغّل الخدمة وتحقق:
   ```powershell
   Get-Service NAMES
   .\bin\namesctl.exe -api http://127.0.0.1:8080 status
   ```

### 3.3 اختبار قبول

- جهاز جديد ياخد lease من `192.168.1.100+`.
- `ipconfig /all` يظهر gateway/DNS = `192.168.1.2`.
- `curl http://example.com` ينجح.
- `/api/devices` يظهر الجهاز مع counters.
- جرّب `block-device` ثم `blocked:false` وتأكد أن الترافيك يرجع.

## 3.4 Mode B — التحكم في ZTE من الواجهة (اختياري)

ZTE المنزلي/المكتبي **لا يسمح بتثبيت NAMES عليه**، ولا يوجد API عام مستقر. لذلك
"دعم ZTE" يعنى واحداً من اثنين:

1. **Mode A (الافتراضي والموصى به):** NAMES node على نفس الـ L2، وZTE راوتر
   إنترنت فقط. هذا هو المسار المُختبَر.
2. **Mode B (Adapter):** NAMES يكلّم **واجهة الويب الخاصة بالراوتر** عبر HTTP
   إذا كانت المؤسسة تعرف مسارات DHCP ON/OFF لموديلها. هذا لا يثبت كوداً على
   الراوتر، ولا يعتمد على استغلال ثغرات.

### من لوحة الويب

افتح تبويب **راوتر ZTE** واملأ:

| الحقل | المعنى |
|---|---|
| `enabled` | تفعيل الـ adapter |
| `base_url` | `http://192.168.1.1` |
| `username` | مستخدم الراوتر |
| `password` | يُفضّل تركه فارغاً واستخدام `ZTE_PASSWORD` على الـ node |
| `dhcp_on_path` | مسار POST الذي يشغّل DHCP (يختلف حسب الموديل) |
| `dhcp_off_path` | مسار POST الذي يوقفه |
| `login_path` | صفحة login (مثلاً `/` أو `/login`). اتركه فارغاً لـ Basic Auth |
| `login_action` | قيمة `action` في POST (افتراضي `login`) |
| `username_field` | اسم حقل المستخدم (افتراضي `Username`) |
| `password_field` | اسم حقل كلمة المرور (افتراضي `Password`) |
| `csrf_field` | اسم input مخفي يحمل token (مثلاً `Frm_Logintoken`) |
| `auto_restore_dhcp` | عند الطوارئ، أعد تشغيل DHCP على ZTE تلقائياً |

- عند ضبط `login_path`، يعمل الـ adapter **login مرة واحدة** ويحفظ
  session cookie في `cookiejar`، ثم يعيد استخدامها لـ DHCP ON/OFF.
- زر **اختبار الاتصال** ينفّذ login (إن كان مضبوطاً) ثم `GET /`.
- زر **تشغيل/إيقاف DHCP** يرسل `POST` بالمسار المحدد.
- أسماء الحقول ومسار login تختلف بين F660/F670/H298A؛ راجع HTML صفحة
  الراوتر أو Network tab في المتصفح واضبطها. لو فشل login رغم ذلك، استخدم
  Mode A ولا تعتمد على Mode B.

> **لا تدّعي أن Mode B يعمل على كل ZTE.** اختبره على الموديل نفسه. الافتراضي
> الآمن هو Mode A.

### ZTE كـ Access Point

- وصّل ZTE LAN → LAN بالسويتش، وعطّل DHCP عليه، واستخدم SSID بوضع bridge.
- NAMES لا يدير SSID/قنوات Wi-Fi؛ هذا يظل على ZTE/الـ AP.
- شبكة الضيوف المعزولة (Guest VLAN) لا تمر على NAMES؛ ادمجها أو اجعل لها node
  منفصل.

## 4. لماذا SNAT إلزامي

بدون masquerade:
- العميل يرسل إلى الإنترنت عبر NAMES،
- لكن الرد من ZTE يعرف عنوان العميل الأصلي ويرسله مباشرة،
- فيتجاوز NAMES (لا عدّ، لا فرض).

مع `masquerade` على واجهة WAN (نفس الكارت):
- كل packet يخرج بعنوان NAMES `192.168.1.2`،
- الردود ترجع إلى NAMES،
- ثم تُوجَّه للعميل.

## 5. الطوارئ — إرجاع الشبكة للوضع الأصلي

> هذه الخطوات **مُختبَرة معملياً** (`emergency_teardown` في `lab/run.sh`)، لكن
> جرّبها على الشبكة الحقيقية قبل الاعتماد عليها.

### 5.1 الترتيب

1. **أعد DHCP على ZTE**: LAN → DHCP Server → Enable. (الأجهزة ستاخد gateway
   الراوتر مباشرة بعد انتهاء الـ lease أو بعد `ipconfig /renew`.)
2. **أوقف خدمة NAMES**:
   ```powershell
   Stop-Service NAMES
   ```
3. **امسح الفرض** (nft/tc/NAT على Linux، أو WinDivert/NetNat على Windows):
   ```powershell
   .\windows\emergency-restore.ps1
   ```
   أو من CLI:
   ```bash
   namesctl -api http://127.0.0.1:8080 emergency
   ```
4. إن بقي أي جهاز بدون إنترنت: `ipconfig /release` ثم `ipconfig /renew`، أو
   أعد تشغيل الـ AP.
5. تحقق أن ZTE يوزّع leases من جديد (`192.168.1.x` مع gateway `.1`).

### 5.2 سيناريو سقوط الجهاز

- إذا مات جهاز NAMES: الأجهزة تحتفظ بـ gateway `.2` حتى انتهاء الـ lease (8 ساعات
  افتراضياً) → **الإنترنت ينقطع عنها**.
- الحل التشغيلي:
  - راوتر ZTE يظل DHCP معطلاً؟ لا — **لا تعطّله نهائياً في الإنتاج**؛ اجعله
    secondary/disabled فقط مع خطة واضحة.
  - فعّل DHCP على ZTE فوراً (خطوة 1) وأعد تشغيل الأجهزة/الـ AP.
  - الوضع `fail-open` يخص سقوط **عملية namesd** على نفس الجهاز، وليس سقوط
    الجهاز نفسه. وثّق هذا الفرق في خطة التشغيل.
- يفضّل UPS + watchdog + جهاز احتياطي (spare) بنفس الإعداد.

## 6. حدود ZTE المعلنة

- **لا API عام مستقر** → Mode B محدود بمسارات DHCP التي يوفّرها الموديل؛ لا قوائم/queues على الراوتر.
- **لا نتحكم في Wi-Fi** من NAMES؛ الـ SSID/الـ AP يظلان على ZTE.
- **Guest network معزولة** لا تمر على NAMES؛ يجب دمجها أو تعطيلها.
- بعض موديلات ZTE تفرض DNS خاصاً بها على العملاء؛ عطّل "DNS override" أو
  "DNS proxy" إن وُجد.
- IPv6: عطّله على LAN في Phase 1.

## 7. عدة nodes / عدة مبانٍ

- **قاعدة صارمة:** DHCP server واحد فقط لكل L2 segment. لا تشغّل NAMES على نفس
  السويتش/الـ VLAN مع NAMES آخر، وإلا حصل تعارض leases.
- كل مبنى/segment له **NAMES node** مستقل، بنفس السياسة (Policy Pack) وبنفس
  الـ API. البيانات تبقى على الـ node.
- في Phase 2، الـ nodes تتصل بسحابة التحكم عبر mTLS لتوزيع السياسة الموقّعة
  وجمع تقارير مجمّعة؛ **لا يمر ترافيك المستخدمين عبر السحابة**.
- الـ APs (ZTE أو غيرها) تظل **bridged**؛ NAMES لا يدير SSID أو قنوات الواي فاي.
  إن أردت فصل شبكة الضيوف، اجعلها VLAN/SSID يمر على NAMES، أو اعزل Clients
  الضيوف على node منفصل.
- لا تضع NAMES خلف NAT آخر (double NAT)؛ يجب أن يرى L2 الخاص بالعملاء مباشرة.
