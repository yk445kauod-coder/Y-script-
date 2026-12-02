# 09 — لوحة التحكم السحابية وربط الـ node

> **الترافيك لا يمر على السحابة.** الـ node هو الذي يفرض السياسة محلياً؛ السحابة
> تخزّن Policy-as-Data، تعرض لوحة الويب، وتشغّل مساعد الـ AI. لو انقطع الاتصال
> بالسحابة، الـ node يكمل بالسياسة المحلية.

## 1. المكوّنات

| المكوّن | المكان | الوظيفة |
|---|---|---|
| **Worker** `names-cloud` | Cloudflare Workers | API فقط + AI proxy (لا يقدّم HTML) |
| **Pages** `names-ui` | Cloudflare Pages | لوحة الويب الثابتة |
| **KV** `NAMES_KV` | Cloudflare KV | policy, commands, node status, audit |
| **NAMES node** | شبكة المؤسسة | DHCP/DNS/datapath/quota (Linux الآن) |
| **AI** | Workers AI → Gemini → OpenRouter → Pollinations | اقتراح قواعد وتصنيف دومينات |

- **API:** `https://names-cloud.yk445kauod.workers.dev`
- **UI:** `https://names-ui.pages.dev`
- الكود: `cloud/src/index.js` (Worker)، `cloud-ui/` (Pages).
- النشر:
  ```bash
  cd cloud && npx wrangler deploy
  npx wrangler pages deploy ../cloud-ui --project-name names-ui --branch main
  ```
- الـ UI يقرأ `window.NAMES_API_BASE` من `cloud-ui/config.js`، لذا تغيير عنوان
  الـ API لا يحتاج إعادة بناء. الـ Worker يرسل CORS `*` لأن الـ UI على أصل
  (origin) مختلف؛ الحماية الفعلية هي `ADMIN_TOKEN`.

## 2. المصادقة

| Token | Header | الاستخدام |
|---|---|---|
| `ADMIN_TOKEN` | `Authorization: Bearer …` | لوحة الويب و`/api/*` الإدارية |
| `NODE_TOKEN` | `X-Node-Token: …` | `/api/node/policy`, `/api/node/status`, `/api/node/commands` |

- تُخزَّن الـ tokens كـ Worker secrets، لا في الكود.
- لوحة الويب تحفظ `ADMIN_TOKEN` في `localStorage` باسم `names_token`؛ استخدم
  جهاز إدارة موثوق، ولا تشارك الـ token.
- `NODE_TOKEN` يوضع في `config/names.cloud.json` على الـ node (ملف محلي،
  permissions مقيدة) أو في متغير بيئة.

## 3. تشغيل الـ node مع السحابة

```bash
cp config/names.cloud.example.json config/names.cloud.json
# عدّل: policy, db, lan_interface, wan_interface, api_token
# وضع NODE_TOKEN في cloud.token
sudo bin/namesd -config config/names.cloud.json
```

دورة المزامنة كل `cloud.poll_seconds` (افتراضي 60، والحد الأدنى 15):

1. `GET /api/node/policy` → لو الـ version مختلف، `SavePolicy` يتحقق ثم يطبّق.
2. `POST /api/node/status` → الأجهزة، الحصص، حالة الـ datapath.
3. `GET /api/node/commands` → أوامر الإدارة (block/unblock/emergency/ZTE).
4. `POST /api/node/commands/ack` → الأوامر لا تُحذف إلا بعد ack.

> الأوامر idempotent عمداً: لو مات الـ node بعد التطبيق وقبل الـ ack، يعيد
> التطبيق مرة أخرى بدل أن يضيع الأمر.

> **السياسة السحابية هي المصدر**: عند اختلاف الـ version، تُكتب فوق ملف `policy`
> المحلي (مع نسخة `.bak`). استخدم ملف سياسة مخصصاً للـ node، ولا تخلط سياسة الـ lab
> مع سياسة الإنتاج.

## 4. لوحة الويب

- **نظرة عامة**: الحالة، عدد الأجهزة، المقطوع/المبطأ، وجدول الأجهزة.
- **الأجهزة**: بحث، تعديل الاسم/المجموعة/المستخدم/IP، وحجب/استعادة جهاز.
- **المجموعات**: إضافة/تعديل/حذف مجموعة، حصتها، وقوائم allow/block الخاصة بها.
- **القواعد والجداول**: إضافة/تعديل/حذف قاعدة بأولوية، match، وجدول زمني.
- **السياسة والإعداد**: Tenant، quota، DHCP، DNS، datapath، ZTE، والقواعد.
  - `تحقق فقط` يتحقق من الـ JSON قبل الحفظ.
  - `حفظ وتطبيق` يرفع version جديدة؛ الـ node يسحبها في الدورة التالية.
- **التقارير**: استهلاك يومي لكل جهاز لآخر 7/14/30/90 يوم + تصدير CSV.
- **القوائم**: block/allow domains، مع JSON للمجموعات.
- **مساعد AI**: جملة عربية → قواعد JSON للمراجعة؛ لا تُطبَّق إلا بعد
  `أضف القواعد`.
- **راوتر ZTE**: إعداد Mode B، اختبار الاتصال، تشغيل/إيقاف DHCP.
- **الأحداث**: audit log.

## 5. AI

ترتيب المحاولة في Worker:

1. **Workers AI** `@cf/meta/llama-3.1-8b-instruct` (binding `AI`، بلا مفتاح خارجي).
2. **Gemini** `gemini-3.5-flash-lite` (قد يرجع 503 وقت الضغط).
3. **OpenRouter** `google/gemini-3.5-flash-lite` ثم موديلات `:free`.
4. **Pollinations** `openai-fast` (حد يومي مجاني).

- الـ prompt يطلب JSON فقط، والكود يستخرج أول `{...}`.
- أي فشل في كل المزوّدين يرجع رسالة واضحة؛ لا يُطبَّق أي شيء تلقائياً.
- على الـ node المحلي: `GEMINI_API_KEY` / `OPENROUTER_API_KEY` /
  `POLLINATIONS_API_KEY`، أو `AI_BASE_URL` + `AI_MODEL` + `AI_API_KEY` لأي
  خادم OpenAI-compatible محلي (Ollama/LM Studio) — وهذا يحافظ على الخصوصية.

## 6. حدود السحابة الحالية

- **KV وليس D1**: حساب Cloudflare وصل حد إنشاء قواعد D1، فالـ Worker يستخدم KV
  كـ fallback. `cloud/schema.sql` جاهز عند توفر D1.
- **node واحد** (`node-1`) في الـ KV key؛ multi-node يحتاج مفتاح لكل node.
- **لا mTLS بعد**: المصادقة token. mTLS متطلّب لاحق.
- **لا يوجد تدوير تلقائي للـ tokens**؛ أعد رفع الـ secrets ودوّرها يدوياً.
- **لا تُخزَّن بيانات محتوى**؛ فقط عدّادات وحالة. راجع `docs/06-privacy.md`.

## 7. أوامر النشر

```bash
cd cloud
npx wrangler secret put ADMIN_TOKEN
npx wrangler secret put NODE_TOKEN
npx wrangler secret put GEMINI_API_KEY       # اختياري
npx wrangler secret put OPENROUTER_API_KEY   # اختياري
npx wrangler secret put POLLINATIONS_API_KEY # اختياري
npx wrangler deploy

# الواجهة على Pages
npx wrangler pages deploy ../cloud-ui --project-name names-ui --branch main
```

`cloud/wrangler.toml` يحتوي فقط الـ KV وAI binding؛ **لا `[assets]`** لأن الـ
Worker لا يقدّم HTML. `cloud-ui/config.js` يحتوي عنوان الـ API:

```js
window.NAMES_API_BASE = "https://names-cloud.yk445kauod.workers.dev";
window.NAMES_CLOUD = true;
```

`GET /api/reports?days=7` يرجع JSON، و`?format=csv` يرجع ملف CSV. تعديل جهاز
من الـ UI يرسل `POST /api/devices/{id}`؛ على السحابة يُحوَّل إلى أمر
`device_update` وينتظر الـ node.
