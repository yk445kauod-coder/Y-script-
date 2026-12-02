# 05 — Windows Service & data plane

## 1. الحالة بصراحة

| الجزء | الحالة |
|---|---|
| Windows Service wrapper (`cmd/namesd/service_windows.go`) | ✅ يبني (`GOOS=windows`) |
| DHCP/DNS/API/policy على Windows | ✅ منطق مشترك، يحتاج اختبار على جهاز حقيقي |
| **WinDivert data plane** | 🔜 تصميم فقط — **غير منفَّذ** |
| SNAT / shaping على Windows | 🔜 `New-NetNat` + `New-NetQosPolicy` أو WinDivert |
| Watchdog / Recovery | ✅ سكربتات جاهزة |
| Emergency restore | ✅ سكربت جاهز |

> لا تدّعي أن Phase 1 "يعمل على Windows" قبل تنفيذ WinDivert واختباره. الـ lab
> الحالي (14/14) على Linux/nftables.

## 2. البناء والتثبيت

```powershell
# من جهاز التطوير (cross-compile)
$env:GOOS="windows"; $env:GOARCH="amd64"
go build -o bin\namesd.exe .\cmd\namesd
go build -o bin\namesctl.exe .\cmd\namesctl
go build -o bin\names-probe.exe .\cmd\names-probe

# على السيرفر
.\windows\install-service.ps1 -Config C:\names\config\names.school.json
Get-Service NAMES
```

`install-service.ps1`:
- ينسخ الـ binaries إلى `C:\names\bin`.
- ينشئ الخدمة بـ `sc.exe create NAMES binPath= ... start= auto`.
- يضبط **Recovery**: restart بعد 5s، ثم 30s، ثم restart دائم.
- يضبط `DelayedAutostart=0` حتى تعود الخدمة بعد Windows Update reboot.

## 3. WinDivert (الخطة)

```mermaid
flowchart LR
  NIC["LAN NIC"] --> WD["WinDivert<br/>network layer"]
  WD --> Q["userspace queue"]
  Q --> C["counter + policy verdict"]
  C -->|allow| S["WinDivertSend"]
  C -->|block| D["drop"]
  C -->|throttle| T["token bucket<br/>+ delay"]
  S --> NAT["NetNat / ICS"]
  NAT --> WAN["ZTE router"]
```

- WinDivert **LGPLv3**: يُستخدم كـ DLL منفصل، مع إمكانية استبداله؛ لا نعدّله.
- التقاط `NETWORK_FORWARD` layer، وإعادة الإرسال بعد القرار.
- العدّ بالحجم (لا محتوى)، والتبطئة بـ token bucket في userspace.
- SNAT: `New-NetNat -Name NAMES -InternalIPInterfaceAddressPrefix 192.168.1.0/24`
  (Windows 10/11). إن لم يتوفر، ICS.
- **تعارض محتمل:** ICS + Technitium DHCP/DNS. NAMES DHCP/DNS مدمجان، فلا حاجة
  لTechnitium على Windows. لا تشغّل ICS DHCP.

## 4. Fail-open / fail-closed

- `settings.fail_mode = "open"`: لو فشل WinDivert/الخدمة، يظل الترافيك ماشي.
- `"closed"`: أي فشل → block (مناسب لمؤسسات تريد منعاً صارماً).
- في الوضع A، **سقوط الجهاز** ليس مثل سقوط الخدمة: الأجهزة تفقد gateway. لذلك:
  - UPS + watchdog + spare.
  - خطة طوارئ مكتوبة (docs/04).

## 5. Windows Update وإعادة التشغيل

- الخدمة `auto` + Recovery تعيد التشغيل بعد reboot.
- السياسة والعدادات في SQLite محلياً، فلا تفقد الحصص.
- بعد reboot:
  1. الخدمة تبدأ قبل تسجيل دخول أي مستخدم (Service).
  2. تتحقق من `nft`/WinDivert، ثم ترفع DHCP/DNS.
  3. `/api/status` يعرض `started_at` و`policy_version`.
- إن فشل التشغيل التلقائي: Recovery + watchdog يفحص `/healthz` كل دقيقة.
- **مهم:** عطّل "Fast Startup" إن ظهرت مشاكل في استعادة كارت الشبكة.

## 6. Watchdog

`windows/watchdog.ps1`:
- يفحص `Get-Service NAMES` و`/healthz`.
- إن كانت الخدمة متوقفة: `Start-Service`.
- إن كانت تعمل لكن `/healthz` لا يستجيب 3 مرات: يعيد التشغيل ويسجل event.
- يُجدول بـ Task Scheduler كل دقيقة (`-RunAs SYSTEM`).

## 7. الطوارئ

`windows/emergency-restore.ps1`:
1. `Stop-Service NAMES`.
2. يحذف `NetNat` إن وُجد.
3. يوقف WinDivert driver إن كان محمّلاً (`sc.exe stop WinDivert`).
4. يطبع تعليمات إعادة DHCP على ZTE.
5. لا يمس إعدادات الراوتر تلقائياً (لا نتحكم فيه).

## 8. اختبار Windows (قبل الإنتاج)

1. VM: Windows 11 + كارت واحد + ZTE افتراضي.
2. ثبّت الخدمة، شغّل `names-probe.exe dhcp` من VM عميل.
3. تحقق من lease/DNS/HTTP.
4. نفّذ `block-device` وقس زمن التطبيق.
5. أوقف الخدمة وتأكد من fail-open/closed.
6. أعد تشغيل Windows وتأكد من عودة الخدمة والحصص.

## 9. قيود معروفة

- WinDivert يحتاج **Administrator** وdriver موقّع.
- أداء userspace أقل من nftables؛ القياس مطلوب على العتاد المستهدف.
- npcap (لو استُخدم nDPI) له ترخيص منفصل للتوزيع التجاري — راجع
  [LICENSES-THIRD-PARTY.md](../LICENSES-THIRD-PARTY.md).
- لا دعم IPv6 في Phase 1.
