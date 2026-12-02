# 07 — Lab & Benchmark

## 1. التوبولوجيا

```mermaid
flowchart LR
  subgraph WAN["names-wan (netns)"]
    DNS["fake DNS<br/>10.0.0.2:53"]
    WEB["fake HTTP<br/>10.0.0.2:8080"]
  end
  subgraph HOST["root namespace"]
    GW["veth-gw-w 10.0.0.1<br/>veth-gw-c 192.168.50.1<br/>namesd"]
  end
  subgraph CLIENT["names-client (netns)"]
    C["veth-c<br/>DHCP -> 192.168.50.100"]
  end
  C --- GW --- WAN
```

- `lab/run.sh`: 15 فحص E2E (DHCP، DNS، ECH، blocklist، kill switch، static IP،
  quota، emergency).
- `lab/bench.sh`: throughput/CPU/RTT مع 1/2/4 عملاء.
- كل شيء في namespaces؛ لا يلمس شبكة الجهاز.

## 2. تشغيل

```bash
make build
sudo bash lab/run.sh
sudo SIZE=16777216 CLIENTS="1 2 4" bash lab/bench.sh
```

## 3. نتائج E2E الحالية

آخر تشغيل: **15 passed, 0 failed**.

| الفحص | النتيجة | ملاحظة |
|---|---|---|
| `dhcp_lease` | pass | lease `192.168.50.100` |
| `api_auth` | pass | بدون token → 401 |
| `forwarding_snat` | pass | HTTP 200 عبر البوابة |
| `counter_accuracy` | pass | 102400B تطبيق مقابل 103568B nft (فرق 1.1%) |
| `dns_resolve` | pass | `example.com -> 203.0.113.10` |
| `force_dns` | pass | DNS خارجي → timeout |
| `ech_strip` | pass | لا `echconfig` في HTTPS RR |
| `blocklist_domain` | pass | NXDOMAIN |
| `kill_device` | pass | block فوري |
| `kill_device_restore` | pass | رجوع الترافيك |
| `kill_network` | pass | 18–19ms للتطبيق |
| `static_ip_detect` | pass | event للـ `192.168.50.77` |
| `quota_throttle` | pass | 250KB في ~6s @256kbps |
| `quota_block` | pass | stage=block عند 100% |
| `emergency_teardown` | pass | nft/tc/NAT اختفت |

> الأرقام أعلاه من تشغيل فعلي في هذه البيئة. أي رقم غير موجود هنا لم يُقس.

## 4. Benchmark

`lab/bench-results.csv` (آخر تشغيل، flow = 16MiB/عميل):

| Clients | Seconds | Aggregate Mbit/s | namesd CPU % | RTT ms |
|---:|---:|---:|---:|---:|
| 1 | 0.193 | 695.43 | 0.0 | 0.063 |
| 2 | 0.312 | 860.37 | 0.0 | 0.058 |
| 4 | 0.598 | 897.78 | 1.7 | 0.058 |

**كيف قيست:**

- `date +%s%N` قبل/بعد N تحميلات متوازية (16MiB لكل عميل).
- CPU: فرق `utime+stime` من `/proc/<namesd>/stat` ÷ `CLK_TCK` ÷ الزمن.
- RTT: `ping -c 10` من الـ client إلى `10.0.0.2`.

**تفسير:**

- الفرض/العد في **kernel** (nftables)، لذلك CPU الـ daemon منخفض.
- veth ليس NIC حقيقياً؛ الأرقام **ليست** وعداً بإنتاجية 900Mbps على عتاد حقيقي.
- الوضع A يمرر كل packet مرتين على نفس الكارت؛ على NIC حقيقي توقع انخفاضاً.
- لم تُقس بعد: Windows/WinDivert، 50+ عميل، TLS/QUIC mix، حصص مع تطبيق.

## 5. ما لم يُختبر بعد

- Windows Service على جهاز حقيقي (WinDivert غير منفَّذ).
- Router adapter (Mode B) — لا API عام مستقر على ZTE؛ الـ adapter يخاطب واجهة الويب بمسارات قابلة للضبط.
- IPv6.
- DoH عبر IP مباشر، VPN مخصّص، ECH مع متصفح حقيقي (اختبرنا الرد فقط).
- 50+ جهاز / سيناريو مدرسة كامل.

## 6. إعادة إنتاج

كل نتيجة قابلة للإعادة بالأوامر أعلاه. إن اختلف رقم، أعد القياس ولا تعدّل
الجدول يدوياً؛ `bench.sh` يكتب CSV.
