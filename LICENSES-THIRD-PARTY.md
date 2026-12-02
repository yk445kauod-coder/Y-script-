# Third-party licenses

> هذا جرد هندسي، وليس رأياً قانونياً. استخدم `go-licenses report ./...` وأعد
> المراجعة مع محامٍ قبل أي توزيع تجاري.

## 1. النواة (هذا المستودع)

| المكوّن | الترخيص | الاستخدام |
|---|---|---|
| NAMES core | **GPLv3** (`LICENSE`) | gateway, DHCP, DNS, policy, quota, datapath, local UI |

## 2. Go dependencies (مباشرة)

| Module | License | الاستخدام |
|---|---|---|
| `github.com/insomniacslk/dhcp` | BSD-3-Clause | DHCPv4 parsing/server |
| `github.com/miekg/dns` | BSD-3-Clause | DNS proxy |
| `golang.org/x/net` | BSD-3-Clause | `ipv4.PacketConn` (DHCP reply interface) |
| `golang.org/x/sys` | BSD-3-Clause | `SO_BINDTODEVICE` / Windows service |
| `modernc.org/sqlite` | BSD-3-Clause | SQLite driver (pure Go) |

## 3. Go dependencies (غير مباشرة)

| Module | License |
|---|---|
| `github.com/dustin/go-humanize` | MIT |
| `github.com/google/uuid` | BSD-3-Clause |
| `github.com/josharian/native` | MIT |
| `github.com/mattn/go-isatty` | MIT |
| `github.com/ncruces/go-strftime` | MIT |
| `github.com/pierrec/lz4/v4` | BSD-3-Clause |
| `github.com/remyoudompheng/bigfft` | BSD-3-Clause |
| `github.com/u-root/uio` | BSD-3-Clause |
| `golang.org/x/text` | BSD-3-Clause |
| `modernc.org/libc` | BSD-3-Clause |
| `modernc.org/mathutil` | BSD-3-Clause |
| `modernc.org/memory` | BSD-3-Clause |

## 4. مكوّنات اختيارية / مستقبلية

| المكوّن | الترخيص | كيف يُستخدم | ملاحظة |
|---|---|---|---|
| **WinDivert** | LGPLv3 | DLL منفصل على Windows للـ forward/count/shape | لا نعدّله؛ نشر الـ DLL مع الإشارة للترخيص. راجع استثناءات الإصدار. |
| **AdGuard Home** | GPLv3 | بديل DNS/DHCP كعملية منفصلة (اختياري) | لا يُدمج كودها في النواة المدفوعة. |
| **Technitium DNS** | GPLv3 | بديل DNS/DHCP (اختياري) | قد يتعارض مع ICS على Windows. |
| **nDPI** | LGPLv3 | تصنيف تطبيقات (Phase 2) | يحتاج npcap على Windows. |
| **npcap** | proprietary freeware | capture driver لـ nDPI | **التوزيع التجاري يحتاج ترخيصاً من NMAP**. |
| **MikroTik RouterOS API** | واجهة عامة | Mode B adapter (مستقبلاً) | لا كود GPL من RouterOS. |
| **ZTE firmware** | proprietary | لا نوزّعه ولا نعدّله | لا API عام. |
| **SQLite** | Public Domain | محرك التخزين | عبر modernc (BSD). |

## 5. حدود Open-core

- **مفتوح (GPLv3):** البوابة، DHCP/DNS، الحصص، whitelist/blacklist، kill switch،
  الإدارة المحلية، datapath adapters.
- **مدفوع (عملية منفصلة):** اللوحة السحابية multi-tenant، نماذج AI والـ datasets،
  السياسة باللغة الطبيعية، التقارير المتقدمة.
- **قاعدة صارمة:** لا كود مدفوع داخل كود GPL. التواصل عبر HTTP API + mTLS.
- إن استُخدم مكوّن GPL (AdGuard/Technitium) كعملية منفصلة، تظل حدود الترخيص
  قائمة؛ راجع محامياً.

## 6. قبل الإصدار

1. `go-licenses report ./... > /tmp/licenses.txt` وراجع.
2. أرفق نصوص تراخيص WinDivert/npcap إن وُزّعت.
3. حدّث هذا الملف مع كل dependency جديدة.
