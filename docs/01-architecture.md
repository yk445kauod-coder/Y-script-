# 01 — Architecture

## 1. المبادئ

1. **كل الترافيك يمر محلياً.** السحابة لا ترى packets؛ فقط policy/telemetry مجمّعة.
2. **الفصل بين data plane وcontrol plane.** قرار الفرض محلي، حتى لو الإنترنت/السحابة وقعت.
3. **ثلاثة تجريدات فقط:** Policy-as-Data، Decision API، Identity Source. كل نقاط
   الفرض (WinDivert، Router API، DNS) adapters وراء `datapath.Controller`.
4. **لا هجمات.** ممنوع ARP spoofing أو أي تقنية MITM هجومية.

## 2. المكوّنات

```mermaid
flowchart TB
  subgraph Cloud["Control plane (Phase 2, paid, separate process)"]
    CP["Multi-tenant API + Web"]
    POL["Policy compiler + signing"]
    AI["AI: domain / traffic classifiers<br/>NL policy translator"]
    DB[("PostgreSQL")]
    CP --> POL --> DB
    CP --> AI
  end

  subgraph LAN["Institution LAN (data plane stays here)"]
    subgraph GW["NAMES gateway (Windows Service / Linux)"]
      D["namesd"]
      DHCP["DHCP server<br/>(authoritative)"]
      DNS["DNS proxy<br/>block + ECH strip"]
      DEC["Policy engine<br/>(pure decision)"]
      Q["Quota ticker<br/>80% / 100%"]
      DP["datapath.Controller"]
      DB2[("SQLite<br/>policy + counters + events")]
      API["Local HTTP API + UI"]
      D --> DHCP
      D --> DNS
      D --> DEC
      D --> Q
      D --> DP
      D --> DB2
      D --> API
    end
    SW["Switch / APs (bridged)"]
    C1["Client 1"]
    C2["Client N"]
    R["ZTE router<br/>DHCP OFF, NAT/firewall"]
  end

  C1 --> SW --> GW
  C2 --> SW
  GW -->|"one-armed gateway<br/>SNAT"| R --> Internet
  CP -. "mTLS + signed policy<br/>(no user traffic)" .-> D
```

## 3. الوضع A — DHCP + gateway بكارت واحد

```mermaid
sequenceDiagram
  participant C as Client
  participant N as NAMES (one NIC)
  participant Z as ZTE router
  participant I as Internet

  C->>N: DHCPDISCOVER (broadcast)
  N-->>C: DHCPOFFER 192.168.50.100<br/>gw=192.168.50.1, dns=192.168.50.1
  C->>N: DHCPREQUEST
  N-->>C: DHCPACK
  C->>N: DNS query example.com
  N->>Z: forward to upstream DNS
  Z->>I: resolve
  I-->>N: answer
  N-->>C: answer (ECH stripped, blocked -> NXDOMAIN)
  C->>N: TCP/UDP to Internet (default gw)
  N->>N: nftables count + policy verdict + tc shape
  N->>Z: SNAT (masquerade) -> Z
  Z->>I: routed
  I-->>Z: reply
  Z-->>N: reply to SNAT address
  N-->>C: forwarded reply
```

**لماذا SNAT إلزامي:** الردود من الراوتر لازم ترجع لنفس الجهاز. بدون masquerade
الردود هتروح مباشرة للعميل عبر ZTE، والعدّاد/الفرض هيتم تجاوزهما.

**التكلفة:** كل packet يعدّي الكارت مرتين (ingress + egress). القياس الفعلي في
[docs/07-lab-and-benchmark.md](07-lab-and-benchmark.md).

## 4. الوضع B — Adapter لراوتر موجود

```mermaid
flowchart LR
  N["NAMES (no inline traffic)"] -- "RouterOS API / ubus / UniFi API" --> R["Router"]
  R --> C["Clients"]
  N -. "policy + counters" .-> DB[("SQLite")]
```

- MikroTik: `/ip/firewall/address-list`, `/queue/simple`, `/ip/dns/static`.
- OpenWrt: ubus + nftables.
- UniFi: controller API.
- **ZTE الحالي:** لا API عام موثوق → لا نعتمد عليه. يظل الوضع B جاهزاً كـ interface.

## 5. الوضع C — DNS فقط (fallback محدود)

DNS يمنع الدومينات لكن **لا** يضمن حصصاً ولا قطعاً كاملاً (IP مباشر، DoH، VPN).
مسموح كـ pilot فقط، وممنوع استخدامه لتحقيق Success Criteria الخاصة بالحصص.

## 6. Data plane على Linux (المنفَّذ)

```mermaid
flowchart LR
  subgraph kernel["Linux kernel"]
    F["forward hook"] --> A["chain acct<br/>priority -10<br/>sets up/down counters"]
    A --> E["chain enforce<br/>priority 0"]
    E -->|"ip saddr @blocked"| DROP["drop"]
    E -->|"ip daddr @blocked"| DROP
    E -->|"tcp/udp dport 53"| DROP
    E -->|"tcp/udp dport 853"| DROP
    E -->|"udp dport 443 (optional)"| DROP
    E -->|"ip saddr subnet"| ACCEPT["accept"]
    ACCEPT --> Q["tc egress HTB per IP<br/>(download shape)"]
    Q --> W["WAN"]
  end
```

- العدّ: sets `up` و`down` بـ `counter`، والـ daemon يقرأها كل ثانيتين.
- الحصة: stage `ok → throttle → block`.
- التبطئة: **HTB class** لكل IP على egress (شكل TCP سليم) + **police** على ingress
  للرفع. استخدمنا HTB بعد ما القياس أثبت أن `police` لوحده يسبب TCP collapse.
- القطع: عنصر في set `blocked` (src أو dst).
- `seen` set: أي IP في الـ subnet بيتكلم من غير lease → event `static_ip`.

## 7. Data plane على Windows (تصميم، غير منفَّذ)

- WinDivert (LGPLv3) يعمل كـ userspace diverter: redirect للـ forward، ثم
  `WinDivertSend` بعد العد/الفرض.
- SNAT عبر `Internet Connection Sharing` أو `New-NetNat` (Windows 10/11).
- التبطئة عبر `New-NetQosPolicy` أو token bucket في userspace.
- **تحذير:** ICS قد يتعارض مع Technitium DHCP/DNS. الحل: NAMES DHCP/DNS مدمجان،
  وICS للـ NAT فقط.
- كل هذا خلف نفس `datapath.Controller`؛ الـ policy engine لا يعرف الفرق.

## 8. نموذج التشغيل

```mermaid
flowchart LR
  MAIN["namesd main"] --> DHCPG["goroutine: DHCP"]
  MAIN --> DNSG["goroutine: DNS"]
  MAIN --> APIG["goroutine: HTTP API/UI"]
  MAIN --> TICK["ticker 2s: quota + datapath"]
  MAIN --> WD["watchdog (Windows service recovery)"]
  TICK --> ENGINE["policy.Evaluate()"]
  ENGINE --> DP["Controller.Apply()"]
  TICK --> DB[("SQLite")]
```

- **Fail-open / fail-closed:** لو الـ datapath أو DB فشل، `settings.fail_mode` يحدد
  هل يظل الترافيك ماشي (open) أو يتقطع (closed). الافتراضي للمدارس: open.
- **Watchdog:** Windows Service Recovery + فحص دوري لعملية الـ DHCP/DNS.
- **Emergency:** `namesctl emergency` يمسح nft/tc/NAT ويوقف الفرض فوراً.

## 9. لماذا Go؟

| المعيار | Go | Rust |
|---|---|---|
| سرعة التطوير | عالية | أقل |
| DHCP/DNS libraries | ناضجة | ناضجة لكن أكثر كوداً |
| Windows Service | `golang.org/x/sys/windows/svc` مباشر | `windows-service` crate |
| الأداء | كافٍ: الفرض في kernel (nft/WinDivert)، والـ daemon ليس على fast path | أعلى، لكن الفرق غير حاسم هنا |
| فريق/توظيف | أسهل | أصعب |

القرار: **Go** مع إبقاء كل OS-specific code خلف interfaces، حتى يمكن إضافة
Linux/mini-PC بسهولة. إن احتجنا لاحقاً userspace fast path ثقيل، يمكن كتابة
module بـ Rust خلف نفس الـ API.
