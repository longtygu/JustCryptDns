<p align="center">
  <img src="docs/app-icon.png" alt="JustCryptDns" width="112" height="112" />
</p>

<h1 align="center">JustCryptDns</h1>

<p align="center">
  <strong>Bảo mật DNS mã hóa, Vượt chặn DPI không cần kernel driver, Tối ưu Gaming &amp; Lá chắn kết nối Windows</strong><br>
  <strong>Encrypted DNS Security, Driverless DPI Bypass, Gaming Optimization &amp; Connection Security Shield for Windows 10/11 (x64)</strong>
</p>

<p align="center">
  <img alt="Version" src="https://img.shields.io/badge/Version-v1.9.2-4F8CFF?style=flat-square" />
  <img alt="Platform" src="https://img.shields.io/badge/Platform-Windows%2010%2022H2%20%2F%2011%20x64-0EA5E9?style=flat-square" />
  <img alt="Runtime" src="https://img.shields.io/badge/.NET-8.0%20WPF-512BD4?style=flat-square" />
  <img alt="Tests" src="https://img.shields.io/badge/Tests-274%20Passing-22C55E?style=flat-square" />
  <img alt="License" src="https://img.shields.io/badge/License-MIT-F59E0B?style=flat-square" />
</p>

<p align="center">
  <a href="#justcryptdns-tiếng-việt">🇻🇳 Tiếng Việt</a> •
  <a href="#công-nghệ-áp-dụng">🧰 Công nghệ</a> •
  <a href="#biểu-đồ-cấu-trúc-dự-án">🏗️ Kiến trúc</a> •
  <a href="#cách-ứng-dụng-hoạt-động">⚙️ Cơ chế hoạt động</a> •
  <a href="#justcryptdns-english">🇬🇧 English</a> •
  <a href="https://github.com/longtygu/JustCryptDns/releases/latest">⬇️ Latest Release</a>
</p>

---

<a id="justcryptdns-tiếng-việt"></a>
# JustCryptDns [ TIẾNG VIỆT ]

**JustCryptDns** là bộ công cụ bảo mật mạng và DNS mã hóa thế hệ mới viết bằng C# / WPF (.NET 8) dành riêng cho **Windows 10 (22H2+) và Windows 11 x64**. Ứng dụng kết hợp **Proxy DNS cục bộ (DoH / DoT / DNSCrypt v2)**, **Vượt chặn DPI thuần C# không cần kernel driver** (an toàn với Anti-Cheat), **Chuyển đổi 5 chế độ vận hành thông minh**, **Tối ưu độ trễ chơi game**, **Giám sát kết nối kèm Lá chắn Windows Firewall** và **Nhật ký hoạt động tập trung** — tất cả chạy ổn định qua Windows Service với mức tiêu thụ tài nguyên cực thấp khi thu nhỏ xuống khay hệ thống.

> **Phiên bản hiện tại: `v1.9.2`** — Giao diện **13 phân mục**, Schema cấu hình `v19`, **278 bài kiểm thử tự động**, biểu tượng ứng dụng hiện đại mới, mục **Nhật ký hoạt động (Activity Logs)** ngay dưới Giám sát kết nối trong nhóm Công cụ, làm mới trang **Thông tin ứng dụng** kèm cửa sổ **Donate VietQR 5 mốc**, sửa xung đột giả Port 53 với `svchost` (`0.0.0.0:53`), **bộ chuyển 5 chế độ vận hành** trên bảng điều khiển mini dưới taskbar, gói tối ưu hiệu năng **P0–P2** và bộ gia cố bảo mật `v1.8.8`.

<p align="center">
  <img src="docs/screenshots/dashboard-vi.png" alt="JustCryptDns Dashboard Tiếng Việt" width="100%" />
</p>

---

## 📸 Ảnh minh họa giao diện thực tế (v1.8.7)

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dns-manager-vi.png" alt="Quản lý DNS &amp; Chuyển đổi dự phòng" /><br>
      <sub><b>Quản lý DNS</b> — Proxy cục bộ IPv4/IPv6, tự động tránh xung đột cổng 53 &amp; 5354, cấu hình card mạng an toàn 6 bước</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/bypass-vi.png" alt="Vượt DPI &amp; Tunnel" /><br>
      <sub><b>Vượt DPI &amp; Tunnel</b> — Tách mảnh TLS thuần C#, Auto-PAC thông minh (Game đi thẳng 100%, 0 ms lag) &amp; tự sửa lỗi 4 tầng</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/gaming-vi.png" alt="Tối ưu chơi game" /><br>
      <sub><b>Tối ưu chơi game</b> — Đo kiểm đa tên miền (P95, Jitter, độ tin cậy), 8+ hồ sơ game &amp; ghim resolver ổn định khi vào trận</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/connections-vi.png" alt="Giám sát kết nối &amp; Lá chắn bảo mật" /><br>
      <sub><b>Giám sát kết nối &amp; Firewall</b> — Chống rò rỉ DNS (53/853), Lá chắn Đe dọa IP, xác minh chữ ký tiến trình &amp; Khóa mạng Khẩn cấp</sub>
    </td>
  </tr>
  <tr>
    <td colspan="2" align="center">
      <img src="docs/screenshots/appearance-vi.png" alt="Tùy biến Giao diện &amp; Trong suốt" width="72%" /><br>
      <sub><b>Tùy biến Giao diện</b> — Dark / Light / System / Custom, màu nhấn đạt chuẩn WCAG, Mica/Acrylic trên Win 11 &amp; DWM Blur trên Win 10</sub>
    </td>
  </tr>
</table>

---

## ✨ Tính năng nổi bật

| Phân hệ | Mô tả chi tiết |
|---|---|
| **⚡ Bộ chuyển 5 chế độ tức thì** | Chuyển nhanh ngay trên Tổng quan giữa **Tốc độ cao**, **Chế độ Game**, **Cân bằng**, **Tự động (Auto)** và **Bảo mật** với hồ sơ tùy chỉnh riêng cho từng chế độ và tự động chuyển ngữ cảnh thông minh. |
| **🛡️ Nhân DNS mã hóa đa giao thức** | Hỗ trợ đầy đủ **DNS over HTTPS (RFC 8484)**, **DNS over TLS (RFC 7858)**, **DNSCrypt v2 (`dnscrypt-proxy`)** và **UDP/TCP**; tích hợp `LocalDnsProxy` trên `127.0.0.1` / `127.0.0.2:53` (+ IPv6 `::1`), chống vòng lặp DNS (`DnsLoopGuard`) và tự phát hiện xung đột cổng. |
| **🔁 Tự động chọn cổng trống DNSCrypt** *(Mới v1.8.7)* | Kiểm tra sẵn cả **UDP và TCP** trước khi chạy `dnscrypt-proxy`, tự động nhảy sang dải cổng dự phòng (`15354`, `15355`, `15356`, `25354`, `35354` hoặc ephemeral port) nếu cổng `5354` bị dịch vụ khác (như Apple Bonjour `mDNSResponder.exe`) chiếm giữ, kèm cô lập file cấu hình theo PID giữa Service và UI. |
| **🚀 Vượt chặn DPI thuần C# (Không Kernel Driver)** | Tách mảnh TLS Record/CH thuần C# không xung đột Anti-Cheat; hỗ trợ **Auto-PAC Windows thông minh** (lưu lượng trận game đi thẳng 100%, chỉ tên miền bị chặn/như Steam, Discord, web mới qua proxy), chế độ toàn bộ web (`AllWebsitesSmart`), tự sửa lỗi 4 tầng (`16B / Direct / Tunnel`) và tùy chọn kết hợp **Cloudflare WARP**. |
| **🎮 Tối ưu chơi game (Gaming Engine)** | Đo kiểm đa tên miền song song với các chỉ số thực: **Avg, Min, Max, P95, Jitter, tỷ lệ thành công và điểm tin cậy**; 8 hồ sơ game dựng sẵn + hồ sơ tùy chỉnh; chế độ **Gaming Mode** ghim resolver ổn định giữa trận và khóa chống nhảy sang resolver chậm. |
| **🌐 Thư viện Resolver &amp; Định tuyến thông minh** | Tích hợp Cloudflare, Google, Quad9, OpenDNS, AdGuard, Control D, NextDNS, Mullvad, DNS0 + thêm máy chủ tùy chỉnh; định tuyến theo tên miền (`Exact`, `Domain & Subdomains`, `Wildcard`), hỗ trợ **Local DNS Rewrites** cho mạng LAN/dev và nhập/xuất hồ sơ JSON. |
| **🧹 Lọc DNS &amp; Bộ nhớ đệm TTL thông minh** | Danh sách chặn Quảng cáo, Theo dõi, Mã độc, Lừa đảo, Telemetry, danh sách `hosts`, danh sách cho phép (`Allowlist`), bảo vệ tên miền thiết yếu của Windows, hỗ trợ **Serve-Stale** (phục vụ bản ghi hết hạn khi mạng chập chờn) và **Prefetch** tự làm mới truy vấn hay dùng. |
| **🔒 Giám sát kết nối &amp; Lá chắn Firewall** | Theo dõi bảng TCP/UDP thời gian thực (`0% CPU` khi rời tab hoặc thu nhỏ), kiểm tra chữ ký tiến trình, tích hợp **Threat Intelligence** cảnh báo/chặn IP độc hại, **DNS Leak Guard** chặn rò rỉ cổng `53/853` qua Firewall và nút **Khóa mạng Khẩn cấp (Kill Switch)**. |
| **🩺 Tự thích nghi mạng &amp; An toàn Windows 6 bước** | Tự động sao lưu DNS/Proxy cũ trước khi áp dụng, kiểm tra SHA-256 bản sao lưu, thăm dò kết nối (`connectivity probe`), **tự động hoàn tác (auto-rollback)** nếu lỗi, tự nhường đường khi phát hiện VPN đang chạy, tạm dừng 5 phút khi gặp **Captive Portal** (Wi-Fi công cộng), tự vá khi DNS card mạng bị trôi và tự phục hồi qua `RunOnce` sau sập nguồn. |
| **⚙️ Windows Service chạy nền &amp; Tray Control Center** | Dịch vụ `JustCryptDnsService` (LocalSystem) chạy độc lập với giao diện qua Named Pipe IPC bảo mật ACL (`JustCryptDns.Ipc.v1`); UI trì hoãn khởi tạo cửa sổ khi `StartMinimized = true` để tiết kiệm RAM, đi kèm bảng điều khiển nhanh ở khay hệ thống, **Command Palette (`Ctrl+K`)**, song ngữ **Tiếng Việt / English** tức thì và tự động cập nhật trực tiếp từ GitHub Releases. |

---

<a id="công-nghệ-áp-dụng"></a>
## 🧰 Công nghệ áp dụng trong dự án

| Tầng / Lĩnh vực | Công nghệ &amp; Thư viện chính | Vai trò trong JustCryptDns |
|---|---|---|
| **Nền tảng &amp; Biên dịch** | `.NET 8.0` (`net8.0` / `net8.0-windows`), C# mới nhất, **Tiered PGO**, Workstation GC | Tối ưu độ trễ khởi động và giữ mức RAM nền thấp khi thu nhỏ xuống khay hệ thống (`ConcurrentGarbageCollection=false` cho UI). |
| **Giao diện Desktop (UI/UX)** | **WPF (Windows Presentation Foundation)**, mô hình **MVVM**, `CommunityToolkit.Mvvm 8.4.0` | Xây dựng 12 trang chức năng, Custom WindowChrome, Command Palette (`Ctrl+K`), Virtualized Live Monitor &amp; Tray Control Center. |
| **Dịch vụ nền &amp; DI** | `Microsoft.Extensions.DependencyInjection 8.0.1`, `Microsoft.Extensions.Hosting` &amp; `WindowsServices 8.0.1` | Vận hành `JustCryptDnsService` dưới quyền `LocalSystem`, tự phục hồi và đồng bộ vòng đời toàn hệ thống. |
| **Giao tiếp liên tiến trình (IPC)** | **Named Pipe Server/Client** (`JustCryptDns.Ipc.v1`) + `PipeSecurity` ACL | Truyền bản tin JSON có tiền tố độ dài (length-prefixed framing) giữa UI không cần quyền Admin liên tục và Windows Service chạy nền. |
| **Nhân DNS &amp; Mạng** | `System.Net.Sockets`, `HttpClient` (`SocketsHttpHandler`), `SslStream`, `DnsPacket` RFC Wire Parser | Tự xử lý hoàn toàn gói tin DNS Wire, **DoH (RFC 8484)**, **DoT (RFC 7858)**, UDP/TCP và quản lý tiến trình con `dnscrypt-proxy` (**DNSCrypt v2**). |
| **Vượt chặn DPI thuần C#** | `LocalSmartBypassProxy` (HTTP CONNECT / SOCKS5), `LocalPacHttpServer`, `TlsClientHelloFragmenter` | Tách mảnh gói TLS ClientHello/Record ngay ở tầng ứng dụng kết hợp **Auto-PAC**, không cài kernel driver, không xung đột Anti-Cheat. |
| **Tích hợp Windows cấp thấp** | P/Invoke (`[LibraryImport]` &amp; `[DllImport]`): `iphlpapi.dll`, `dnsapi.dll`, `wininet.dll`, `wintrust.dll`, `dwmapi.dll`, `shell32.dll`, `user32.dll`, `kernel32.dll`, `advapi32.dll` | Đọc bảng kết nối TCP/UDP, áp dụng System PAC, kiểm tra chữ ký tiến trình, hiệu ứng Mica/Acrylic/DWM Blur, icon khay hệ thống không cần WinForms, và Job Object tự dọn tiến trình con (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`). |
| **Lưu trữ, Log &amp; Cập nhật** | `System.Text.Json` (Schema `v19`), `Serilog 4.2.0` + `Serilog.Sinks.File 6.0.0`, SHA-256 + GitHub Releases API | Lưu cấu hình nguyên tử (`atomic save`), tự sửa lỗi file hỏng, xoay vòng nhật ký dung lượng giới hạn và kiểm chứng SHA-256 trước khi cập nhật. |
| **Kiểm thử &amp; Đóng gói** | `xUnit 2.9.2`, STA WPF Smoke Harness, PowerShell (`Build-Release.ps1`), **Inno Setup 6 (`ISCC.exe`)** | 259 bài kiểm thử tự động offline và đóng gói `win-x64` self-contained (`.exe` installer + `.zip` portable + `SHA256SUMS.txt`). |

---

<a id="biểu-đồ-cấu-trúc-dự-án"></a>
## 🏗️ Biểu đồ cấu trúc dự án

```mermaid
flowchart TB
    subgraph UI["JustCryptDns.App (WPF UI - MVVM / WinExe)"]
        Shell["MainWindow & 12 Pages (ShellViewModel)"]
        Tray["TrayIconService & TrayControlCenterWindow"]
        Hybrid["HybridDnsEngineProxy & HybridBypassEngineProxy"]
    end

    subgraph SVC["JustCryptDns.Service (LocalSystem Windows Service)"]
        Worker["DnsBackgroundWorker & ServiceStateManager"]
        PipeSrv["NamedPipeIpcServer (JustCryptDns.Ipc.v1)"]
    end

    subgraph ENGINE["Tầng xử lý DNS & Mạng"]
        DNS["JustCryptDns.DNS (LocalDnsProxy, DoH, DoT, DNSCryptProxyManager, Routing, Filtering, Cache)"]
        NET["JustCryptDns.Network (BypassEngineService, Auto-PAC, Gaming, Failover, ConnectionMonitor, SecurityShield)"]
    end

    subgraph INFRA["Tầng Hạ tầng & Lõi"]
        Infra["JustCryptDns.Infrastructure (WindowsDns, WindowsProxy, WindowsFirewall, IPC, Registry RunOnce, Updater, Serilog)"]
        Core["JustCryptDns.Core (Models, Interfaces, AppSettings Schema v19, Migrations)"]
        Store[("C:\\ProgramData\\JustCryptDns\\settings.json + backups + logs")]
    end

    subgraph OS["Windows OS & Upstream"]
        WinNet["Windows Network Adapter, System Proxy & Windows Firewall"]
        Upstream["Encrypted DNS Upstreams & Blocked Web Targets"]
    end

    Shell --> Hybrid
    Tray --> Hybrid
    Hybrid -- "Named Pipe IPC (ACL Protected)" --> PipeSrv
    Hybrid -. "Fallback nếu không có Service" .-> DNS
    Hybrid -. "Fallback nếu không có Service" .-> NET
    PipeSrv --> Worker
    Worker --> DNS
    Worker --> NET
    DNS --> Core
    NET --> DNS
    NET --> Core
    Infra --> Core
    Worker --> Infra
    Shell --> Infra
    Infra <--> Store
    Infra <--> WinNet
    DNS <--> Upstream
    NET <--> Upstream
```

---

<a id="cách-ứng-dụng-hoạt-động"></a>
## ⚙️ Cách ứng dụng hoạt động

### 1. Kiến trúc 2 tiến trình thống nhất (Service + UI tối ưu tài nguyên)
- **Chế độ Cài đặt (Installed Mode):** Dịch vụ nền **`JustCryptDnsService`** chạy dưới quyền `LocalSystem` ngay khi Windows khởi động (với `DelayedAutostart = 0`), khởi tạo nhân DNS (`127.0.0.1` / `127.0.0.2:53`), bộ vượt DPI (`127.0.0.1:10808` + PAC `10809`) và Firewall **DNS Leak Guard** độc lập hoàn toàn với giao diện.
- **Giao diện `JustCryptDns.exe`:** Giao tiếp với Service qua Named Pipe **`JustCryptDns.Ipc.v1`**. Khi người dùng bật **Khởi động thu nhỏ (`StartMinimized`)**, ứng dụng chỉ tạo icon khay hệ thống và **trì hoãn khởi tạo `MainWindow`** cho đến khi bạn mở app, đồng thời tự động cắt giảm RAM (`working-set trim`) và đưa CPU nền của các màn hình giám sát về `0%`.
- **Chế độ Portable:** Khi không có Windows Service (hoặc chạy bản kèm `portable.flag`), `HybridDnsEngineProxy` và `HybridBypassEngineProxy` tự động chuyển sang chạy nhân cục bộ ngay trong tiến trình ứng dụng mà không thay đổi trải nghiệm.

### 2. Luồng xử lý mỗi truy vấn DNS

```mermaid
flowchart LR
    App["Ứng dụng / Trình duyệt Windows"] -->|"UDP / TCP :53"| Proxy["LocalDnsProxy (127.0.0.1 / 127.0.0.2)"]
    Proxy --> Loop["DnsLoopGuard (Chống vòng lặp)"]
    Loop --> Filter["DnsFilteringService (Allowlist / Blocklist / Windows Guard)"]
    Filter -->|"Bị chặn"| Sink["NXDOMAIN / 0.0.0.0"]
    Filter -->|"Hợp lệ"| Rewrite["Local DNS Rewrites"]
    Rewrite --> Cache["DnsCacheService (TTL / Serve-Stale / Prefetch)"]
    Cache -->|"Cache Hit"| Reply["Trả kết quả ngay + Ghi Live Monitor"]
    Cache -->|"Cache Miss"| Route["DnsRoutingService & Gaming Pinning"]
    Route --> Up["Upstream (DoH / DoT / DNSCrypt v2 / UDP-TCP)"]
    Up -->|"Lỗi / Timeout"| Fail["DnsFailoverService (Chuyển resolver dự phòng)"]
    Fail --> Up
    Up --> Reply
```

1. **Tiếp nhận & Chống vòng lặp:** `LocalDnsProxy` lắng nghe đồng thời UDP và TCP trên IP loopback đã cấu hình (tự đổi sang `127.0.0.2:53` nếu `127.0.0.1:53` đã có phần mềm khác chiếm), sau đó `DnsLoopGuard` chặn mọi cấu hình trỏ ngược về chính nó.
2. **Lọc tên miền & Bảo vệ Windows:** `DnsFilteringService` ưu tiên kiểm tra **Allowlist**, ngoại lệ tạm thời, **Essential Windows Domain Safeguard** (không bao giờ vô tình chặn cập nhật/kích hoạt Windows) rồi mới áp dụng Blocklist (Quảng cáo, Theo dõi, Mã độc, Phishing, Telemetry, Hosts).
3. **Local Rewrites & Bộ nhớ đệm TTL thông minh:** Tên miền nội bộ khớp quy tắc rewrite được trả lời tức thì; các truy vấn ngoài đi qua `DnsCacheService` hỗ trợ **Serve-Stale** (trả bản ghi cũ tạm thời khi mạng vừa rớt) và **Prefetch** (tự làm mới âm thầm trước khi hết hạn TTL).
4. **Định tuyến, DNSCrypt v2 & Failover:** `DnsRoutingService` chọn upstream theo quy tắc tên miền (chế độ Game sẽ ghim chặt resolver để tránh nhảy server giữa trận). Riêng **DNSCrypt v2**, `DnsCryptProxyManager` tự thăm dò cả UDP+TCP để chọn cổng nội bộ trống (`15354`, `15355`, ... tránh đụng cổng `5354` của `mDNSResponder.exe`), định tuyến qua `ActivePort` thực tế và cô lập tệp cấu hình theo PID. Nếu upstream quá hạn, `DnsFailoverService` tự thử lại hoặc chuyển sang resolver dự phòng được mã hóa.

### 3. Cơ chế Vượt chặn DPI không dùng Kernel Driver & Tách lưu lượng Game

```mermaid
flowchart LR
    Net["Lưu lượng mạng Windows"] -->|"Truy vấn script PAC (127.0.0.1:10809)"| PAC["Auto-PAC Smart Filter"]
    PAC -->|"Game Server / LAN / Web thường"| Direct["Đi thẳng 100% (0 ms độ trễ Proxy)"]
    PAC -->|"Tên miền bị chặn DPI (Steam, Discord, Rule...)"| SmartProxy["LocalSmartBypassProxy (127.0.0.1:10808)"]
    SmartProxy -->|"HTTPS ClientHello"| Frag["TlsClientHelloFragmenter (Tách mảnh TLS Record/CH)"]
    Frag -->|"Lỗi kết nối?"| SelfHeal["Tự sửa lỗi 4 tầng (Thử 16B -> Direct -> Tunnel / WARP)"]
    Frag --> Target["Máy chủ đích (Vượt DPI của ISP)"]
```

- **An toàn với Anti-Cheat:** Khác với các công cụ cài driver WinDivert/NDIS dễ xung đột với Vanguard, EAC hay BattlEye, JustCryptDns chạy hoàn toàn ở User-Mode bằng **System Auto-PAC** (`LocalPacHttpServer`) kết hợp **Local Smart Proxy** (`LocalSmartBypassProxy`).
- **Tách riêng lưu lượng Game:** Các tên miền và kết nối trận đấu game đi thẳng **DIRECT (100%)** với `0 ms` độ trễ thêm vào; chỉ những tên miền trong danh sách vượt chặn hoặc chế độ Web thông minh (`AllWebsitesSmart`) mới đi qua bộ tách mảnh TLS (`TlsClientHelloFragmenter`).
- **Tự phục hồi kết nối 4 tầng:** Khi một trang web gặp reset TCP/TLS từ nhà mạng, hệ thống tự động thử hạ kích thước mảnh về `16 byte`, thử kết nối thẳng hoặc chuyển qua đường hầm dự phòng/WARP để đảm bảo truy cập ổn định.

### 4. Quy trình bảo vệ 6 bước, Tự thích nghi mạng & Lá chắn Firewall
- **An toàn cấu hình Windows:** Trước khi sửa DNS của card mạng hoặc Proxy Windows, JustCryptDns luôn sao lưu cấu hình gốc kèm mã kiểm tra **SHA-256**, áp dụng địa chỉ mới, chạy **thăm dò kết nối thực tế** (`connectivity probe`), **tự động hoàn tác (auto-rollback)** nếu mất mạng, và ghi khóa **`RunOnce`** để tự dọn sạch cấu hình DNS/Proxy nếu máy sập nguồn đột ngột.
- **Tự thích nghi theo ngữ cảnh:** Tự động phát hiện khi bạn bật VPN để nhường quyền DNS cho VPN; tự động tạm dừng 5 phút khi phát hiện cổng đăng nhập Wi-Fi công cộng (**Captive Portal**); và tự vá lại DNS nếu Windows/DHCP ghi đè trôi khỏi `127.0.0.1`/`127.0.0.2`.
- **Lá chắn kết nối:** Đọc bảng socket hệ thống qua `iphlpapi.dll`, xác minh chữ ký số tiến trình qua `wintrust.dll`, đối chiếu IP với cơ sở dữ liệu đe dọa (**Threat Intelligence**), khóa rò rỉ cổng `53/853` qua **Windows Firewall (DNS Leak Guard)** và cung cấp nút **Khóa mạng Khẩn cấp (Emergency Lockdown)** tức thời.

---

## 📦 Cài đặt &amp; Sử dụng nhanh

1. Truy cập trang **[GitHub Releases](https://github.com/longtygu/JustCryptDns/releases/latest)** để tải về:
   - **`JustCryptDns-1.9.2-win-x64-setup.exe`** *(Khuyên dùng)*: Trình cài đặt hoàn chỉnh kèm đăng ký dịch vụ nền `JustCryptDnsService` (tự khởi động cùng Windows, giữ DNS hoạt động ngay cả khi đóng UI).
   - **`JustCryptDns-1.9.2-win-x64-portable.zip`**: Bản chạy trực tiếp không cần cài đặt (chứa tệp đánh dấu `portable.flag`, lưu toàn bộ cấu hình và log ngay trong thư mục ứng dụng).
   - **`SHA256SUMS.txt`**: Mã băm SHA-256 dùng để xác minh toàn vẹn tệp tải về.
2. **Yêu cầu hệ thống**: Windows 10 22H2 trở lên hoặc Windows 11 (x64). Bản phát hành chính thức đã đóng gói **self-contained (.NET 8)**, không cần cài thêm .NET Runtime trên máy người dùng.
3. **Không thu thập dữ liệu (Zero Telemetry)**: Mọi phân tích, lọc và ghi nhật ký diễn ra hoàn toàn cục bộ trên máy của bạn.

---

## 🛠️ Biên dịch &amp; Đóng gói từ mã nguồn

Yêu cầu cho nhà phát triển: **.NET SDK 8.0+**, Windows 10/11 x64, và tùy chọn **Inno Setup 6 (`ISCC.exe`)** để đóng gói bộ cài `.exe`.

```powershell
# Khôi phục và biên dịch chế độ Release
dotnet build JustCryptDns.sln -c Release

# Chạy toàn bộ 274 bài kiểm thử đơn vị & tích hợp (chạy offline)
dotnet test JustCryptDns.sln -c Release --no-build

# Chạy trực tiếp ứng dụng UI
dotnet run --project src/JustCryptDns.App

# Đóng gói đầy đủ bản phát hành win-x64 (self-contained, portable ZIP, setup.exe, SHA256SUMS.txt)
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\Build-Release.ps1 -Version "1.9.2"
```

---

## 🗂️ Cấu trúc giải pháp (Solution Layout) &amp; Vị trí dữ liệu

| Thành phần | Vai trò |
|---|---|
| `src/JustCryptDns.Core` | Mô hình dữ liệu, interfaces, schema cấu hình `AppSettings` (v19), nâng cấp dữ liệu tự động (không phụ thuộc UI/Windows) |
| `src/JustCryptDns.DNS` | Nhân DNS (`LocalDnsProxy`, DoH, DoT, DNSCrypt v2, UDP/TCP, Routing, Filtering, TTL/Serve-Stale/Prefetch Cache) |
| `src/JustCryptDns.Network` | Thông tin mạng, `BypassEngineService` (TLS fragment + Auto-PAC), Gaming Benchmark, Failover, Diagnostics, Connection Monitor &amp; Security Shield |
| `src/JustCryptDns.Infrastructure` | Tích hợp Windows (DNS adapter, System Proxy, Firewall, ACL, Registry Run/RunOnce, Named Pipe IPC), GitHub Updater, JSON atomic storage, Serilog |
| `src/JustCryptDns.Service` | Windows Service độc lập (`JustCryptDnsService`) chạy nền và tự đồng bộ trạng thái với UI |
| `src/JustCryptDns.App` | Giao diện WPF hiện đại (MVVM / `CommunityToolkit.Mvvm`), 13 trang chức năng (gồm Nhật ký hoạt động), Tray Control Center, Command Palette, song ngữ `en`/`vi` |
| `tests/JustCryptDns.Tests` | Bộ kiểm thử xUnit (274 tests bao phủ DNS, Bypass, Service IPC, Activity Logs, Tray/Window lifecycle, Performance &amp; Security Hardening) |
| `tools/` &amp; `installer/` | Script đóng gói phát hành, tạo chuỗi tài nguyên `strings.tsv`, icon, chụp ảnh giao diện `DevSnapshot`, và cấu hình Inno Setup |

**Vị trí lưu trữ dữ liệu:**
- **Bản cài đặt (Installed mode)**: `C:\ProgramData\JustCryptDns\settings.json` (kèm `backups\` và `logs\service-*.log`, `logs\ui-*.log` xoay vòng giới hạn dung lượng) — giúp Service (LocalSystem) và UI chia sẻ cùng một cấu hình thống nhất. Tệp tạm cập nhật được tải về `%LOCALAPPDATA%\JustCryptDns\updates\`.
- **Bản Portable** *(khi có `portable.flag`)*: Lưu trực tiếp trong thư mục con `data\` cạnh `JustCryptDns.exe`.

**Biến môi trường hỗ trợ phát triển:**

| Biến môi trường | Tác dụng |
|---|---|
| `JUSTCRYPTDNS_DATA_DIR` | Dùng thư mục dữ liệu riêng cho chế độ portable hoặc kiểm thử cô lập |
| `JUSTCRYPTDNS_SOFTWARE_RENDER=1` | Ép WPF kết xuất bằng phần mềm (phù hợp VM / GPU không tương thích) |
| `JUSTCRYPTDNS_SNAPSHOT_DIR` | Tự động chụp ảnh PNG các trang (`JUSTCRYPTDNS_SNAPSHOT_PAGES`, `JUSTCRYPTDNS_SNAPSHOT_SUFFIX`, `JUSTCRYPTDNS_SNAPSHOT_START_ENGINE=0`, `JUSTCRYPTDNS_SNAPSHOT_EXIT=1`) |

Xem thêm: [Hướng dẫn sử dụng](docs/USER_GUIDE.md) • [Xử lý sự cố](docs/TROUBLESHOOTING.md) • [Đo kiểm hiệu năng](docs/PERFORMANCE.md) • [Kiến trúc &amp; Lộ trình](docs/ROADMAP.md) • [Third-Party Notices](THIRD-PARTY-NOTICES.md)

---

<a id="justcryptdns-english"></a>
# JustCryptDns [ ENGLISH ]

**JustCryptDns** is an advanced encrypted DNS, driverless DPI bypass, gaming latency optimization, and connection security suite for **Windows 10 (22H2+) and Windows 11 (x64)** built with C# / WPF on .NET 8. It runs cleanly via an independent `LocalSystem` Windows Service (`JustCryptDnsService`) with near-zero idle memory/CPU footprint when minimized to the system tray.

> **Current Release: `v1.9.2`** — **13 UI sections**, versioned JSON schema `v19`, **278 automated tests**, refreshed rounded app icon, unified **Activity Logs** viewer under Tools (live Service/UI/Recovery log filtering, search, copy &amp; export), refreshed **About &amp; Architecture** window with offline 5-tier VietQR **Donate** dialog, Port 53 wildcard `svchost` coexistence fix, 5-mode quick switcher in the taskbar Tray Control Center, P0–P2 performance optimizations, and `v1.8.8` security hardening.

<p align="center">
  <img src="docs/screenshots/dashboard-en.png" alt="JustCryptDns Dashboard English" width="100%" />
</p>

## Core Capabilities

- **Unified Activity Logs Viewer (`v1.9.0`)**: Located under **Tools** right below **Connection Monitor** — streams live Serilog activity from `Service`, `Desktop UI`, and `Recovery` logs with source/level chips, instant keyword search, virtualized rendering, 2-second auto-refresh (0% idle CPU when inactive), clipboard copy, file export, and safe old-log cleanup.
- **5-Mode Operation Switcher (Dashboard &amp; Tray Mini Control Center, `v1.8.9`)**: Instant switching between **High Speed**, **Gaming Mode**, **Balanced**, **Auto**, and **Security** modes directly from the Dashboard or the compact taskbar Tray Control Center flyout, with per-mode customization and context rules.
- **P0–P2 Engine &amp; UI Performance Optimizations (`v1.8.9`)**: `64 KB` burst socket relay eliminating double `WSARecv` syscalls & per-chunk `CancellationTokenSource` allocations, single-syscall HTTP CONNECT header parsing, single-parse DNS cache with `PriorityQueue` eviction, unified `FrozenDictionary` blocklist lookup, `ArrayPool` UDP receive, coalesced incremental IPC polling, `TieredPGO` + `System.GC.ConserveMemory`, and shader-free GPU-composited Dashboard halos.
- **Multi-Protocol Encrypted DNS Engine**: Local DNS proxy (`127.0.0.1` / `127.0.0.2:53`, optional IPv6 `::1`) supporting **DoH (RFC 8484)**, **DoT (RFC 7858)**, **DNSCrypt v2 (`dnscrypt-proxy`)**, and **UDP/TCP**, complete with DNS loop guard (`DnsLoopGuard`) and port conflict detection.
- **Security Hardening (`v1.8.8`)**: Pinned official GitHub update origin with mandatory `SHA256SUMS.txt` verification & Zip-Slip/ReparsePoint guards, loopback/IMDS/DNS-rebinding SSRF blocking in `LocalSmartBypassProxy` & `LocalPacHttpServer`, fail-closed Named Pipe server path verification & Mandatory Integrity Level checks, NTFS owner verification for shared `dns-backup.json`, bounded HTTPS-only blocklist/threat feeds, and RFC 5452 question-section matching.
- **Automatic `dnscrypt-proxy` Free-Port Fallback (`v1.8.7`)**: Probes both UDP and TCP loopback availability before launching `dnscrypt-proxy`, automatically shifting from busy port `5354` to free fallback ports (`15354`, `15355`, `15356`, `25354`, `35354`, or ephemeral ports), retrying on bind conflicts, routing `DnsCryptUpstream` to the live `ActivePort`, and isolating runtime configs per PID.
- **Driverless Pure-C# DPI Bypass &amp; Smart Tunneling**: TLS Record/ClientHello fragmentation with zero kernel drivers (Anti-Cheat safe), **Smart Windows Auto-PAC** (100% direct traffic for game servers, smart proxying for blocked storefronts/websites like Steam and Discord), 4-tier self-healing (`16B / Direct / Tunnel`), and optional Cloudflare WARP routing.
- **Resolver Library &amp; Smart Routing**: Built-in Cloudflare, Google, Quad9, OpenDNS, AdGuard, Control D, NextDNS, Mullvad, DNS0 + custom endpoints, per-domain routing (`Exact`, `Domain & Subdomains`, `Wildcard`), Local DNS Rewrites, and live health checks.
- **DNS Filtering &amp; Smart TTL Cache**: Blocklists (Ads, Tracking, Malware, Phishing, Telemetry, custom/hosts), allowlists, essential Windows domain safeguard, positive/negative TTL cache, **Serve-Stale**, and query **Prefetch**.
- **Gaming Low Latency Engine**: Multi-domain parallel benchmarking (**Avg, Min, Max, P95, Jitter, success rate, reliability score**), 8 built-in + custom game profiles, and **Gaming Mode** with session resolver pinning.
- **Connection Monitor &amp; Windows Firewall Security Shield**: Real-time TCP/UDP connection viewer (`0%` background CPU when inactive), process digital signature inspection, **Threat Intelligence** IP blocking, **DNS Leak Guard** (blocking port `53/853` leaks), and **Emergency Lockdown** kill switch.
- **Network Adaptation &amp; 6-Step Windows Safety**: Atomic DNS/Proxy backup with SHA-256 verification, connectivity probing, auto-rollback on failure, automatic VPN deferral, 5-minute Captive Portal pause, adapter DNS drift self-healing, and `RunOnce` crash recovery.
- **Modern Customizable Desktop Experience**: 4 theme modes (Dark/Light/System/Custom), WCAG-verified accent colors, Windows 11 Mica/Acrylic &amp; Windows 10 DWM Blur transparency (`0–90%`), Tray Control Center flyout, **Command Palette (`Ctrl+K`)**, runtime **English / Vietnamese** localization, and GitHub Releases in-app auto-updater with SHA-256 verification.

## Tech Stack &amp; Architecture Overview

- **Core Platform &amp; UI**: `.NET 8.0` (`net8.0` / `net8.0-windows`) with Tiered PGO, WPF + MVVM (`CommunityToolkit.Mvvm 8.4.0`), `Microsoft.Extensions.DependencyInjection 8.0.1`, `Microsoft.Extensions.Hosting.WindowsServices 8.0.1`, `System.Text.Json` (versioned schema `v19`), `Serilog 4.2.0` (`Serilog.Sinks.File 6.0.0`), `xUnit 2.9.2` (`274` automated tests), and Inno Setup 6 (`win-x64` self-contained).
- **Win32 &amp; Network Stack**: ACL-secured Named Pipe IPC (`JustCryptDns.Ipc.v1`), raw DNS wire parsing, DoH (RFC 8484), DoT (RFC 7858), `dnscrypt-proxy` management with Job Object child cleanup (`kernel32.dll`), driverless user-mode TLS ClientHello fragmentation + Auto-PAC (`wininet.dll`), live connection inspection (`iphlpapi.dll` + `wintrust.dll`), Windows Firewall integration, and DWM Backdrop interop (`dwmapi.dll`).
- **How It Works (Runtime Flow)**:
  1. **Unified Service + UI**: `JustCryptDnsService` (`LocalSystem`) hosts the DNS proxy, DPI bypass proxy, and Firewall policies persistently, while `JustCryptDns.exe` attaches over `JustCryptDns.Ipc.v1`, defers `MainWindow` allocation when `StartMinimized` is enabled, and trims idle memory automatically (or runs standalone in Portable mode).
  2. **DNS Query Pipeline**: Queries hit `LocalDnsProxy` (`127.0.0.1` / `127.0.0.2:53`) &rarr; `DnsLoopGuard` &rarr; `DnsFilteringService` (Allowlist / Essential Windows Guard / Blocklists) &rarr; Local Rewrites &rarr; TTL/Serve-Stale/Prefetch Cache &rarr; `DnsRoutingService` &amp; Gaming Pinning &rarr; Encrypted Upstream (with automatic UDP+TCP free-port selection for `dnscrypt-proxy`) &rarr; `DnsFailoverService`.
  3. **Driverless DPI Bypass**: `LocalPacHttpServer` (`127.0.0.1:10809`) routes game server traffic 100% **DIRECT** (`0 ms` overhead) while sending DPI-restricted web domains through `LocalSmartBypassProxy` (`127.0.0.1:10808`) for pure-C# TLS fragmentation and 4-tier self-healing.
  4. **6-Step Windows Safety**: Before applying adapter DNS or system proxy changes, backups are SHA-256 verified, connectivity-probed with automatic rollback on failure, protected by `RunOnce` boot recovery, and continuously adapted around VPNs, Captive Portals, and adapter DNS drift.

*(See the interactive [Architecture &amp; Pipeline Mermaid Diagrams](#biểu-đồ-cấu-trúc-dự-án) above.)*

## Quick Start &amp; Building

1. Download **`JustCryptDns-1.9.2-win-x64-setup.exe`** (recommended, installs `JustCryptDnsService`) or **`JustCryptDns-1.9.2-win-x64-portable.zip`** from **[GitHub Releases](https://github.com/longtygu/JustCryptDns/releases/latest)** along with `SHA256SUMS.txt`.
2. Both packages are self-contained (`win-x64`, Windows 10 22H2+ / Windows 11) and require no pre-installed .NET Runtime.

```powershell
dotnet build JustCryptDns.sln -c Release
dotnet test JustCryptDns.sln -c Release --no-build
.\tools\Build-Release.ps1 -Version "1.9.2"
```

| Data | Installed Mode | Portable Mode (`portable.flag`) |
|---|---|---|
| Settings &amp; Backups | `C:\ProgramData\JustCryptDns\settings.json` (`backups\`) | `<AppDir>\data\settings.json` |
| Logs (Serilog rolling) | `C:\ProgramData\JustCryptDns\logs\` (`ui-*.log`, `service-*.log`) | `<AppDir>\data\logs\` |
| Update Staging | `%LOCALAPPDATA%\JustCryptDns\updates\` | `%LOCALAPPDATA%\JustCryptDns\updates\` (or portable cache) |

**Zero telemetry is collected.** Nothing leaves your computer.

## License

Released under the [MIT License](LICENSE).
