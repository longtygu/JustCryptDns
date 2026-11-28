# JustCryptDns

<p align="center">
  <strong>Bảo mật DNS mã hóa, Vượt chặn DPI không cần kernel driver, Tối ưu Gaming &amp; Lá chắn kết nối Windows</strong><br>
  <strong>Encrypted DNS Security, Driverless DPI Bypass, Gaming Optimization &amp; Connection Security Shield for Windows 10/11 (x64)</strong>
</p>

<p align="center">
  <img alt="Version" src="https://img.shields.io/badge/Version-v1.8.7-4F8CFF?style=flat-square" />
  <img alt="Platform" src="https://img.shields.io/badge/Platform-Windows%2010%2022H2%20%2F%2011%20x64-0EA5E9?style=flat-square" />
  <img alt="Runtime" src="https://img.shields.io/badge/.NET-8.0%20WPF-512BD4?style=flat-square" />
  <img alt="Tests" src="https://img.shields.io/badge/Tests-259%20Passing-22C55E?style=flat-square" />
  <img alt="License" src="https://img.shields.io/badge/License-MIT-F59E0B?style=flat-square" />
</p>

<p align="center">
  <a href="#justcryptdns-tiếng-việt">🇻🇳 Tiếng Việt</a> •
  <a href="#justcryptdns-english">🇬🇧 English</a> •
  <a href="https://github.com/longtygu/JustCryptDns/releases/latest">⬇️ Tải bản mới nhất / Latest Release</a> •
  <a href="docs/USER_GUIDE.md">📖 User Guide</a> •
  <a href="docs/TROUBLESHOOTING.md">🛠️ Troubleshooting</a>
</p>

---

<a id="justcryptdns-tiếng-việt"></a>
# JustCryptDns [ TIẾNG VIỆT ]

**JustCryptDns** là bộ công cụ bảo mật mạng và DNS mã hóa thế hệ mới viết bằng C# / WPF (.NET 8) dành riêng cho **Windows 10 (22H2+) và Windows 11 x64**. Ứng dụng kết hợp **Proxy DNS cục bộ (DoH / DoT / DNSCrypt v2)**, **Vượt chặn DPI thuần C# không cần kernel driver** (an toàn với Anti-Cheat), **Chuyển đổi 5 chế độ vận hành thông minh**, **Tối ưu độ trễ chơi game**, và **Giám sát kết nối kèm Lá chắn Windows Firewall** — tất cả chạy ổn định qua Windows Service với mức tiêu thụ tài nguyên cực thấp khi thu nhỏ xuống khay hệ thống.

> **Phiên bản hiện tại: `v1.8.7`** — Giao diện 12 phân mục, Schema cấu hình `v19`, **259/259 bài kiểm thử tự động đạt chuẩn**, tự động kiểm tra UDP/TCP tránh xung đột cổng `5354` (như `mDNSResponder.exe`/Bonjour) cho `dnscrypt-proxy`, tự động cấp quyền lại adapter DNS Windows và mở cửa sổ mượt mà từ khay hệ thống.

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

## 📦 Cài đặt &amp; Sử dụng nhanh

1. Truy cập trang **[GitHub Releases](https://github.com/longtygu/JustCryptDns/releases/latest)** để tải về:
   - **`JustCryptDns-1.8.7-win-x64-setup.exe`** *(Khuyên dùng)*: Trình cài đặt hoàn chỉnh kèm đăng ký dịch vụ nền `JustCryptDnsService` (tự khởi động cùng Windows, giữ DNS hoạt động ngay cả khi đóng UI).
   - **`JustCryptDns-1.8.7-win-x64-portable.zip`**: Bản chạy trực tiếp không cần cài đặt (chứa tệp đánh dấu `portable.flag`, lưu toàn bộ cấu hình và log ngay trong thư mục ứng dụng).
   - **`SHA256SUMS.txt`**: Mã băm SHA-256 dùng để xác minh toàn vẹn tệp tải về.
2. **Yêu cầu hệ thống**: Windows 10 22H2 trở lên hoặc Windows 11 (x64). Bản phát hành chính thức đã đóng gói **self-contained (.NET 8)**, không cần cài thêm .NET Runtime trên máy người dùng.
3. **Không thu thập dữ liệu (Zero Telemetry)**: Mọi phân tích, lọc và ghi nhật ký diễn ra hoàn toàn cục bộ trên máy của bạn.

---

## 🛠️ Biên dịch &amp; Đóng gói từ mã nguồn

Yêu cầu cho nhà phát triển: **.NET SDK 8.0+**, Windows 10/11 x64, và tùy chọn **Inno Setup 6 (`ISCC.exe`)** để đóng gói bộ cài `.exe`.

```powershell
# Khôi phục và biên dịch chế độ Release
dotnet build JustCryptDns.sln -c Release

# Chạy toàn bộ 259 bài kiểm thử đơn vị & tích hợp (chạy offline)
dotnet test JustCryptDns.sln -c Release --no-build

# Chạy trực tiếp ứng dụng UI
dotnet run --project src/JustCryptDns.App

# Đóng gói đầy đủ bản phát hành win-x64 (self-contained, portable ZIP, setup.exe, SHA256SUMS.txt)
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\Build-Release.ps1 -Version "1.8.7"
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
| `src/JustCryptDns.App` | Giao diện WPF hiện đại (MVVM / `CommunityToolkit.Mvvm`), 12 trang chức năng, Tray Control Center, Command Palette, song ngữ `en`/`vi` |
| `tests/JustCryptDns.Tests` | Bộ kiểm thử xUnit (259 tests bao phủ DNS, Bypass, Service IPC, Tray/Window lifecycle, Crash/Port conflict recovery) |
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

> **Current Release: `v1.8.7`** — 12 UI sections, versioned JSON schema `v19`, **259/259 automated tests passing**, automatic UDP+TCP port conflict resolution for `dnscrypt-proxy` (avoiding TCP `5354` collisions such as Apple Bonjour `mDNSResponder.exe`), Windows adapter DNS drift self-healing, and reliable tray window activation.

<p align="center">
  <img src="docs/screenshots/dashboard-en.png" alt="JustCryptDns Dashboard English" width="100%" />
</p>

## Core Capabilities

- **5-Mode Operation Switcher**: Instant switching between **High Speed**, **Gaming Mode**, **Balanced**, **Auto**, and **Security** modes with per-mode customization and context rules.
- **Multi-Protocol Encrypted DNS Engine**: Local DNS proxy (`127.0.0.1` / `127.0.0.2:53`, optional IPv6 `::1`) supporting **DoH (RFC 8484)**, **DoT (RFC 7858)**, **DNSCrypt v2 (`dnscrypt-proxy`)**, and **UDP/TCP**, complete with DNS loop guard (`DnsLoopGuard`) and port conflict detection.
- **Automatic `dnscrypt-proxy` Free-Port Fallback (`v1.8.7`)**: Probes both UDP and TCP loopback availability before launching `dnscrypt-proxy`, automatically shifting from busy port `5354` to free fallback ports (`15354`, `15355`, `15356`, `25354`, `35354`, or ephemeral ports), retrying on bind conflicts, routing `DnsCryptUpstream` to the live `ActivePort`, and isolating runtime configs per PID.
- **Driverless Pure-C# DPI Bypass &amp; Smart Tunneling**: TLS Record/ClientHello fragmentation with zero kernel drivers (Anti-Cheat safe), **Smart Windows Auto-PAC** (100% direct traffic for game servers, smart proxying for blocked storefronts/websites like Steam and Discord), 4-tier self-healing (`16B / Direct / Tunnel`), and optional Cloudflare WARP routing.
- **Resolver Library &amp; Smart Routing**: Built-in Cloudflare, Google, Quad9, OpenDNS, AdGuard, Control D, NextDNS, Mullvad, DNS0 + custom endpoints, per-domain routing (`Exact`, `Domain & Subdomains`, `Wildcard`), Local DNS Rewrites, and live health checks.
- **DNS Filtering &amp; Smart TTL Cache**: Blocklists (Ads, Tracking, Malware, Phishing, Telemetry, custom/hosts), allowlists, essential Windows domain safeguard, positive/negative TTL cache, **Serve-Stale**, and query **Prefetch**.
- **Gaming Low Latency Engine**: Multi-domain parallel benchmarking (**Avg, Min, Max, P95, Jitter, success rate, reliability score**), 8 built-in + custom game profiles, and **Gaming Mode** with session resolver pinning.
- **Connection Monitor &amp; Windows Firewall Security Shield**: Real-time TCP/UDP connection viewer (`0%` background CPU when inactive), process digital signature inspection, **Threat Intelligence** IP blocking, **DNS Leak Guard** (blocking port `53/853` leaks), and **Emergency Lockdown** kill switch.
- **Network Adaptation &amp; 6-Step Windows Safety**: Atomic DNS/Proxy backup with SHA-256 verification, connectivity probing, auto-rollback on failure, automatic VPN deferral, 5-minute Captive Portal pause, adapter DNS drift self-healing, and `RunOnce` crash recovery.
- **Modern Customizable Desktop Experience**: 4 theme modes (Dark/Light/System/Custom), WCAG-verified accent colors, Windows 11 Mica/Acrylic &amp; Windows 10 DWM Blur transparency (`0–90%`), Tray Control Center flyout, **Command Palette (`Ctrl+K`)**, runtime **English / Vietnamese** localization, and GitHub Releases in-app auto-updater with SHA-256 verification.

## Quick Start &amp; Building

1. Download **`JustCryptDns-1.8.7-win-x64-setup.exe`** (recommended, installs `JustCryptDnsService`) or **`JustCryptDns-1.8.7-win-x64-portable.zip`** from **[GitHub Releases](https://github.com/longtygu/JustCryptDns/releases/latest)** along with `SHA256SUMS.txt`.
2. Both packages are self-contained (`win-x64`, Windows 10 22H2+ / Windows 11) and require no pre-installed .NET Runtime.

```powershell
dotnet build JustCryptDns.sln -c Release
dotnet test JustCryptDns.sln -c Release --no-build
.\tools\Build-Release.ps1 -Version "1.8.7"
```

| Data | Installed Mode | Portable Mode (`portable.flag`) |
|---|---|---|
| Settings &amp; Backups | `C:\ProgramData\JustCryptDns\settings.json` (`backups\`) | `<AppDir>\data\settings.json` |
| Logs (Serilog rolling) | `C:\ProgramData\JustCryptDns\logs\` (`ui-*.log`, `service-*.log`) | `<AppDir>\data\logs\` |
| Update Staging | `%LOCALAPPDATA%\JustCryptDns\updates\` | `%LOCALAPPDATA%\JustCryptDns\updates\` (or portable cache) |

**Zero telemetry is collected.** Nothing leaves your computer.

## License

Released under the [MIT License](LICENSE).
