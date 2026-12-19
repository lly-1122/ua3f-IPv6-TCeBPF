# UA3F IPv6 TC eBPF 自编译产物与源码补丁

本仓库归档面向 OpenWrt ARM64 路由器（如 NX30Pro / 360T7）的 UA3F IPv6 TC eBPF 自编译产物、源码补丁和校验文件。

上游项目：<https://github.com/sunbk201/ua3f>

## 仓库内容

| 路径 | 说明 |
| --- | --- |
| `ua3f-v3.6.0-orig-linux-arm64` | UA3F v3.6.0 原始 ARM64 Linux 二进制，作为对比基线 |
| `ua3f-v3.7.0-ipv6tc-linux-arm64` | 应用 IPv6 TC eBPF 补丁后的 v3.7.0 ARM64 Linux 二进制 |
| `source-patch/ua3f-v3.7.0-ipv6tc.patch` | 相对上游 UA3F v3.7.0 的统一 diff 补丁 |
| `source-patch/internal/` | 补丁涉及的关键源码文件，包括 TC eBPF、Go 控制层、nftables 规则和测试 |
| `SHA256SUMS.txt` | 两个二进制和补丁文件的 SHA-256 校验值 |

## 补丁内容

- TC eBPF 增加 IPv6 数据包处理：识别以太网、VLAN、PPPoE 和裸三层 IPv6 报文，校验 IPv6 基本头，并解析常见的 IPv6 扩展头。
- Go 控制层同时收集 IPv4 和 IPv6 默认路由，筛选带 IPv4/IPv6 地址的 Ethernet/PPPoE 接口。
- 优先使用 TCX 挂载（Linux 6.6+）；旧内核回退到 `cls_bpf`，协议类型使用 `ETH_P_ALL`。
- IPv6 场景下支持 TCP SYN 时间戳清理、SYN 窗口设置、Hop Limit 修改和 QUIC 阻断。
- IPv4 的 IP ID 清零逻辑不会作用于 IPv6；IPv6 上没有 IP ID 字段，因此直接继续 TCX 链。
- 修改 IPv6 Hop Limit 时保护 NDP/ICMPv6、链路本地地址、组播地址以及 Hop Limit 为 255 的报文。
- nftables 增加 IPv6 LAN/跳过集合规则，并默认跳过 IPv6 TCP/443（HTTPS）流量；设置环境变量 `UA3F_SKIP_IPV6_HTTPS=0` 可关闭该跳过规则。
- 测试数据使用 RFC 5737 / RFC 3849 文档地址和本地管理 MAC，不包含真实网络地址。

## 校验文件

在 Linux 上执行：

```bash
sha256sum -c SHA256SUMS.txt
```

校验文件覆盖两个预编译二进制和补丁文件。部署前建议先确认校验结果。

## 使用提示

- 产物面向 `linux/arm64`，请确认路由器架构、OpenWrt 固件和内核支持 eBPF/TC。
- 不同设备、内核版本或固件环境不要直接套用，升级前请备份原二进制和配置，并保留回滚方案。
- `ua3f-v3.6.0-orig-linux-arm64` 是原版基线；`ua3f-v3.7.0-ipv6tc-linux-arm64` 是带 IPv6 TC eBPF 支持的版本。
- 部署时按上游 UA3F 的说明配置服务和启动参数。

## 复现补丁与构建

预编译二进制使用 Go 1.23.12 构建。补丁基于上游 UA3F v3.7.0，可参考以下方式应用：

```bash
git clone https://github.com/sunbk201/ua3f.git
cd ua3f
git checkout v3.7.0
git apply /path/to/ua3f-v3.7.0-ipv6tc.patch
```

交叉编译时按上游项目的构建入口执行，并设置目标平台，例如：

```bash
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o ua3f-linux-arm64 .
```

如果上游目录结构或构建入口不同，请以 UA3F 上游仓库的构建说明为准。

## 说明

- 本仓库用于自有路由器设备的调试和网络实验，请遵守当地法律法规及网络使用规范。
- UA3F 上游项目的版权和许可证归原作者所有；使用本仓库产物或补丁时，请同时遵循上游项目的许可证。
