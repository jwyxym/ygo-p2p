# iroh-android

在 Android 上以纯 Java 实现的 iroh 1.4.1 端点，目标是让 APK 不包含任何 `.so`，同时能与 YGOPro3 的 iroh 1.4.1 端点互通。

当前实现面向 YGOPro3 的 `ygopro3/p2p` 协议：直接 UDP、iroh relay（`https://p2p.ygopro3.cn`）、Ed25519 raw-public-key TLS 1.3、QUIC、iroh 房间票据以及 TCP-over-QUIC 隧道。

## 状态

- `minSdk 25`，Java 11，`compileSdk 35`，Android Gradle Plugin 8.13.0。
- 不依赖官方 `computer.iroh:iroh-android` AAR，也没有 JNI、JNA、FFM 或虚拟线程。
- 清除了库内的 API 26+ 依赖：时间类型改用 `org.threeten.bp`，URL-safe Base64 由库内 `Base64Url` 实现，写 key log 的 `java.nio.file` 改为 `java.io.File`。接入应用不需要额外启用 core library desugaring。
- Android 9（API 28）实机上 3 个 instrumentation smoke tests 通过：Ed25519 签名、Ticket 编解码、通过公开 relay 建立 TCP-over-QUIC 隧道。
- JVM 测试 `:iroh:testDebugUnitTest`：14 个通过；2 个 Rust 互操作测试因当前没有 probe 二进制而跳过（见下文）。
- `lintDebug` 通过。
- 成功构建 `iroh-release.aar`，AAR 中没有 `jni/`、`libs/` 或 `.so`；运行时 JAR 也已扫描，没有原生库。
- 本次实机验证设备是 API 28；`minSdk 25` 已通过构建配置、lint 和源码排查处理，但未在 API 25/26/27 设备上单独运行。
- QAD 和端口映射新增代码通过了本机 JVM 测试；本轮没有重新在 Android 实机上运行 instrumentation smoke tests。

## 模块

- `agent15`：TLS 1.3（来自 Kwik/agent15 的 Java 实现，已支持 raw public key）。
- `kwik`：QUIC 1.4 实现（来自 Kwik 的 Java 实现，包含 iroh 需要的 multipath 等改动）。
- `iroh`：Android 库，包名 `cn.garymb.iroh`。
  - `Endpoint`：绑定 UDP、连接 relay、建立 QUIC 连接，支持直接地址和 relay 地址竞争、multipath。
  - `Qad` / `DirectAddressDiscovery`：通过端点的共享 QUIC 套接字做 QUIC Address Discovery（QAD），并在后台维护 IPv4/IPv6 QAD 地址和端口映射地址。
  - `PortMapper`：PCP、NAT-PMP、UPnP 的 UDP 端口映射。
  - `LocalNetwork`：从 `/proc/net/route` 解析默认网关和本地 IPv4，供端口映射使用。
  - `RelayTransport` / `RelayProtocol`：iroh relay WebSocket v1/v2 协议。
  - `EndpointId` / `SecretKey` / `IrohCrypto`：Ed25519 身份与 raw-public-key TLS。
  - `Ticket`：YGOPro3 的 `p2p://` 房间票据编解码。
  - `Ygopro3P2P`：YGOPro3 的主机/加入流程和 TCP 隧道。
  - `Tunnel`：一个 QUIC bidirectional stream 与一个本地 TCP socket 之间的双向转发。

## 已实现 / 未实现

已实现：

- iroh 1.4.1 端点身份、relay 地址、直接 UDP 地址和 multipath 路径。
- QAD：使用与主端点相同的 QUIC 套接字，通过 ALPN `/iroh-qad/0` 连接 relay 的 QUIC 端口（默认 UDP 7842），读取 `OBSERVED_ADDRESS`；IPv4 和 IPv6 分别探测，约每 20 秒刷新，结果不阻塞端点启动。
- 端口映射：优先 PCP，再尝试 NAT-PMP，最后 UPnP；映射在后台建立，在生命周期一半时续期，关闭端点时释放。只映射端点的 IPv4 UDP 端口。
- `Endpoint.addr()` 按发现地址（portmapped、QAD）在前、本地接口地址在后的顺序去重返回；`awaitDirectAddresses` 可等待首个发现地址。
- iroh relay WebSocket 认证、数据报转发、重连。
- YGOPro3 的 ALPN `ygopro3/p2p`、单向流数量 0、双向流数量 1。
- YGOPro3 房间票据：16 字节 token、relay/IP 地址、bincode 2.0.1 标准配置、URL-safe base64 无填充、`p2p://` 前缀。
- 主机：`host(SecretKey, List<URI>, localPort)`，最多 32 个连接，10 秒握手超时；每条 QUIC 连接连接一次 `127.0.0.1:localPort`，校验 token 后回写一个字节 `1`。
- 加入：`join(roomCode)`，先建立第一条隧道，再返回一个本地 TCP 监听地址；每个后续本地 TCP 连接都会新建一条 QUIC 连接并重新执行 token 握手，和 YGOPro3 一致。
- 加入超时 8 秒、relay 上线等待 5 秒、连接超时 30 秒。
- 关闭时会清理 relay、服务器、隧道和套接字。

未实现：

- pkarr/DHT、mDNS 和 NAT 打洞的高级策略。当前通过 relay 保证 NAT 后可用；QAD 和端口映射只补充可公告的直接地址。
- iroh relay 服务端、完整 iroh server API、HTTP-over-iroh。
- 完整 iroh 1.4.1 的功能面；这是面向 YGOPro3 互操作的兼容子集。

## QAD 与端口映射

`Ygopro3P2P.host` 创建的端点配置了 relay，构建后立即在后台执行 QAD 和端口映射，和 YGOPro3 使用的 iroh 端点一致：票据生成不会等待这两个过程，relay 始终是可用的后备路径。QAD 或端口映射完成后，后续的 `Endpoint.addr()` 会把新地址合并进直接地址；已发出的票据不会自动更新。

- QAD 连接和主端点共用同一个 UDP 套接字，否则 relay 观察到的端口不是实际用于 QUIC 连接的端口，结果无法用于直连。
- 同时绑定 IPv6 通配地址的套接字通常是双栈的，因此会同时探测 IPv4 和 IPv6；只绑定某个明确 IPv6 地址时只探测 IPv6，只绑定 IPv4 时只探测 IPv4。
- 端口映射需要 IPv4：`/proc/net/route` 可用时读取默认路由的本地 IPv4 和网关，使用 PCP/NAT-PMP；读不到默认路由时仍可只靠 UPnP。只有绑定的端点套接字能发送 IPv4 时才映射。每次映射尝试都会重新读取路由，网络切换后不会一直使用旧网关。
- PCP/NAT-PMP 直接发往网关 UDP 5351；UPnP 通过 SSDP 发现网关并用 OkHttp 发 SOAP 请求。UPnP 租期为 7200 秒，PCP 为 3600 秒，NAT-PMP 为 7200 秒。
- 端口映射依赖路由器支持，失败时安静重试，不影响 relay 连接。

## YGOPro3 P2P 用法

主机（房主自己已经在本机 `localPort` 上启动了 YGOPro 服务端）：

```java
import cn.garymb.iroh.SecretKey;
import cn.garymb.iroh.Ygopro3P2P;

import java.net.URI;
import java.util.List;

URI relay = URI.create("https://p2p.ygopro3.cn");

try (Ygopro3P2P.Host host = Ygopro3P2P.host(SecretKey.generate(), List.of(relay), 7911)) {
	String roomCode = host.roomCode();
	// 把 roomCode 通过聊天、剪贴板等发出去。
}
```

加入：

```java
try (Ygopro3P2P.Join join = Ygopro3P2P.join(roomCode)) {
	String localAddress = join.localAddressString(); // 例如 127.0.0.1:51234
	// 让本机的 YGOPro 客户端连接这个地址。
}
```

`Host.close()` 会关闭 endpoint，并断开所有活跃隧道；`Join.close()` 会停止本地监听并关闭当前隧道。`Join.localAddress()` 返回 `InetSocketAddress`，需要自己取端口时可以用它。

`Ticket` 编解码：

```java
Ticket ticket = Ticket.decode(roomCode);
String code = ticket.encode();
EndpointAddr address = ticket.address();
byte[] token = ticket.token();
```

YGOPro3 的 Rust `url` 序列化器会把空路径写成 `/`，因此 `https://p2p.ygopro3.cn` 经票据往返后会变成 `https://p2p.ygopro3.cn/`；连接逻辑两者都接受。

`Endpoint` 也可单独使用：

```java
import org.threeten.bp.Duration;

try (Endpoint endpoint = Endpoint.builder(SecretKey.generate())
		.relays(List.of(relay))
		.protocol("my-app/1", handler)
		.build()) {
	endpoint.awaitOnline(Duration.ofSeconds(5));
	QuicClientConnection connection = endpoint.connect(remoteAddress, "my-app/1");
}
```

## 构建与验证

需要 JDK 17+（本次使用 JDK 21）、Android SDK 35 和 Gradle 8.14.x；项目代码编译到 Java 11。

构建 AAR：

```powershell
gradle --console=plain :iroh:bundleReleaseAar
```

产物：

```text
iroh/build/outputs/aar/iroh-release.aar
```

运行测试：

```powershell
gradle --console=plain :iroh:testDebugUnitTest
```

当前测试覆盖：

- `TicketTest`：4 个测试，bincode 编解码、非法票据和 URL-safe Base64 辅助实现。
- `CryptoAndRelayTest`：2 个测试，Ed25519 测试向量和 `p2p.ygopro3.cn` relay 认证。
- `EndpointRelayTest`：1 个测试，完整 QUIC/TLS 经过公开 relay 的端到端连接。
- `P2PTest`：1 个测试，Java 主机与 Java 加入者通过 relay-only 票据建立两条隧道。
- `ChaCha20Test`：1 个测试，使用 RFC 9001 A.5 向量验证 BouncyCastle ChaCha20 AEAD 和 header protection 实现。
- `QadTest`：2 个测试。用本地 QUIC 服务器验证 QAD 观察到的是共享套接字的端口；再验证 `Endpoint` 从自己的套接字发布 QAD 地址并合并进 `addr()`。第二个测试会绑定 UDP 7842，若该端口已被占用则跳过。
- `PortMapperTest`：3 个测试。用本地 UDP 服务器验证 PCP 的请求/响应和释放、验证 PCP 无响应时回退 NAT-PMP，以及用本地 HTTP 服务器验证 UPnP 描述解析和 SOAP 动作。
- `InteropTest`：2 个测试，下面单独说明。

relay 相关测试需要能访问 `https://p2p.ygopro3.cn`；QAD 和端口映射测试只使用本机回环网络。

Android 实机测试：

```powershell
gradle --console=plain :iroh:connectedDebugAndroidTest
```

### Rust 互操作

`interop/ygopro3-probe` 是一个独立的 Rust 程序，使用 YGOPro3 的 `Cargo.lock`，依赖 iroh 1.4.1、noq 1.4.0 和 bincode 2.0.1。它实现了 YGOPro3 的 `Ticket`、room token 握手和 TCP 隧道。

构建 probe：

```powershell
cd interop/ygopro3-probe
cargo build --offline
```

`InteropTest` 会在 probe 二进制存在时运行；如果不存在则跳过。它验证：

1. **Rust 做主机，Java 加入**：Rust 主机打印 `ROOM_CODE`，Java 解析票据、只用 relay 地址连接、建立第一条隧道，然后通过第二条本地 TCP 连接再开一条 QUIC 连接。
2. **Java 做主机，Rust 加入**：Java 主机生成房间码，Rust probe 用 relay-only 票据加入，Rust 从本地 TCP 监听地址写入 `RUST-JOIN-HELLO`，Java 本机回显服务回传相同内容。

当前清理后仓库不保留 probe 的 `target` 目录，所以默认跑测试时这 2 个测试会跳过。此前 probe 已构建并跑通双向互操作，实际输出包含：

```text
Rust join output:
LOCAL_ADDRESS=127.0.0.1:44466
ECHO=RUST-JOIN-HELLO
```

两条互操作测试此前都通过，说明票据 `EndpointAddr` 编码、relay 地址、ALPN、流限制、token、TCP 隧道和关闭流程与 Rust 端一致。之后的 Java 改动集中在 Android API 兼容层（ThreeTenBP、Base64、File、provider 名称、MemoryWatcher 防护和 relay 代理设置），没有改变这些线上协议字段。

## 无 `.so` 验证

`iroh-release.aar` 的内容只有：

```text
R.txt
AndroidManifest.xml
classes.jar
proguard.txt
META-INF/com/android/build/gradle/aar-metadata.properties
```

没有 `jni/`、`libs/` 或 `.so`。运行时依赖由 Gradle 解析为独立的纯 Java JAR：

- `kwik`、`agent15`（本项目模块）
- `org.threeten:threetenbp:1.6.8`
- `org.bouncycastle:bcprov-jdk18on:1.79`
- `com.squareup.okhttp3:okhttp:3.12.0`
- `com.squareup.okio:okio:1.15.0`
- `at.favre.lib:hkdf:2.0.0`
- `com.io7m.repackage.io.whitfin:io.whitfin.siphash:2.0.1`

这些 JAR 和 AAR 的 `classes.jar` 都已扫描，没有 `.so`、`.dll` 或 `.dylib`。如果最终 APK 里出现 `.so`，那只能来自应用自身的其他依赖；本库不会引入原生库。

AAR 里只包含 `:iroh` 自己的类。`kwik` 和 `agent15` 是项目依赖，不会被打进这个 AAR。接入 YGOMobile 时请任选一种方式：

- 在 YGOMobile 的 `settings.gradle` 里包含这三个模块，并用 `implementation project(':iroh')`（推荐，能继续保持纯 Java）。
- 把三个模块发布到本地 Maven，之后用普通 Maven 依赖。
- 需要单文件 AAR 时，另行做一个合并 AAR；当前仓库还没有做这个打包。

## 集成到 YGOMobile 的注意事项

YGOMobile 当前是 `minSdk 25`、Java 11，本库现在也是 `minSdk 25`、Java 11：

- `iroh-release.aar` 的 manifest 不再阻止 YGOMobile 使用 `minSdk 25`。
- 由于库内已移除 `java.time`、`java.util.Base64` 和 `java.nio.file` 的运行时依赖，接入应用不需要为这些 API 启用 core library desugaring；但仍会通过依赖引入 `org.threeten:threetenbp:1.6.8`。
- Ed25519 使用库内 BouncyCastle 1.79，并以私有 provider 名 `IrohBC` 注册，避免和 Android 平台自带的 `BC` provider 冲突（平台的 `BC` 在部分系统版本中没有 Ed25519）。`consumer-rules.pro` 已保留 BouncyCastle 的反射注册类，避免 release 混淆后 Ed25519 消失。
- relay WebSocket 使用 `Proxy.NO_PROXY`，即不走 Android 全局 HTTP 代理；这与 iroh 原生直连行为一致。如果设备必须经过一个只支持 HTTP CONNECT、不支持 WebSocket 的代理，relay 连接会失败（本次实机的全局代理就返回了 400）。
- 本库不会替换 YGOMobile 现有的 `cn.garymb.ygomobile.game.p2p` 流程，需要由应用层把旧的 P2P 房间逻辑接到 `Ygopro3P2P` 上。

## 参考实现与许可

- `kwik`、`agent15`：来自 Kwik 及其 Peergos iroh 分支的纯 Java 实现，采用 GPLv3 / LGPLv3；许可证文本已放在 `kwik/` 和 `agent15/` 中。
- `iroh`：早期实现曾参考 Peergos 的 `jiroh`；本次清理已移除 `reference/jiroh` 目录，仓库内不再包含其源码。若该部分代码仍受 jiroh 授权条款约束，对外分发前需向上游确认。参考目录原本没有 LICENSE 文件。
- YGOPro3 的 Rust P2P 流程用于协议互操作；YGOPro3 自身有其自定义非商业许可证，复用或分发时应遵守其条款。
- BouncyCastle、ThreeTenBP（BSD 3-Clause）、OkHttp/Okio、HKDF、siphash 等库使用各自的许可证。

本仓库的新增代码目前没有声明许可证。若计划对外发布，请先决定许可证，并确认上述参考实现和 YGOPro3 相关部分的授权。
