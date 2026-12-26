# NOTICE

本仓库包含或改写了以下第三方代码和实现，分发前请检查各自的许可证。

## Kwik 和 agent15

`kwik/` 与 `agent15/` 基于 Peter Doornbosch 的 Kwik 及其 Peergos iroh 分支，采用 GNU GPL v3 / GNU LGPL v3 双许可证。许可证全文已放在：

- `kwik/LICENSE.txt`、`kwik/LICENSE-LESSER.txt`
- `agent15/LICENSE.txt`、`agent15/LICENSE-LESSER.txt`

## jiroh

`iroh/` 中的早期实现曾参考或改写 Peergos 的 `jiroh`。本次清理已移除 `reference/jiroh`，仓库当前不包含该参考目录的源码；该参考目录原本没有 LICENSE 文件，仓库本身也没有给出再分发授权。若当前 `iroh/` 中仍有源自 jiroh 的部分，对外分发前请先向 jiroh 的版权方确认授权。

## YGOPro3

`Ygopro3P2P`、`Ticket` 以及 `interop/ygopro3-probe` 按 YGOPro3 的 `ygopro3/p2p` 协议实现，用于与其互操作。YGOPro3 仓库使用其自定义的非商业个人使用许可证；协议互操作不改变 YGOPro3 自身代码的许可要求。

## 协议实现

`Qad`、`PortMapper`、`DirectAddressDiscovery` 和 `LocalNetwork` 按 iroh 1.4.1、portmapper 0.19.3 的行为以及相关协议实现：QAD 使用 `/iroh-qad/0` 和 QUIC `OBSERVED_ADDRESS`，端口映射实现 PCP、NAT-PMP 和 UPnP（SSDP/SOAP）。这些代码没有引入额外的原生库或新的运行时依赖。

## 运行时依赖

- BouncyCastle（`org.bouncycastle:bcprov-jdk18on`）
- ThreeTenBP（`org.threeten:threetenbp:1.6.8`，BSD 3-Clause）
- OkHttp / Okio（Apache License 2.0）
- HKDF（`at.favre.lib:hkdf`）
- siphash（`com.io7m.repackage.io.whitfin:io.whitfin.siphash`）

这些依赖的许可证以各自发布物为准。BouncyCastle 在运行时以私有 provider 名 `IrohBC` 注册，以避免与 Android 平台内置的 `BC` provider 冲突。

本仓库新增代码没有声明许可证。未声明许可证不代表放弃版权或授予任何默认再分发许可；如需对外发布，请先明确许可证。
