<p align="center">
  <img src="./images/ecapture-decryptor-logo.png" alt="eCapture Decryptor" width="180" />
</p>

<p align="center">
  <strong>eCapture Decryptor</strong><br />
  使用 SSLKEYLOG 密钥或 pcapng 内嵌的 TLS Decryption Secrets Block（DSB）解密 pcapng 中 TLS/QUIC 流量的 Go 语言库。
</p>

<p align="center">
  <a href="./README.md">English</a> · <strong>汉字</strong><br />
  <a href="https://github.com/gojue/ecapture_decryptor/releases"><img alt="最新版本" src="https://img.shields.io/github/v/release/gojue/ecapture_decryptor?display_name=tag&include_prereleases&sort=semver" /></a>
  <a href="https://pkg.go.dev/github.com/gojue/ecapture_decryptor"><img alt="Go 参考文档" src="https://pkg.go.dev/badge/github.com/gojue/ecapture_decryptor.svg" /></a>
</p>

> [!NOTE]
> 仓库名为 `ecapture_decryptor`，Go 模块路径为 `github.com/gojue/ecapture_decryptor`；根包、C 库文件和发布压缩包均沿用 `ecapture_decryptor` 名称。

# 快速开始

本 SDK 读取已有的 pcap 或 pcapng，用配套的 TLS 会话密钥还原应用消息。密钥可以来自独立的 NSS 日志、pcapng 内嵌的解密密钥块（DSB），也可来自两者。可在 Go 程序中直接读取事件，或使用预编译 C 库。[开发者指南](https://ecapture.cc/decryptor/zh/) · [English documentation](https://ecapture.cc/decryptor/en/)

## 安装

独立 Go 模块需使用 Go 1.26.0 或更新版本。Go 只采用主模块的 replace 声明，因此请在应用自己的 go.mod 中指定 SDK 所用的 gopacket 分支。

```sh
go mod edit -replace=github.com/google/gopacket@v1.1.19=github.com/cfc4n/gopacket@v1.1.20
go get github.com/gojue/ecapture_decryptor@v1.4.7
```

要链接预编译的 C 库，按应用的运行平台选择发布包。[C 与 C++ 集成](https://ecapture.cc/decryptor/zh/native/) · [官方二进制包](https://github.com/gojue/ecapture_decryptor/releases)

## 解密 pcapng 文件

文件和流式 API 均可读取 eCapture 在以太网帧和原始 IP 包（`LINKTYPE_RAW`）中记录的进程信息。

在仓库根目录运行以下命令。测试文件记录了回环接口上的一次 TLS 1.3 会话，并内嵌所需密钥。输出统计中应有一条 HTTP/1.0 请求和一条响应。

```sh
go run ./examples/go_demo -pcap test/testdata/http10_ecapture_dsb.pcapng
```

要在自己的 Go 程序中读取正文，可使用文件接口，在 SDK 运行期间并发消费输出通道，并在函数返回后关闭通道。[可运行的 Go 示例](https://ecapture.cc/decryptor/zh/quick-start/)

## 增量 pcapng + DSB

将可中断读取的管道或连接传给 `DecryptPcapngStream(ctx, input, emit)`。与数据包匹配的密钥块可以稍后到达，回调负责消费事件，返回错误即可结束会话。[流式集成](https://ecapture.cc/decryptor/zh/streaming/)

# 文档

| 任务 | 入口 |
| --- | --- |
| 读取 Go 事件、配置选项和处理错误 | [Go API 与事件](https://ecapture.cc/decryptor/zh/api/) · [详细 API 契约](docs/API.md) |
| 选择 HTTP、WebSocket、DNS、Redis、MQTT、原始流、DTLS 或 TLS 升级 | [协议与输出模式](https://ecapture.cc/decryptor/zh/protocols/) |
| 导出 JSON 或 HAR | [Go 命令行示例](examples/go_demo/README.md) |
| 编译库、运行测试或查看抓包夹具 | [仓库文档索引](docs/README.md) · [版本记录](CHANGELOG.md) |

# 许可证

eCapture 集成例外适用于随 eCapture 及其衍生作品使用或分发本 SDK，包括例外条款约定的商业使用。其他用途请查看下方源码或二进制许可。[许可原文与 eCapture 集成例外](LICENSE)

### ⚠️ 双重许可模式

本项目采用**双重许可模式**：

#### 1. 源代码许可

**版权所有 © 2024-2026 CFC4N (cfc4n.cs@gmail.com)。保留所有权利。**

源代码为**专有软件**，未经明确书面许可，**禁止任何形式的使用、复制、修改或分发**。查看源代码不授予任何使用权限。

#### 2. 二进制库许可

**版权所有 © 2024-2026 CFC4N (cfc4n.cs@gmail.com)。保留所有权利。**

编译后的二进制库（`.a`、`.so`、`.dylib`）仅可用于**非商业用途**：个人使用、研究和教育、评估和测试，以及与非商业应用程序链接。商业使用需要单独许可；禁止反向工程、修改、重新分发修改版本以及删除版权声明。

#### 署名要求

```
本软件使用 eCapture Decryptor 库
版权所有 (c) 2024-2026 CFC4N (cfc4n.cs@gmail.com)
授权用于非商业用途
https://github.com/gojue/ecapture_decryptor
```

#### 商业许可

如需商业使用，请发送邮件至 **cfc4n.cs@gmail.com**，主题为 `Commercial License Inquiry - eCapture Decryptor`。

- **[LICENSE](LICENSE)** — 完整许可证（中英文）
- **[LICENSE-BINARY](LICENSE-BINARY)** — 二进制库许可证（中英文）
- **[COPYRIGHT](COPYRIGHT)** — 版权声明
- **[许可摘要](docs/LICENSE-SUMMARY.md)** — 快速参考

# 贡献

由于源代码为专有软件，暂不接受外部贡献。如有问题或建议，欢迎提交 Issue。

# 致谢

本项目基于以下优秀的开源项目：

- [gopacket](https://github.com/google/gopacket) - 数据包处理
- Go 标准库的 `crypto/tls` 包

---

**版权所有 © 2024-2026 CFC4N。保留所有权利。**
