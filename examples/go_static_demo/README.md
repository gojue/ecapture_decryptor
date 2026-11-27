# Go 文件解密示例

`go_static_demo` 通过 Go 根包的 `DecryptPcapFile` 函数读取捕获文件，将解密事件的元数据写入 JSON 数组。示例可在 `CGO_ENABLED=0` 下运行。C/C++ 应用链接发布包静态库的步骤见[原生接入指南](https://ecapture.cc/decryptor/zh/native/)。

## 运行仓库自带的样本

在 v1.4.4 仓库根目录使用 Go 1.26.0 或更高版本。以下 pcapng 记录了一次本机回环 TLS 1.3 会话，文件的解密密钥块（DSB）已包含所需会话密钥。

```sh
out=$(mktemp -d)
CGO_ENABLED=0 go run ./examples/go_static_demo \
  -pcap test/testdata/http10_ecapture_dsb.pcapng \
  -output "$out/http10.json"
```

成功后，终端会显示 `Total packets decrypted: 2`。生成的 JSON 数组中有两个 `protocol` 为 `http/1.0` 的事件。请求的 `direction` 为 `request`，`dataLength` 为 41，响应的 `direction` 为 `response`，`dataLength` 为 79。JSON 还包含 `srcIP`、`dstIP`、`metadata` 等字段。`DecryptedPacket.Data` 使用 `json:"-"` 标记，输出文件会省略载荷字节。要在 Go 程序中读取正文，可直接访问事件的 `Data` 字段。[示例源码](main.go) · [事件字段定义](../../types/packet.go)

## 命令行参数

| 参数 | 用途 |
| --- | --- |
| `-pcap <文件>` | 必填，输入经典 pcap 或 pcapng。 |
| `-keylog <文件>` | 读取外部 NSS 格式的密钥日志。经典 pcap 或未内嵌所需密钥的 pcapng 需要此参数。 |
| `-output <文件>`、`-format json` | 输出路径默认为当前目录的 `output.json`，格式仅支持 JSON。 |
| `-version` | 打印示例的硬编码文字 `ecapture_decryptor v2.0.0 (Go Static Demo)`。确认 SDK 版本请查看检出的 Git 标签。 |

如需保留可执行文件，可在仓库根目录运行 `make -C examples/go_static_demo build`，然后用相同参数调用 `./bin/go_static_decryptor`。导出包含 HTTP 请求、响应正文的 HAR 请使用 [go_demo](../go_demo/)。
