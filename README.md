<p align="center">
  <img src="./images/ecapture-decryptor-logo.png" alt="eCapture Decryptor" width="180" />
</p>

<p align="center">
  <strong>eCapture Decryptor</strong><br />
  A Go library that decrypts TLS/QUIC traffic from pcapng captures using SSLKEYLOG keys or pcapng-embedded TLS Decryption Secrets Blocks (DSB).
</p>

<p align="center">
  <strong>English</strong> · <a href="./README-zh_Hans.md">汉字</a><br />
  <a href="https://github.com/gojue/ecapture_decryptor/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/gojue/ecapture_decryptor?display_name=tag&include_prereleases&sort=semver" /></a>
  <a href="https://pkg.go.dev/github.com/gojue/ecapture_decryptor"><img alt="Go Reference" src="https://pkg.go.dev/badge/github.com/gojue/ecapture_decryptor.svg" /></a>
</p>

> [!NOTE]
> The repository is named `ecapture_decryptor` and the Go module path is `github.com/gojue/ecapture_decryptor`; the root package, C library files, and release archives all use the `ecapture_decryptor` name.

# Getting started

Use eCapture Decryptor to decode an existing pcap or pcapng with matching TLS session secrets. Supply a finite NSS key log, embedded pcapng Decryption Secrets Blocks, or both. The SDK returns decoded messages in Go and ships native C libraries. [Developer guide](https://ecapture.cc/decryptor/en/) · [中文文档](https://ecapture.cc/decryptor/zh/)

## Installation

In an independent Go module using Go 1.26.0 or newer, declare the gopacket replacement in your application's go.mod. Go does not inherit this directive from its dependencies.

```sh
go mod edit -replace=github.com/google/gopacket@v1.1.19=github.com/cfc4n/gopacket@v1.1.20
go get github.com/gojue/ecapture_decryptor@v1.4.7
```

For a build using a precompiled C library, choose the archive for the application's target. [C and C++ integration](https://ecapture.cc/decryptor/en/native/) · [Official binaries](https://github.com/gojue/ecapture_decryptor/releases)

## Decrypt a pcapng file

The file and streaming APIs read eCapture process metadata from both Ethernet and raw IP (`LINKTYPE_RAW`) packets when present.

Run this in the repository root. The pcapng embeds the secrets for a recorded TLS 1.3 loopback exchange. The report contains an HTTP/1.0 request and response.

```sh
go run ./examples/go_demo -pcap test/testdata/http10_ecapture_dsb.pcapng
```

Use the file API to inspect payloads in your own program. Drain its output channel concurrently, then close the channel after the SDK returns. [Runnable Go quick start](https://ecapture.cc/decryptor/en/quick-start/)

## Incremental pcapng + DSB

Use `DecryptPcapngStream(ctx, input, emit)` with an interruptible pipe or connection. Matching secrets can arrive after the packets they decrypt. The callback controls backpressure and can return an error to stop decoding. [Streaming integration](https://ecapture.cc/decryptor/en/streaming/)

# Documentation

| Task | Guide |
| --- | --- |
| Interpret Go events, options and errors | [Go API and events](https://ecapture.cc/decryptor/en/api/) · [Detailed API contract](docs/API.md) |
| Choose HTTP, WebSocket, DNS, Redis, MQTT, raw, DTLS or TLS upgrade paths | [Protocol and output matrix](https://ecapture.cc/decryptor/en/protocols/) |
| Export JSON or HAR | [Go command-line example](examples/go_demo/README.md) |
| Build the libraries, run tests or inspect capture fixtures | [Repository documentation](docs/README.md) · [Changelog](CHANGELOG.md) |

# License

The eCapture Integration Exception covers use and distribution of this SDK with eCapture and works derived from eCapture, including commercial use under the terms of that exception. For other uses, consult the source and binary terms below. [License and eCapture exception](LICENSE)

### ⚠️ Dual license

This project uses a **dual-license** model:

#### 1. Source code license

**Copyright © 2024-2026 CFC4N (cfc4n.cs@gmail.com). All rights reserved.**

The source code is **proprietary**. Any use, copying, modification, or distribution is prohibited without explicit written permission. Viewing the source grants no usage rights.

#### 2. Binary library license

**Copyright © 2024-2026 CFC4N (cfc4n.cs@gmail.com). All rights reserved.**

Compiled binary libraries (`.a`, `.so`, `.dylib`) may be used for **non-commercial purposes** only: personal use, research and education, evaluation and testing, and linking with non-commercial applications. Commercial use requires a separate license; reverse engineering, modification, redistribution of modified versions, and removal of copyright notices are prohibited.

#### Attribution

```
This software uses the eCapture Decryptor library
Copyright (c) 2024-2026 CFC4N (cfc4n.cs@gmail.com)
Licensed for Non-Commercial Use
https://github.com/gojue/ecapture_decryptor
```

#### Commercial license

Contact **cfc4n.cs@gmail.com** with subject `Commercial License Inquiry - eCapture Decryptor`.

- **[LICENSE](LICENSE)** — full license (Chinese & English)
- **[LICENSE-BINARY](LICENSE-BINARY)** — binary library license (Chinese & English)
- **[COPYRIGHT](COPYRIGHT)** — copyright notice
- **[License summary](docs/LICENSE-SUMMARY.md)** — quick reference

# Contributing

Because the source code is proprietary, external contributions are not currently accepted. Issues and suggestions are welcome.

# Acknowledgements

This project builds on the following excellent open-source projects:

- [gopacket](https://github.com/google/gopacket) — packet processing
- The Go standard library `crypto/tls` package

---

**Copyright © 2024-2026 CFC4N. All Rights Reserved.**
