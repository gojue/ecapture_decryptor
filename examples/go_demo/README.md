# Go demo: export HTTP exchanges to HAR

This Go command reads a pcap or pcapng capture with the public `DecryptPcapFile` API. It can export a HAR of paired HTTP exchanges, write a JSON array of event metadata, or print counts by protocol and direction. [Command implementation](main.go)

## Run the bundled capture

From the v1.4.4 repository root, use Go 1.26.0 or newer. The loopback fixture contains a TLS 1.3 session and includes the matching session secrets in a pcapng Decryption Secrets Block (DSB).

```sh
out=$(mktemp -d)
CGO_ENABLED=0 go run ./examples/go_demo \
  -pcap test/testdata/http10_ecapture_dsb.pcapng \
  -har "$out/http10.har" -json "$out/http10.json"
```

Open `http10.har` in a HAR viewer. The file has one HAR 1.2 entry for `GET https://localhost/legacy`, with HTTP status `200` and the response text `legacy-response`. The JSON file has two `http/1.0` events. The request has `dataLength` 41 and the response has `dataLength` 79. JSON encoding preserves fields such as `direction` and `metadata` and omits the payload bytes in `DecryptedPacket.Data`. For packet-level inspection in Wireshark, open the original pcapng. [HAR converter](har_converter.go) · [Packet JSON fields](../../types/packet.go)

For a classic pcap, or a pcapng whose secrets are stored separately, pass the matching NSS-format key log with `-sslkeylog <file>`. Omit `-har` and `-json` for statistics. Add `-v` to log individual event metadata. To keep the executable, run `make -C examples/go_demo build` from the repository root and use `./bin/ecapture_decryptor` with the same flags.

To consume payload bytes in your own Go program, see the [Go API and event reference](https://ecapture.cc/decryptor/en/api/).
