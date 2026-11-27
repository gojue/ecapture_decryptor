# C examples

Use `offline_decryption` to process a file and `stream_decryption` to read a recording from standard input. Both write one JSON array of event metadata. To compile your own C or C++ program against a release archive, see the [native developer guide](https://ecapture.cc/decryptor/en/native/).

## Build and run

From the repository root, use Go 1.26.0 or newer and a C compiler to build the library and examples. `make build-static` writes the archive to `lib/` and the generated header to `include/`. Build the demos against that archive explicitly if a shared library is also present.

```sh
make build-static
case "$(uname -s)" in
  Darwin) system_libs='-lpthread -framework CoreFoundation -framework Security' ;;
  Linux)  system_libs='-lpthread -lresolv' ;;
esac
make -C examples/c_demo all LIBS="../../lib/libecapture_decryptor.a $system_libs"
out=$(mktemp -d)
./bin/offline_decryption test/testdata/http10_ecapture_dsb.pcapng "$out/file.json"
./bin/stream_decryption "$out/stream.json" < test/testdata/http10_ecapture_dsb.pcapng
```

Each result contains two `http/1.0` events, a request and a response. The output includes fields such as `protocol`, `direction`, `metadata` and `dataLength`. The packet's `Data` bytes are omitted by its JSON tags. To read the HTTP bytes use the [Go API](https://ecapture.cc/decryptor/en/api/).

## C API

| Function | Contract |
| --- | --- |
| `DecryptPcapToFile` | Pass `NULL` or an empty key-log path for a pcapng containing secrets. Supply a matching key-log path for classic pcap. Pass `"json"` for the output format. |
| `DecryptPcapStreamToFile` | Reads stdin until EOF, then writes JSON. A positive `maxPackets` limits the number of decoded events retained for output. |
| `GetVersion` / `FreeString` | The caller releases the returned version string with `FreeString`. |
| `DecryptLiveTrafficToFile` | The device-capture worker in v1.4.4 reports that it requires pcap integration. A positive session handle confirms allocation only. |

The file and stdin functions return zero on success. On a nonzero return, inspect the supplied error buffer. See the [wrapper](../../capi/main.go) for function-specific codes and the [example C source](offline_decryption.c) for argument order. [Source license and eCapture integration exception](../../LICENSE) · [Binary license](../../LICENSE-BINARY)
