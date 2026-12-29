# Native integrations

These integrations mirror the internship roadmap and are intentionally isolated from the verified Python MVP.

## Rust AST scanner

`rust-ast-scanner` uses Tree-sitter Rust parsing and emits JSON findings for cryptographic identifiers. Build it with Cargo, then pass a Rust source file or directory.

## Go TLS fingerprinter

`go-tlsfingerprinter` performs an active TLS handshake and emits negotiated protocol, cipher, ALPN, and certificate metadata. Passive packet capture is a deployment-specific extension that requires a packet-capture backend and operating-system permissions.

`go-passive-tls-sniffer` adds the packet-capture path using Npcap/libpcap through gopacket. Build it from its directory with `go mod tidy` followed by `go build`; on Windows, run it with an interface identifier and a BPF filter such as `tcp port 443`.

The current workspace does not include Cargo or Go, so these native packages are source-complete but not compiled in this environment.
