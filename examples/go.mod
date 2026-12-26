module github.com/hust-lai/vialync/examples

go 1.26.12

require (
	github.com/flynn/noise v1.1.0
	github.com/hust-lai/vialync/core v0.0.0-20261213121306-ed04c1c78403
	github.com/pion/stun/v3 v3.1.7
	github.com/quic-go/quic-go v0.61.0
)

require (
	github.com/kr/text v0.2.0 // indirect
	github.com/pion/dtls/v3 v3.1.16 // indirect
	github.com/pion/logging v0.2.4 // indirect
	github.com/pion/transport/v4 v4.1.0 // indirect
	github.com/pion/transport/v5 v5.0.0 // indirect
	github.com/wlynxg/anet v0.0.5 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/hust-lai/vialync/core => ../core
