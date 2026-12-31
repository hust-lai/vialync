module github.com/hust-lai/vialync/agent

go 1.26.12

require (
	github.com/flynn/noise v1.1.0
	github.com/godbus/dbus/v5 v5.2.2
	github.com/gogpu/systray v0.2.8
	github.com/hust-lai/vialync/core v0.0.0-20261231125447-f51ffdf45449
	github.com/inconshreveable/mousetrap v1.1.0
	github.com/quic-go/quic-go v0.61.0
	github.com/spf13/cobra v1.10.2
	github.com/spf13/pflag v1.0.9
	github.com/srwiley/oksvg v0.0.0-20221011165216-be6e8873101c
	github.com/srwiley/rasterx v0.0.0-20210519020934-456a8d69b780
	go.uber.org/zap v1.28.0
	golang.org/x/crypto v0.60.0
	golang.org/x/image v0.47.0
	golang.org/x/mobile v0.0.0-20261011034528-197770444867
	golang.org/x/sys v0.50.0
	golang.org/x/term v0.48.0
	google.golang.org/protobuf v1.36.12
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/go-webgpu/goffi v0.6.3 // indirect
	github.com/pion/dtls/v3 v3.1.16 // indirect
	github.com/pion/logging v0.2.4 // indirect
	github.com/pion/stun/v3 v3.1.7 // indirect
	github.com/pion/transport/v4 v4.1.0 // indirect
	github.com/pion/transport/v5 v5.0.0 // indirect
	github.com/wlynxg/anet v0.0.5 // indirect
	go.uber.org/multierr v1.10.0 // indirect
	golang.org/x/mod v0.42.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	golang.org/x/tools v0.52.0 // indirect
)

replace github.com/hust-lai/vialync/core => ../core
