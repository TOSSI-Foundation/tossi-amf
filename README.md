<!-- SPDX-FileCopyrightText: 2026 TOSSI Foundation -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<p align="center">
  <img src="docs/images/tossi_logo.webp" width="96" alt="TOSSI logo">
</p>

<h1 align="center">TOSSI Core AMF</h1>

<p align="center">
  The Access and Mobility Management Function of TOSSI Core, the 5G standalone core of the TOSSI Foundation.
</p>

<p align="center">
  <a href="https://tossi.org/docs/"><b>Documentation</b></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/TOSSI-Foundation/TOSSI-CORE">TOSSI Core</a>
  &nbsp;·&nbsp;
  <a href="#build-from-source">Build from source</a>
</p>

## Overview

The AMF is the control plane entry point of the core. gNBs connect to it over N2 (NGAP over SCTP), and UEs talk to it
over N1 (NAS). It registers UEs, keeps track of where they are and whether they are connected, and carries their
session management messages to the SMF.

TOSSI Core AMF is based on the SD-Core AMF (Open Networking Foundation), which is derived from free5GC. It runs as one
of the network functions of [TOSSI Core](https://github.com/TOSSI-Foundation/TOSSI-CORE). It registers with the NRF,
and takes its PLMN, slice and tracking area settings from TOSSI NMS.

| Item | Value |
|---|---|
| Version | 3.3.2 (see `VERSION`) |
| Go module | `github.com/TOSSI-Foundation/tossi-amf` |
| Container image | `tossi/amf:<version>` |
| Configuration | a YAML file (`amf -cfg <file>`) and settings polled from TOSSI NMS |
| Licence | Apache-2.0 |

## Features

| Feature | Description |
|---|---|
| N2 and N1 | Terminates NGAP from the gNBs and NAS from the UEs, with NAS ciphering and integrity protection. |
| Registration and connection | Registration, deregistration, registration update, UE initiated service request and paging. |
| Mobility | N2 handover and Xn handover. |
| Authentication | Access authentication through the AUSF, and access authorisation. |
| Session messages | Carries SM messages between the UE and the SMF for PDU session establishment and release. |
| Network configuration | Polls TOSSI NMS every 5 seconds for the PLMNs, slices and TACs it serves. |
| UE context storage | Stores UE contexts in MongoDB, for stateless operation and high availability. |
| Observability | Prometheus metrics, OpenTelemetry tracing, and analytics events on Kafka. |

## What TOSSI adds

These changes are in the git history of this repository, on top of the upstream code.

| Change | Description |
|---|---|
| Location services | Serves Namf_Location ProvidePositioningInfo for an immediate location request. The AMF selects an LMF through the NRF (by LMF ID when one is given, else by priority), pages an idle UE first, and asks the LMF with Nlmf_Location DetermineLocation. |
| LPP and NRPPa transport | Relays LPP messages between the UE and the LMF over N1, and NRPPa messages between the gNB and the LMF over N2, both UE associated and non UE associated. Adds Namf_Communication NonUeN2MessageTransfer, NonUeN2InfoSubscribe and NonUeN2InfoUnSubscribe for NRPPa. |
| SMS over NAS | Activates a UE at the SMSF when it registers asking for SMS, forwards each uplink SMS to the SMSF, and deactivates the UE when it leaves (Nsmsf_SMService). The SMSF is found through the NRF, else at `smsfUri`. A missing SMSF never fails a registration. |
| Event notifications | Sends Namf_EventExposure notifications when a UE's registration state or connectivity state changes, and UES_IN_AREA_REPORT with the number of UEs on a slice (S-NSSAI area). PERIODIC reporting is not implemented. |
| NF load | With `enableNfLoadReport`, each NRF heartbeat carries the AMF's CPU load as a percentage of `nfLoadCpus` (or of the container's CPU limit). |
| Rolling updates | The AMF puts its host name (the pod name in Kubernetes) in its NRF profile, and does not deregister on shutdown when a newer instance already owns the registration. |
| Log lines | Structured key and value log lines, a start line with version and build, a ready line, and a status line with the number of gNBs, UEs, registered UEs and connected UEs. `TOSSI_STATUS_INTERVAL` sets how often it is written (default 1 minute, 0 turns it off). |
| Names | The default database is `tossi_amf`, the Kafka topic is `tossi-data-source-amf`, the default network name is TOSSI, and the gRPC package is `tossiAmfServer`. |
| Shared libraries | Uses [tossi-libs](https://github.com/TOSSI-Foundation/tossi-libs) for OpenAPI models, NAS, NGAP and logging, in place of the separate upstream libraries. |

## Interfaces

| Interface | Service or protocol | Notes |
|---|---|---|
| N2 | NGAP over SCTP | Addresses in `ngapIpList`. |
| N1 | NAS | Carried in NGAP. |
| SBI | `namf-comm`, `namf-evts`, `namf-mt`, `namf-loc`, `namf-oam` | Address, port and scheme in `sbi`. |
| SBI (consumer) | NRF, AUSF, UDM, PCF, SMF, NSSF, LMF, SMSF | Found through the NRF at `nrfUri`. |
| gRPC | `NgapService` (`protos/server.proto`) | NGAP from an external SCTP load balancer, on `sctpGrpcPort`. |
| Metrics | Prometheus `/metrics` | Port 9089. |

## Configuration

The AMF is started with a configuration file:

```sh
amf -cfg <amf_config_file.yaml>
```

An example file is `util/testdata/amfcfg.yaml`. The main settings are under `configuration`:

| Key | Use |
|---|---|
| `ngapIpList`, `sctpGrpcPort` | N2 addresses, and the port of the gRPC NGAP service. |
| `sbi` | Scheme, register and bind addresses, port and TLS files of the SBI server. |
| `serviceNameList` | The SBI services this AMF offers. |
| `nrfUri` | The NRF. |
| `webuiUri` | The TOSSI NMS address, with `http://` or `https://`. Default `http://webui:5001`. |
| `security` | NAS integrity and ciphering algorithms, in order of preference. |
| `networkName`, `networkFeatureSupport5GS` | Values sent to the UE in the registration accept. |
| `t3502Value`, `t3512Value`, `t3513`, `t3522`, `t3550`, `t3560`, `t3565` | NAS timers. |
| `telemetry` | OpenTelemetry tracing: `enabled`, `otlp_endpoint`, `ratio`. |
| `smsfUri` | The SMSF to use when the NRF knows none. Optional. |
| `enableNfLoadReport`, `nfLoadCpus` | Load in the NRF heartbeat. Optional. |

If TOSSI NMS is served over HTTPS with a private certificate authority, install that CA certificate in the AMF's
trust store.

## Build from source

The module needs [tossi-libs](https://github.com/TOSSI-Foundation/tossi-libs) next to it, because `go.mod` replaces
`github.com/TOSSI-Foundation/Tossi-libs` with `../tossi-libs`. Go 1.26 or later is required.

```sh
git clone https://github.com/TOSSI-Foundation/tossi-libs.git
git clone https://github.com/TOSSI-Foundation/tossi-amf.git
cd tossi-amf

make build          # bin/amf
make test-local     # unit tests
make help           # all targets
```

To stamp the version in the start line, pass it to the linker:

```sh
make build TOSSI_LDFLAGS="-X github.com/TOSSI-Foundation/Tossi-libs/util/logger.version=$(cat VERSION)"
```

The container image is built from the `Dockerfile`. tossi-libs is a second build context:

```sh
docker build --build-context tossilibs=../tossi-libs -t tossi/amf:$(cat VERSION) .
```

Set `--build-arg DEBUG_TOOLS=true` to add debugging tools to the image.

## Project layout

```text
amf.go                 entry point
communication/         Namf_Communication API
eventexposure/         Namf_EventExposure API
location/              Namf_Location API
mt/                    Namf_MT API
oam/                   OAM API
consumer/              clients of the NRF, AUSF, UDM, PCF, SMF, NSSF, LMF and SMSF
context/               AMF and UE contexts, MongoDB storage, LCS sessions
gmm/                   5GMM state machine and NAS message handling
nas/                   NAS decoding and NAS security
ngap/                  NGAP handling, SCTP service and message builders
producer/              service logic behind the APIs, including LCS and event notifications
nfregistration/        NRF registration, heartbeat and load report
polling/               configuration from TOSSI NMS
factory/               configuration file
metrics/, tracing/     Prometheus, Kafka events and OpenTelemetry
protos/                gRPC NGAP service
service/               start-up of the servers
docs/                  images and security policy
```

## License

Licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE)). This repository contains code from the
projects listed in References; their copyright notices are kept in the source files and in [NOTICE.txt](NOTICE.txt).

## References

| Project | Use in this repository | Licence |
|---|---|---|
| [SD-Core AMF](https://github.com/omec-project/amf) (Open Networking Foundation) | Upstream project this repository is forked from | Apache-2.0 |
| [free5GC](https://www.free5gc.org/) | Original code of SD-Core AMF | Apache-2.0 |
| [tossi-libs](https://github.com/TOSSI-Foundation/tossi-libs) | OpenAPI models and clients, NAS, NGAP, logging | Apache-2.0 |
| TOSSI NMS | Source of the PLMN, slice and TAC configuration | Apache-2.0 |
| [tossi-nrf](https://github.com/TOSSI-Foundation/tossi-nrf) | Registration and discovery of network functions | Apache-2.0 |
| [tossi-lmf](https://github.com/TOSSI-Foundation/tossi-lmf) | LMF used for location requests | Apache-2.0 |
| [Gin](https://github.com/gin-gonic/gin) | HTTP server of the SBI | MIT |
| [gin-contrib/cors](https://github.com/gin-contrib/cors) | CORS handling | MIT |
| [ishidawataru/sctp](https://github.com/ishidawataru/sctp) | SCTP sockets for N2 | Apache-2.0 |
| [MongoDB Go Driver](https://go.mongodb.org/mongo-driver) | UE context storage | Apache-2.0 |
| [kafka-go](https://github.com/segmentio/kafka-go) | Analytics events | MIT |
| [gRPC-Go](https://google.golang.org/grpc) | gRPC NGAP service | Apache-2.0 |
| [Protocol Buffers for Go](https://google.golang.org/protobuf) | gRPC messages | BSD-3-Clause |
| [OpenTelemetry Go](https://go.opentelemetry.io/otel) | Tracing | Apache-2.0 |
| [Prometheus Go client](https://github.com/prometheus/client_golang) | Metrics | Apache-2.0 |
| [zap](https://go.uber.org/zap) | Logging | MIT |
| [urfave/cli](https://github.com/urfave/cli) | Command line | MIT |
| [go.yaml.in/yaml](https://go.yaml.in/yaml/v4) | Configuration file | Apache-2.0 |
| 3GPP TS 23.501 | System architecture for the 5G System (5GS) | Specification |
| 3GPP TS 23.502 | Procedures for the 5G System (5GS) | Specification |
| 3GPP TS 23.273 | 5G System (5GS) Location Services (LCS); Stage 2 | Specification |
| 3GPP TS 24.501 | Non-Access-Stratum (NAS) protocol for 5G System (5GS); Stage 3 | Specification |
| 3GPP TS 38.413 | NG-RAN; NG Application Protocol (NGAP) | Specification |
| 3GPP TS 29.518 | 5G System; Access and Mobility Management Services; Stage 3 | Specification |
| 3GPP TS 29.572 | 5G System; Location Management Services; Stage 3 | Specification |
| 3GPP TS 29.540 | 5G System; SMS Services; Stage 3 | Specification |
| 3GPP TS 29.510 | 5G System; Network function repository services; Stage 3 | Specification |
| 3GPP TS 33.501 | Security architecture and procedures for 5G system | Specification |
