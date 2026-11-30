# mosdns-v4 需求账本

最后更新：2026-11-24

| ID | 需求 / 变更 | 状态 | 证据 |
| --- | --- | --- | --- |
| CBP-001 | CBP 认证失败不能导致整个 mosdns 退出，首次数据拨号再重试 AUTH | 已完成，本地提交 `e9340f1` | `pkg/egress/ErrDeferred`、`plugin/executable/cbp_proxy/manager.go`、`plugin/executable/egress_route/egress_route.go` |
| CBP-002 | CBP outlet 初始化只注册、不触网；bootstrap、NODE_LIST 和 AUTH 等 DNS listener 启动信号后再异步执行，避免 DNS 自依赖 | 已完成，线上生效 | `coremain.Mosdns.ServersStarted`、`plugin/executable/cbp_proxy/startup.go`；VyOS 日志与 TikTok 200 验证 |
| OPS-001 | VyOS SG 出口从 gost 切换为 `cbp_proxy:cbp_aa2:edge-vyos-sg1`；2026-11-24 回退 gost，2026-11-30 再次切回 CBP | 当前为 `cbp_proxy:cbp_aa2:edge-vyos-sg1`（见 OPS-006） | `/etc/mosdns/config.yaml` 的 `egress_sg`；TikTok 经 fakeip 返回 200；`ss` 到 `11.10.10.31:1080` |
| CBP-003 | CBP raw ICMP/traceroute 不得在登录完成前打开失败后永久关闭；SNI bypass 必须在真实 relay host 登录后补齐 | 已完成，线上生效 | `fakeip_tiktok` 日志 `tun icmp: cbp raw tunnel ready`；`sni_route` 日志 `proxy bypass added to nft set` |
| CBP-004 | 对齐服务端 `81c5c20` 的 opt-in QUIC data stream：`SessionReady.data_streams`、`DATA_STREAM_OPEN/ACK`、`OpenStreamAuto` 和控制流回退 | 已完成；当前两个出口已切回 gost，CBP 未启用 | 线上 `dev/v4.0.0-9-g67c8806`，sha256 `f349d66c7e57509668403b31cd21ee4ced506688c8eb12c9ccae4107d22e3d4c`；`proxy_provides.cbp_aa2.data_streams: true`；SG/HK 两路登录均 `data_streams_supported=true`、`enabled=true`、`available=true`；HK 节点 health `data_streams` 活跃、`ipinfo.io` 返回 HK；设计文档第 31/32 节 |
| OPS-002 | VyOS HK 出口从 gost 切换为 `cbp_proxy:cbp_aa2:edge-vyos-hk1`；2026-11-24 回过 gost，2026-12-01 再次切到 CBP | 已切为 `cbp_proxy:cbp_aa2:edge-vyos-hk1`：HK 会话 `4e7b4fa9`，`data_addr=106.55.27.92:8443`、`data_rtt=27.88ms`；`ipinfo.io` 返回 `103.49.60.205`/HK；到 `11.10.10.13:1080` 连接为 0 | `/etc/mosdns/config.yaml` 的 `egress_hk`；`ipinfo.io` 经 fakeip 返回 `103.49.60.205`、HK；`ss` 到 `11.10.10.13:1080` |
| OPS-003 | HK CBP 启动依赖：固定 `api.aa2.dev` 到 `/etc/hosts`，并在 mosdns 启动前由 systemd 服务补齐 | 已完成，线上生效 | `/usr/local/sbin/mosdns-bootstrap-hosts`、`mosdns-bootstrap-hosts.service`（enabled）；`/etc/hosts` 含 `104.21.27.123`/`172.67.142.149` |
| CBP-005 | CBP raw ICMP 启动窗口 10s 超时导致 ICMP 永久被丢弃；改为 30s 打开 + 15s 失败重试 | 已完成并部署；当前 gost 出口不使用 CBP raw | 线上 `dev/v4.0.0-14-gaea9390`，sha256 `9e6db65c4fad94875aef7797cc5b0452b97b93c3ba3a89cf16dbd1fc58767c48`；两个 outlet 日志 `tun icmp: cbp raw tunnel ready`；fakeip ping 3/3 回包，未再出现 `dropping echo`；设计文档第 33 节 |
| OPS-004 | VyOS SG/HK 两个出口均切回 gost，保留 CBP provider 配置供以后切回 | 已完成，线上生效 | `egress_sg=gost://11.10.10.31:1080`、`egress_hk=gost://11.10.10.13:1080`；备份 `/etc/mosdns/config.yaml.bak.20261124T1331Z`；`mosdns` active、`NRestarts=0`；103 条 gost ESTAB；设计文档第 34 节 |
| OPS-005 | VyOS 加内存条（4 核 / 8GB）后放宽 runtime 与 self_guard 阈值：`memory_limit` 384MiB→1GiB、`gc_percent` 50→70、`scavenge_interval` 3m→5m、`guard_cpu_percent` 80→85、`guard_mem_percent` 80→90；`maxprocs` 保持 2 | 已确认参数并本地启动验证，线上待执行 | 本地 `runtime configured` 日志：`gc_percent=70`、`memory_limit_bytes=1073741824`、`scavenge_interval=5m0s`；线上现状 `free -m` 7846MB、`MemoryCurrent` 275599360B；文档 `docs/perf-tuning.cn.md` 第三/三之二节 |
| OPS-006 | 2026-11-30 SG 出口单独切回 CBP `edge-vyos-sg1`，HK 保持 gost | 已完成，线上生效 | `CBP stream session ready`（`data_streams_available=true`、relay `106.55.27.92:9443`）；`ss` 无到 `11.10.10.31:1080` 的连接；TikTok 经 fakeip `198.17.0.62` 返回 200；`ping` 3/3 走 CBP raw；SG 节点 `sessions=1`；备份 `/etc/mosdns/config.yaml.bak.20261130T152922Z`；设计文档第 35 节 |
| OPS-007 | 2026-12-01 删除旧 v4.0.0 release/tag，从 `80ef630` 重新构建并发布 v4.0.0 | 已发布；tag `v4.0.0` → `80ef630`，11 个 asset 的 sha256 与本地 `build/SHA256SUMS.txt` 一致 | `gh release delete v4.0.0 --yes --cleanup-tag`；`git push origin main`；`python3 release.py --version v4.0.0`；10 个平台二进制 + `SHA256SUMS.txt`；linux-amd64 sha256 `268e5db6157051a77a37ec2f42485da03c24a6c8b3fa961aea6189308aff78e1` |
| OPS-008 | 2026-12-01 放弃 CBP 测速排查，SG/HK 两个出口同时切回 gost | 已完成，线上生效 | `egress_sg=gost://11.10.10.31:1080`、`egress_hk=gost://11.10.10.13:1080`；重启后无新 CBP 会话，`ss` 到 1080 端口 79/13 条 ESTAB，无 9443 连接；`ipinfo.io` 返回 HK、tiktok 200；备份 `/etc/mosdns/config.yaml.bak.20261130T170655Z`；设计文档第 38 节 |
| CBP-006 | CBP QUIC 数据面地址按 ICMP RTT 排序，不再按节点广告顺序先到先得；会话日志新增 `data_addr`/`data_rtt` | 已上线验证：VyOS `15:55:24` 会话 `data_addr=106.55.27.92:8444`、`data_rtt=27.06ms`；relay 侧 `udp dport 8444` 计数由 0 → 1014（45s），`8443` 停在 5 包且无新 conntrack，数据面确认改走 relay | `pkg/cbpstream/address_probe.go`（`rankDataAddresses`/`rankWithProbe`，回包校验源 IP，1s 预算，探测失败回退广告顺序）；`pkg/cbpstream/address_probe.go` 的 `openICMP` 在 ping socket 被拒（VyOS `ping_group_range=1 0`）时回退 raw ICMP；`pkg/cbpstream/data.go` 分层拨号超时 4s/2s/1.5s 与 8s 总预算（`dialAttemptTimeout`、`dataPlaneBudget`）；`TestDataPlaneDialsRankedAddress` 真实 QUIC 数据面端到端验证；`Client.DataEndpoint()`；`manager.go` 会话日志；`go test -race ./pkg/cbpstream ./pkg/cbp` 通过；节点 15:25:34 已 `applied live` 下发 `[165.101.5.22:8444 106.55.27.92:8444]`，转发链路探针握手落在 SG 节点；实测 relay `106.55.27.92:8444` QUIC 81ms vs 直连 `43.128.119.39:8443` 194ms；设计文档第 36 节 |
| DOC-001 | 代码、配置变更同步到 `docs/design/cbp_proxy_provider.md` | 已完成 | 第 34 节 |

约束：

- 代码只提交本地；`git push` 和发布新版本必须等用户明确指示。
- 线上变更前必须保留配置和二进制备份；本次备份为
  `/etc/mosdns/config.yaml.bak.20261124T115751Z` 和
  `/usr/local/bin/mosdns.bak.20261124T115747Z`。
