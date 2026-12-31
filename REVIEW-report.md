# littlesum/tuic 代码审查报告

> 审查对象:https://github.com/littlesum/tuic
> 审查日期:2026-12-30
> 审查方式:全量静态阅读 + 子代理分段审查 + 父级逐条复核 + 经验性复现

---

## 一、项目概况

| 项 | 值 |
|---|---|
| 代码规模 | 36 个 `.rs` 文件,约 5,501 行 |
| Crate 结构 | `tuic`(协议库,15 文件)、`tuic-quinn`(QUIC 异步层,1 文件)、`tuic-server`(10 文件)、`tuic-client`(10 文件) |
| HEAD | `0acf484` "Fix issue 189" |
| 与上游关系 | **纯上游快照**——fork 自 tuic-protocol/tuic @ `0acf484`(2023-07),落后上游 master 11 个提交(均为 README 改动)。**无任何 fork 专属代码** |
| 构建 | `cargo build --workspace`:**0 错误** |
| Clippy | `cargo clippy --workspace --all-targets`:**5 条去重告警**(详见下文) |
| 测试 | `cargo test --workspace`:**全仓 0 个测试**(无 `#[test]`、无 `#[cfg(test)]`、无 doc 示例) |

### 审查方法

1. **机械检查**:build / clippy / test 全量跑通,记录告警与测试覆盖。
2. **分段子代理审查**(4 段并行):
   - A — `tuic` 核心库(model / protocol / marshal / unmarshal)
   - B — `tuic-quinn` + 协议线格式
   - C — `tuic-server`
   - D — `tuic-client`
3. **父级逐条复核**:每条发现由父代理重新读源码确认(含行号、可达性、触发条件)。
4. **经验性复现**:在 `tuic-audit` 副本中编写探针测试,实际复现分片 panic 与空载荷 panic。

### Clippy 5 条告警

| 告警 | 位置 | 性质 |
|---|---|---|
| `MutexGuard` 跨 await | `tuic-client/src/connection/mod.rs:131,148` | **真实**——parking_lot 同步守卫跨 `connect().await`,会阻塞整个 tokio worker |
| 应使用 `values_mut` | `tuic/src/model/mod.rs:280` |  cosmetic |
| 可派生的 `Default` | `tuic/src/protocol/mod.rs:186` | cosmetic |
| `Heartbeat` 缺 `Default` | `tuic/src/protocol/heartbeat.rs:16` | cosmetic |
| `resolver = "1"` | workspace | edition 2021 应为 resolver 2 |

---

## 二、线格式备注(已验证)

TUIC 报文(数据报/流)= `[ver:1][type:1][cmd…]`——**本版本无 pn/uuid 字段**。

`Packet` 命令 = `assoc_id(2) + pkt_id(2) + frag_total(1) + frag_id(1) + size(2) + addr`。
地址类型:`0xff`/`0x00`=None(0 B)、`0x01`=域名(1+len+2)、`0x02`=IPv4(6 B)、`0x03`=IPv6(18 B)。全部大端。

- `Header::len()` = `2 + cmd.len()`;Packet 命令长 = `8 + addr.len()`。
- 往返字节一致(A 段验证:5 种命令 × 4 种地址类型全部 byte-identical)。
- **SPEC 措辞**:`SIZE` 字段写作"length of the (fragmented) UDP packet"(总长),但发送端写的是**单分片**长度(`packet.rs:253`);接收端断言也按单分片,内部自洽,仅与 SPEC 措辞有偏差(见 I1)。

---

## 三、发现清单

### 🔴 HIGH(远程可触发的 panic / DoS / 数据丢失)

#### H1. `frag_total` 差一错误 → 发送端 panic + 接收端丢包 【已复现】

`tuic/src/model/packet.rs:211-215`

```rust
let frag_total = if first_frag_size < payload.as_ref().len() {
    (1 + (payload.as_ref().len() - first_frag_size) / frag_size_addr_none + 1) as u8
    //                          ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ 整数除法(向下取整)
    //                                                              ^^^ 多余的 +1
} else {
    1u8
};
```

正确公式应为 `1 + ceil((len - first) / frag_size)`。代码写的是 `1 + floor(...) + 1 = 2 + floor`。

- 当 `(payload - first_frag_size)` **恰为 `frag_size` 的整数倍**时 → 多声明一个分片(幽灵分片)。
- 迭代器跑到第 N+1 个分片时,`next_frag_start == payload.len()`,`&payload[next_frag_start]` 越界 → **发送端 panic**(`packet.rs:257`)。
- 即便不 panic,接收端按头部声明的 `frag_total` 组装,永远等不到第 N+1 个分片 → **永久停滞**(直到 GC 回收)→ 数据丢失。

**经验性复现**(MTU 1500,域名地址 `abc:53`,头部 17 B,`first=1483`,`frag_size=1489`):

```
payload=2972 (r=1489, 恰为 1489 的 1 倍)
  → 声明 frag_total=3,实际只发 2 个分片
  → 第 3 个幽灵分片: index out of bounds: the len is 2972 but the index is 2972
  → panic at tuic/src/model/packet.rs:257:32
```

扫描全部 (domain_len, payload) 组合,共 **189 对**触发不一致。

**修复**:改用 ceil 公式,例如 `1 + (payload.len() - first_frag_size + frag_size_addr_none - 1) / frag_size_addr_none`,或 `div_ceil`。

---

#### H2. 空载荷 panic 【已复现】

`tuic/src/model/packet.rs:257`

```rust
let payload_ptr = &(self.payload.as_ref()[self.next_frag_start]) as *const u8;
let payload = unsafe { slice::from_raw_parts(payload_ptr, next_frag_end - self.next_frag_start) };
```

零长度载荷时:`first_frag_size > 0`,`0 < first_frag_size` 为假 → `frag_total=1`。迭代器第一轮:`next_frag_start=0`,`next_frag_end=min(0+payload_size, 0)=0`,`&payload[0]` 索引空切片的 `[0]` → **panic**。

**经验性复现**:`#[should_panic]` 测试 `empty_payload_panics` 通过(确实 panic)。

附带问题:此处 `unsafe from_raw_parts` 是**多余的**——直接用切片 `&payload[start..end]` 即可,无需裸指针。

---

#### H3. 服务端 `accept_datagram` 无边界检查 → **认证前**远程 DoS

`tuic-quinn/src/lib.rs:341`(Server 实现)

```rust
Header::Packet(pkt) => {
    let model = self.model.recv_packet_unrestricted(pkt);
    let pos = dg.position() as usize;
    let buf = dg.into_inner().slice(pos..pos + model.size() as usize);  // ← 无边界检查
    Ok(Task::Packet(Packet::new(model, PacketSource::Native(buf))))
}
```

客户端实现(`lib.rs:238-242`)**有**检查:

```rust
if (pos + pkt.size() as usize) <= buf.len() {
    buf = buf.slice(pos..pos + pkt.size() as usize);
    ...
} else {
    Err(Error::PayloadLength(pkt.size() as usize, buf.len() - pos))
}
```

`model.size()` 是头部里的 `SIZE` 字段(**对端可控**)。`bytes::Bytes::slice` 内部 `assert!(end <= len)`(bytes-1.x `src/bytes.rs:255-263`)→ 越界即 **panic**。

**关键**:此 slice 发生在服务端 `handle_datagram`(`handle_stream.rs:121-135`)的 `accept_datagram` 内,而 `accept_datagram` 在 **auth select 之前**执行:

```rust
let pre_process = async {
    let task = self.model.accept_datagram(dg)?;   // ← slice 在这里,认证前!
    tokio::select! {
        () = self.auth.clone() => {}              // ← 认证在后面
        err = self.inner.closed() => ...
    };
    ...
};
```

→ **任何未认证客户端**发一个 `SIZE` 字段超大的数据报即可 panic 整个连接任务(`panic=abort` 时连进程一起挂)。

**修复**:把客户端的边界检查搬到服务端实现,越界返回 `Error::PayloadLength`。

---

#### H4. `PacketBuffer` 索引越界 → **认证前**远程 DoS

`tuic/src/model/mod.rs:419-441`(`PacketBuffer::insert`)

```rust
fn insert(&mut self, ..., frag_total: u8, frag_id: u8, size: u16, ...) -> ... {
    assert_eq!(data.as_ref().len(), size as usize);
    if frag_id >= frag_total {                        // ← 只检查"新分片自己的 frag_total"
        return Err(AssembleError::InvalidFragmentId(frag_total, frag_id));
    }
    ...
    if self.buf[frag_id as usize].is_some() { ... }  // ← buf 长度由"首个分片的 frag_total"决定
    self.buf[frag_id as usize] = Some(data);          // ← 越界!
}
```

缓冲区在 `UdpSession::insert`(`mod.rs:357`)里按**首个分片**的 `frag_total` 创建:

```rust
.or_insert_with(|| PacketBuffer::new(frag_total))   // buf 尺寸 = 首个分片的 frag_total
```

后续分片**不会**扩容(`entry` 已存在,`or_insert_with` 跳过)。

**攻击**:同一 `pkt_id` 发两个分片——
1. 分片 0:`frag_total=2` → buf 尺寸 2;
2. 分片 3:`frag_total=5, frag_id=3` → `3 < 5` 通过检查,但 `buf[3]` 越界(buf 只有 2)→ **panic**。

可达性:经 `accept_datagram → recv_packet_unrestricted`(`lib.rs:284/339`),而 `recv_packet_unrestricted` 在 auth select 之前 → **认证前**即可触发(数据报路径);uni-stream 路径则需认证后。

**修复**:`insert` 时校验 `frag_id < self.buf.len()`(而非仅 `< frag_total`),或后续分片 `frag_total` 变大时扩容 buf。

---

#### H5. `UdpSession` 在 DNS 解析失败时泄漏(socket + task + map 项)

`tuic-server/src/connection/handle_task.rs:122-138`

```rust
let session = match self.udp_sessions.lock().entry(assoc_id) {
    Entry::Occupied(entry) => entry.get().clone(),
    Entry::Vacant(entry) => {
        let session = UdpSession::new(...)?;       // 创建 socket
        entry.insert(session.clone());             // ← 先插入 map
        session
    }
};

let Some(socket_addr) = resolve_dns(&addr).await?.next() else {
    return Err(...);                               // ← DNS 失败,session 留在 map 里,永不移除
};
```

`UdpSession` 创建(含 1-2 个 UDP socket + listen task)后**先插入** map,再解析 DNS。若解析失败(不可解析域名),`?` 提前返回 → session 留在 `udp_sessions` 里,**没有任何 GC 覆盖这张表**(`collect_garbage` 只清 `model` 的 `pkt_buf`;session 只在 `handle_dissociate` 时移除)。

→ 攻击者认证后,对每个新 `assoc_id` 发一个指向不可解析域名的包 → **无界泄漏** socket / task / map 项,且连接关闭后 socket 仍绑定。

**修复**:解析失败时 `remove(&assoc_id)` + `close()`,或把 DNS 解析移到 session 创建之前。

---

#### H6. `export_keying_material().unwrap()` 在 0-RTT 认证路径上 panic

`tuic-quinn/src/lib.rs:556-560`

```rust
fn export_keying_material(&self, label: &[u8], context: &[u8]) -> [u8; 32] {
    let mut buf = [0; 32];
    self.0.export_keying_material(&mut buf, label, context).unwrap();  // ← unwrap
    buf
}
```

调用链:服务端 `authenticate()`(`mod.rs:160-173`)→ `auth.validate(password)` → `model.is_valid`(`authenticate.rs:75-83`)→ `exporter.export_keying_material(...)`。

quinn 0.10 的 `export_keying_material` 在 **1-RTT 密钥尚未就绪**时返回 `ExportKeyingMaterialError`(quinn-proto `crypto/rustls.rs:180-190`)。

开启 `zero_rtt_handshake` 时,`Connection::handle`(`mod.rs:57-61`)用 `into_0rtt`,握手未完成连接即活跃;`Authenticate` 经早期数据在握手完成前到达 → `authenticate()` → `export` → 密钥未就绪 → **unwrap panic**。

**修复**:把 exporter 改为返回 `Result`,或在认证前等待握手完成(0-RTT 路径下对 `Authenticate` 延迟到握手完成)。

---

### 🟡 MEDIUM

| # | 发现 | 位置 | 说明 |
|---|---|---|---|
| M1 | `MutexGuard` 跨 await | `tuic-client/src/connection/mod.rs:131-136, 148` | clippy 确认;parking_lot 同步守卫跨 `connect().await`,148 行的同步 `.lock()` 在异步上下文可阻塞整个 worker |
| M2 | `marshal` 特性门控缺 `futures_util` | `marshal.rs:3`,`unmarshal.rs:2` | 无条件 `use futures_util`;独立消费者 `--no-default-features --features marshal` 编译失败 E0432(探针验证;工作区内被 resolver-v1 dev-dep 统一掩盖) |
| M3 | `frag_total as u8` 截断 | `packet.rs:212` | 载荷 > ~255×frag_size(≈380 KB)时回绕 |
| M4 | `c_time` 永不刷新 → 组装中被 GC 驱逐 | `model/mod.rs:398, 410` | `PacketBuffer::new` 设 `c_time`,`insert` 不刷新;`collect_garbage` 按创建时间驱逐 → 跨 GC 周期的迟到分片被清 → 永久停滞 |
| M5 | 客户端 `next_assoc_id` 重连不重置 | `socks5/mod.rs:126` | `AtomicU16` 从 0 起,跨重连无界增长;65536 个 associate 后回绕 → 与残留 `UDP_SESSIONS` id 碰撞 |
| M6 | `deserialize_server` 不处理方括号 | `tuic-client/src/config.rs:250-257` | `rsplit_once(':')` → IPv6 `"[::1]:443"` 变成域名 `"[::1]"`;空域名 `":443"` 被接受 |
| M7 | 域名长度 `as u8` 截断 | `marshal.rs:48` | 域名 >255 B 时写入截断的长度字节 + 完整域名 |
| M8 | `first_frag_size` usize 下溢 | `packet.rs:205-206` | `max_pkt_size < header`(11-17 B)时下溢;`packet_quic` 用 `u16::MAX` 安全,API 层仍在 |
| M9 | accept 循环非平凡错误只 warn 不 break | `tuic-server/src/connection/mod.rs:104-118` | 依赖循环顶 `is_closed()`;若无关闭原因,重复立即报错 → warn 刷屏空转 |
| M10 | 单流错误关闭**整条连接** | `tuic-server/src/connection/handle_stream.rs:55-69, 106-118, 146-159` | 任一流 `TaskNegotiationTimeout` / `UnexpectedPacketSource` / unmarshal 错误 → `self.close()` 杀整条连接,无 per-stream 隔离 |
| M11 | 流上限 `max*2` 翻倍无上限 | `handle_stream.rs`(client+server) | 无界增长;`VarInt::from(max*2)` 在 `max*2 > 2^31` 时溢出(实际难达) |
| M12 | `resolve_dns` 每包解析,无缓存/粘性 | `tuic-server/src/connection/handle_task.rs:206` | 每 UDP 包 `lookup_host(...).next()`;同域名多 A 记录时流量在记录间跳动 |
| M13 | Quic 模式 `Packet::accept` 的 `read_exact` 无超时 | `tuic-quinn/src/lib.rs:524-525` | 客户端开 Packet uni-stream 后不写 → 任务挂起(协商超时只管 stream accept,不管 `accept()`) |
| M14 | `handle_connect` 无逐地址/整体超时 | `tuic-server/src/connection/handle_task.rs:42-55` | 顺序尝试所有解析地址,无超时 → 挂起风险 |
| M15 | `DuplicatedAuth` 检查-再设置竞态 | `tuic-server/src/connection/mod.rs:160-173` | 两个并发 `Authenticate` uni-stream 可都通过(都见 `get()==None`)→ 都验证,后写者胜 |
| M16 | `udp_relay_mode` 每连接 `AtomicCell` 翻转竞态 | `tuic-server/src/connection/handle_task.rs:96, 184-199` | 每个入站包都 `store`;`relay_packet` 三次 `load` 可能不一致。**窄竞态**:`same_pkt_src` 守卫锁住稳态模式,仅 accept→store 窗口可被并发包翻转 |

---

### 🟢 LOW

| # | 发现 | 位置 | 说明 |
|---|---|---|---|
| L1 | 服务端 `UdpSession::close()` unwrap | `udp_session.rs:166` | `close.lock().take().unwrap()`;今日由 map-remove-once 守卫(`handle_dissociate` 唯一调用点),属潜在 |
| L2 | 客户端 socks5 UDP 每包 spawn + 无意义 match + unwrap | `socks5/handle_task.rs:19-24, 64-67, 102-105, 131, 146, 152-155` | `match { Ok(c)=>…, Err(e)=>Err(e) }`;`peer_addr`/`local_addr` 多处 unwrap |
| L3 | GC/heartbeat 先睡再跑首轮 | `client connection/mod.rs:230-241`,`handle_task.rs:84-85`;server 同 | 首轮要等一个完整周期 |
| L4 | `load_certs` DER 回退混淆 | `client utils.rs:26-30`;server 同 | PEM 文件只含非 X509 项 → 落入 DER 分支,报错费解 |
| L5 | `pkt_buf` 仅按 `pkt_id` 键;首个分片的 `frag_total` 被沿用 | `model/mod.rs:354-358` | 仅检查 `frag_id < 旧 frag_total` |
| L6 | `(next_frag_end - next_frag_start) as u16` 截断 | `packet.rs:253` | `max_pkt_size > 65535+header` 时( API 层) |
| L7 | unmarshal `Authenticate` 的 `TryFrom::try_from(&buf[16..]).unwrap()` | `unmarshal.rs:171, 180` | 今日恰为 32 B → 安全,属潜在 |
| L8 | `ExactSizeIterator::len()` 撒谎 | `packet.rs:275-277` | 返回(虚高的)`frag_total` |
| L9 | `packet_native` 把 `max_datagram_size()==None` 映射为 `Disabled` | `tuic-quinn:63-64` | 混淆"对端无 DATAGRAM"与"本地禁用" |
| L10 | heartbeat `async_marshal(&mut Vec).unwrap()` | `tuic-quinn:161` | cosmetic |
| L11 | `TIMEOUT` 静态初始为 0 | `client connection/mod.rs:33` | 仅因 main 先调 `set_config` 才安全 |
| L12 | `SERVER`/`ENDPOINT` OnceCell `.unwrap()` panic 路径 | `client connection/mod.rs:133,148`;`socks5/mod.rs:113,127` | |
| L13 | `deserialize_duration` 仅接受字符串 | 两端 config | 数字 `timeout: 8` → 硬错误 |
| L14 | `timeout_authenticate` 睡满整个超时,无取消 | `server mod.rs:175-186` | 认证成功后任务仍逗留到超时 |
| L15 | `UdpSession` recv 错误 → `continue` 无退避 | `server udp_session.rs:98-108` | 持续 socket 错误 = 紧循环;listen task 不退出 |
| L16 | `vec![0; max_pkt_size]` 每次 recv 分配 | `server udp_session.rs:148` | 每包分配,alloc churn |
| L17 | PEM 解析错误被 `while let Ok(Some(..))` 吞掉 | `server utils.rs:15-42` | 损坏 PEM 静默回退到 `fs::read` → 后期握手失败而非清晰报错 |
| L18 | `assert_eq!(data.len(), size)` 防御性断言 | `model/mod.rs:419` | **今日不可达**——两条路径(Native slice / Quic read_exact)的数据长度都由 `size` 派生,断言恒真;属潜在(若未来调用方传入不匹配的 (data, size)) |

---

### ⚪ INFO

| # | 项 | 说明 |
|---|---|---|
| I1 | `SIZE` 字段语义 | SPEC 写"总长",发送端写单分片长度;内部自洽,仅措辞偏差 |
| I2 | dissociate 无确认即移除 session;`send_packet` 的 `or_insert` 不对称 | `model/mod.rs:252-260`;`send_packet` 在未知 assoc_id 上建 session,`recv_packet` 返回 None |
| I3 | socks5 UDP 首包即连接 | 首个 `src_addr` 被信任并固定(可spoof);v4/v6-mapped 归一化(`udp_session.rs:104-122`)正确——即 issue-189 修复 |
| I4 | 错误映射 | 客户端 `ConnectionError→Io` 丢类型;`Error::DnsResolve` 仅来自 `last_err.unwrap_or`,`lookup_host` 失败是 `Error::Io` |
| I5 | 文档小疵 | `protocol/mod.rs:107`"first byte indicates length"实为类型码之后的字节 |
| I6 | `unreachable!()` 在穷尽的 `Header` match 之后 | 死代码但正确(`Header` 是 `#[non_exhaustive]`,5 种全覆盖);客户端 `handle_packet` 的 `Address::None` unreachable 亦死代码正确(`PacketBuffer` 拒绝 frag0+None addr) |
| I7 | UNSPECIFIED v4 占位 socket | `client connection/mod.rs:92`;上游模式,各情形 rebinding 正确(D 段追溯 git 历史) |
| I8 | `is_trivial` 仅 `TimedOut \| LocallyClosed` | `server error.rs:37-39`;其余 `ConnectionError → Io` |
| I9 | `dual_stack: Option<bool>` | `server config.rs:50`,serde 默认 None,正常 |
| I10 | TLS 1.3-only;`send_half_rtt_data` + `rustls::version` | 已验证存在于 rustls 0.21.3(`server_conn.rs:286` / `lib.rs:501`)→ 可编译;`max_early_data_size = u32::MAX` 无条件设置 |
| I11 | `authenticated.rs` 每次 poll 重新注册 waker | 多 poller 安全 |
| I12 | `ep.local_addr().unwrap()` | `server.rs:121`,安全 |
| I13 | `Counter`/`Register` 机制 | **b0 的"Register 立即 drop → Counter 失效"是误报**——`_reg` 是参数,持有至**函数体结束**才 drop,正确跟踪并发流(`register_count` 用 `Arc::weak_count`)。残余:翻倍无上限、服务端在检查前已计入当前流(轻微 off-by-one) |
| I14 | 全仓 0 测试;resolver 告警 | 无任何测试覆盖 |
| I15 | fork = 纯上游快照 | @ `0acf484`,落后上游 11 提交(README-only) |

---

## 四、修复优先级建议

### 第一梯队(安全/正确性,建议立即修)

1. **H1 `frag_total` ceil 公式**——一行修复,消除发送端 panic + 接收端丢包:
   ```rust
   let frag_total = if first_frag_size < payload.as_ref().len() {
       (payload.as_ref().len() - first_frag_size + frag_size_addr_none - 1) / frag_size_addr_none + 1
   } else { 1 };
   ```
   (顺手处理 M3 的 `as u8` 截断:用 `u8::try_from` 或钳制。)

2. **H2 空载荷 + 去掉多余 `unsafe`**——迭代器开头 `if next_frag_start >= payload.len() { return None; }`,并把 `from_raw_parts` 换成切片。

3. **H3 服务端 `accept_datagram` 边界检查**——把客户端 `lib.rs:238-242` 的检查复制到服务端 `lib.rs:341`,越界返回 `Error::PayloadLength`。

4. **H4 `PacketBuffer` 索引校验**——`insert` 中用 `frag_id < self.buf.len()` 校验(或后续分片 `frag_total` 变大时扩容)。

5. **H5 `UdpSession` DNS 失败泄漏**——解析失败时 `remove` + `close`,或先解析再建 session。

6. **H6 exporter unwrap**——改为 `Result`,或 0-RTT 路径下等握手完成再认证。

### 第二梯队(健壮性)

7. **M1** 在 `connect().await` 前 drop 守卫(或改异步 mutex)。
8. **M2** 给 `marshal.rs:3` / `unmarshal.rs:2` 的 `futures_util` import 加 `#[cfg(feature = "async_marshal")]` / `#[cfg(feature = "async_unmarshal")]` 门控。
9. **M4** `insert` 时刷新 `c_time`。
10. **M9/M10** accept 循环非平凡错误 break;per-stream 错误只关流不关连接。
11. **M13/M14** 给 `Packet::accept` 的 `read_exact` 和 `handle_connect` 加超时。

### 第三梯队(代码质量)

12. **M5/M6/M7** 客户端 assoc_id 重置、IPv6 方括号解析、域名长度截断。
13. 补测试——至少给 `frag_total`、空载荷、`accept_datagram` 边界、`PacketBuffer` 越界写回归测试(本次审查的 `tuic-audit/tuic/tests/audit.rs` 探针可作为起点)。
14. clippy 4 条 cosmetic 告警 + resolver。

---

## 五、附录:经验性复现

`tuic-audit` 副本中的探针测试(`tuic/tests/audit.rs`):

| 测试 | 结果 | 含义 |
|---|---|---|
| `roundtrip_all` | ✅ 通过 | 5 命令 × 4 地址类型往返字节一致 |
| `version_and_layout` | ✅ 通过 | 线格式字节布局正确 |
| `empty_payload_panics` | ✅ 通过(`should_panic`) | H2 复现 |
| `frag_total_probe` | ❌ **panic** | H1 复现:payload=2972 → `index out of bounds: len 2972, index 2972` |

`frag_total_probe` 的 panic 即 H1 的直接证据:声明 3 个分片、实发 2 个,第 3 个幽灵分片在 `packet.rs:257` 越界。

---

*报告完。36 文件 / 5,501 行,4 段并行审查 + 父级逐条复核 + 经验性复现;最终 6 HIGH / 16 MEDIUM / 18 LOW / 15 INFO。*