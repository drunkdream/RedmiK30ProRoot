# RedmiK30ProRoot

利用 CVE-2023-33107（Qualcomm Adreno KGSL use-after-free）在 Redmi K30 Pro Zoom（`lmi`）上获取临时 root 的完整利用代码。

> 仅用于对自己拥有或已获授权的设备进行安全研究。

## 设备与版本

| 项 | 值 |
|---|---|
| 设备 | Redmi K30 Pro Zoom（代号 `lmi`，SM8250） |
| 系统 | MIUI 14 `V14.0.4.0.SJKCNXM` / Android 12（SDK 31） |
| 内核 | `4.19.157-perf-g8779875ad741`（2023-04-17 构建） |
| 安全补丁 | 2023-04-01 |
| Bootloader | 锁定（`verifiedbootstate=green`、`dm-verity enforcing`） |

## 文件

| 文件 | 说明 |
|---|---|
| `src/kgsl33107.c` | exploit + su server 源码（主入口，`main`） |
| `src/su.c` | su 客户端源码（`su_main`），与上面**一起编译成单个二进制** |
| `build.sh` | 构建脚本（自动探测 NDK，输出到仓库根目录） |
| `kgsl33107` | 已编译的**单二进制**（aarch64，31K），既跑 exploit 又当 su 客户端 |

> 两个 `.c` 文件链接为**同一个二进制**。通过调用名区分模式：直接运行 = exploit；
> 以 `su` 名字（软链接/argv[0]）或带 `su` 参数运行 = su 客户端。

## 利用链概览

1. **竞态**：`MAP_USER_MEM(hostptr=BOGUS_START, len=回绕值)` 与 `mmap(uaf_gpu-0x1000)` 竞争，在 GPU 页表留下指向已释放物理页的悬空 PTE（判据 `mmap == ENODEV` 且 `stale >= 50`）。
2. **内存压力 + fork spray**：保持约 2.2GB 压力，fork 4096 个命名为 `A%07d` 的子进程，让 `task_struct` 落到悬空页。
3. **定位 task_struct**：按 `stride 0xec0` 遍历悬空页，用 `comm` / `pid` 交叉校验。
4. **cred alias 扫描**：用 `cred & 0xfff` 作页内偏移扫描悬空页，找 cred 副本（8 个 id == 2000）。
5. **GPU 写**：`CP_MEM_WRITE` 把 8 个 id 置 0、capabilities 拉满 → uid=0。
6. **关 SELinux**：伪造 `thread.cpu_context`，让调度器恢复现场时执行 `str w20,[x19,#0x1c]` gadget，把 `selinux_state.enforcing` 写成 0。
7. **C/S su**：拿到 root 的 child 常驻为 server，监听 abstract socket `@kgsl33107_su`；之后用同一个二进制的 su 模式反复取 root shell。

## 编译（两个 .c → 一个二进制）

```bash
./build.sh
```

脚本**动态探测** NDK（无任何硬编码版本号）：从显式环境变量或 SDK 根目录枚举所有已安装的 NDK，按版本倒序选第一个含目标 clang 的版本。编译 `src/kgsl33107.c` + `src/su.c`，输出根目录的 `kgsl33107`。可用环境变量覆盖：

| 变量 | 含义 |
|---|---|
| `CC` | 直接指定 clang 路径（跳过探测） |
| `ANDROID_NDK_HOME` / `NDK_ROOT` | 显式 NDK 根目录（优先于自动探测） |
| `ANDROID_HOME` / `ANDROID_SDK_ROOT` | SDK 根目录，脚本从中枚举 `<sdk>/ndk/*` 与 `<sdk>/ndk-bundle` |
| `API` | Android API 级别（默认 `33`） |
| `HOST_TAG` | NDK host 标签（默认 `linux-x86_64`） |

默认探测顺序：`ANDROID_NDK_HOME` → `NDK_ROOT` → `$ANDROID_HOME/ndk/*` → `$ANDROID_SDK_ROOT/ndk/*` → `$HOME/Android/Sdk/ndk/*`（均按版本倒序）→ 各处 `ndk-bundle`。未找到时报错并提示设置上述变量。

等价的手工命令：
```bash
$CLANG -O2 -Wall -o kgsl33107 src/kgsl33107.c src/su.c
```

## 运行

```bash
adb push kgsl33107 /data/local/tmp/
adb shell chmod 755 /data/local/tmp/kgsl33107

# 直接运行一次 exploit：启动 su server，并自动把 su 挂进 PATH
adb shell 'cd /data/local/tmp && ./kgsl33107'
```

### 参数

| 环境变量 | 含义 | 默认值 |
|---|---|---|
| `KF_TRIGGER` | 是否真正执行 SELinux hijack（设 `0` 为 dry-run） | **`1`** |
| `KF_KIDS` | fork 的子进程数 | **`4096`** |
| `KF_PRESSURE_MB` | 内存压力（MB，有 `MemAvailable×65%` 自动上限）| **`2200`** |
| `KF_FRAG_MB` | buddy 碎片化（MB） | **`128`** |

> 四个参数均有**安全默认值**，不设任何环境变量直接跑即可（`./kgsl33107` = 真正 hijack + 4096 children + 2200MB + 128MB）。想调高可显式覆盖；只有预览写链参数而不实际 hijack 时才设 `KF_TRIGGER=0`。

> ⚠️ 激进组合（如 `KF_FRAG_MB=768` + `KF_PRESSURE_MB=3200` + `KF_KIDS=8192`）曾触发 OOM 导致设备重启。默认值已按安全值设定，调高需自行承担风险。

### 成功标志

```text
RESULT: CRED-PATCHED (N/N aliases patched)
enforce='0' -> *** PERMISSIVE ***
[SU-SERVER] listening on abstract socket kgsl33107_su (pid=...)
[SU-PATH] /system/xbin/su -> /data/local/tmp/kgsl33107 ready
```

### 使用 su（同一个二进制）

exploit 成功后会自动把 `su` 挂进 PATH（`/system/xbin/su` → 本二进制），直接敲 `su` 即可：

```bash
adb shell 'su -c "id -u"'     # → 0

# 交互模式
adb shell 'su'
# lmipro:/data/local/tmp # id
# uid=0(root) ...
```

> 自动挂载做在拿到 root 的 child 里：`mkdir /data/local/tmp/bin` + `mount --bind` 覆盖只读的 `/system/xbin`，再 `ln -s` 指向自身。仅本次启动有效，重启后失效；失败也不影响 abstract socket 方式的 su。

等价的免挂载调用方式：

```bash
adb shell '/data/local/tmp/kgsl33107 su -c "id -u"'        # → 0
adb shell '/data/local/tmp/su -c "id -u"'                  # → 0（需自行建软链接）
```

## C/S 架构说明

* **server**：由拿到 root 的 sprayed child 常驻，监听 **abstract Unix socket** `@kgsl33107_su`（无文件节点、无 DAC/SELinux label）。用 `prctl(PR_SET_PDEATHSIG,0)` + `setsid()` 脱离 exploit 父进程存活。
* **协议**：4 字节原生字节序长度 + 命令；`len=0` 表示交互式 shell。
* **worker**：`fork()` + `dup2(socket,0/1/2)` + `exec /system/bin/sh [-c cmd]`。
* **交互 shell**：用原生 `sh -i`（PS1 走 stderr），server 只过滤两条无害的 `sh:` 启动警告，保留原生提示符和 shell 状态（`cd`/变量/历史）。真 PTY 在本机不可行（bionic `posix_openpt()` 阻塞）。
* **多调用分派**：`main()` 检查 `argv[0]` basename 或 `argv[1]` 是否为 `su`，是则调用 `su_main()`（在 `su.c`），否则执行 exploit。

## 重要说明

* **临时 root**：所有改动都在内存里，重启后失效（SELinux 回 Enforcing、server 进程消失）。
* **不写系统分区**：`/` 是 dm-verity 只读挂载，`mount -o remount,rw /` 会失败；`/data` 挂 `nosuid`，setuid 标记位无效。
* **竞态有概率**：内核状态被反复 exploit 污染后容易 race 全丢，等负载降到 1 以下再跑成功率更高。
* **结构偏移是本机特有的**：`comm@0x7f0`、`pid@0x638`、`cred@0x7e8`、`cpu_context@0xd60`、gadget `0x3f1d54` 等均按本机 vmlinux 实测，换机型需要重新推导。
