# 软件与系统安全 实验 2A · ROP / SROP

基于 CTF-Wiki [`ctf-challenges`](https://github.com/ctf-wiki/ctf-challenges) 原始 ELF 的六道基础 ROP 题复现，以及在 2016 360 春秋杯 `smallest` 上实现的两种 SROP 利用链。

所有利用脚本使用 pwntools，以 `echo EX2A_PASS` 的 shell 回显作为端到端判定；`verify_all.py` 一次跑完 12 个用例。

## 题目

| 题目 | 类型 | 保护 | 利用要点 |
| --- | --- | --- | --- |
| ret2text | 栈溢出 | NX / 无 Canary / 无 PIE | 覆盖返回地址到 `secure+0x3d`，跳过随机数比较 |
| ret2shellcode | 栈溢出 | 栈可执行 / 无 Canary / 无 PIE | 跳到栈上 shellcode，跳转地址由 GDB 在 `gets` 返回后实测 |
| ret2syscall | ROP | NX / 无 Canary / 无 PIE | 拼 `pop eax/edx/ecx/ebx` 与 `int 0x80` 执行 `execve("/bin/sh")` |
| ret2libc1 | ret2libc | NX / 无 Canary / 无 PIE | `system@plt` + 样本内 `/bin/sh` 字符串 |
| ret2libc2 | ret2libc | NX / 无 Canary / 无 PIE | `gets(buf2)` 写入命令，再 `system(buf2)`；提供 pop 与栈槽复用两种链 |
| ret2libc3 | ret2libc + 泄漏 | NX / 无 Canary / 无 PIE | `puts(puts@got)` 泄漏 libc 基址，二次进入 `main` 后 `system("/bin/sh")` |
| smallest（双帧 SROP） | SROP | 19 字节 ELF | 一字节部分覆盖泄漏栈指针，`read` 帧把第二帧搬到已知栈页后 `execve` |
| smallest（SROP + mprotect） | SROP | 19 字节 ELF | 第一帧布置数据，第二帧 `mprotect` 打开栈页执行权后跳 shellcode |

## 环境

| 项目 | 值 |
| --- | --- |
| 系统 | Ubuntu 22.04.5 LTS |
| 内核 | 5.15.0-171-generic x86_64 |
| glibc | 2.35（i386 运行库 `/usr/lib/i386-linux-gnu/libc.so.6`） |
| 工具 | gcc-multilib、gdb、binutils、patchelf、pwntools 4.15、ROPgadget |
| ASLR | 开启（`randomize_va_space=2`） |

样本直接使用上游仓库的原始 ELF，不重新编译，以保留课件中的地址与栈偏移。

## 快速开始

```bash
git clone https://github.com/Ars1027/ucas-sss-2026-ex2a.git
cd ucas-sss-2026-ex2a

python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

# ret2shellcode 需要在 gets 返回后读取子进程的真实栈地址
sudo sysctl -w kernel.yama.ptrace_scope=0

./run_tests.sh
sudo sysctl -w kernel.yama.ptrace_scope=1   # 实验结束后还原
```

预期输出：

```
[PASS] ret2text                     Maybe I will tell you next time !EX2A_PASS
[PASS] ret2shellcode-stack          bye bye ~EX2A_PASS
[PASS] ret2shellcode-bss-nx         confirmed: .bss shellcode faults with NX (SIGSEGV)
[PASS] ret2shellcode-nx-bss         confirmed: .bss shellcode faults with NX (SIGSEGV)
[PASS] ret2shellcode-nx-stack       confirmed: stack shellcode faults when PT_GNU_STACK lacks X
[PASS] ret2syscall                  EX2A_PASS
[PASS] ret2libc1                    EX2A_PASS
[PASS] ret2libc2-pop-ebx            What do you think ?EX2A_PASS
[PASS] ret2libc2-reuse-frame        What do you think ?EX2A_PASS
[PASS] ret2libc3-leak               EX2A_PASS
[PASS] srop-chain-execve            EX2A_PASS
[PASS] srop-mprotect-shellcode      EX2A_PASS

12/12 cases passed
```

`run_tests.sh` 会新建 `run/`，把样本和脚本复制进去后执行验证，不改动仓库内的其他文件。也可以手动进入一个含样本与脚本的目录，直接运行 `python verify_all.py`。

## 目录

```
.
├── samples/      原始 ELF，以及对照样本 ret2shellcode_nx
├── exploits/     全部利用脚本与验证脚本
├── sources/      题目源码
├── logs/         checksec、程序头、反汇编、gadget、内存映射、运行日志
├── run_tests.sh  一键验证入口
└── requirements.txt
```

| 文件 | 作用 |
| --- | --- |
| `exploits/common.py` | 启动进程、发送 payload，并用 `echo EX2A_PASS` 判定 shell |
| `exploits/shellcode_patch.py` | 在 `gets` 返回处断下，把 `main` 的返回地址改成活缓冲区地址 |
| `exploits/srop_common.py` | `smallest` 的栈泄漏、scratch 页、分阶段 SROP 辅助函数 |
| `exploits/solve_*.py` | 各题利用脚本，单文件可直接运行 |
| `exploits/make_noexecstack.py` | 清除 `PT_GNU_STACK` 的 X 位，生成 `ret2shellcode_nx` |
| `exploits/maps_probe.py` | 打印目标进程的栈、堆与 `.bss` 映射权限 |
| `exploits/collect_logs.sh` | 重新采集 `logs/` 下的全部证据 |
| `exploits/verify_all.py` | 逐项跑 12 个用例并断言各自成功标记 |

## 实现细节

### ret2libc2 的两种栈平衡

- **pop ebx; ret**：`gets(buf2)` 返回后用一个 `pop ebx; ret`（0x0804843d）丢弃遗留参数，再进入 `system(buf2)`。
- **栈槽复用**：不插入清理 gadget，链写成 `gets → system → buf2 → buf2`，让同一个栈槽既是 `gets` 的参数，又是 `system` 的参数。

### ret2libc3 的两个坑

1. `main` 里有 `and esp,0xfffffff0`，溢出偏移不是常量：首次调用为 `0x6c + 4 = 112`，经 `puts` 返回、二次进入 `main` 后为 `0x68`。
2. `/lib32/libc.so.6` 与解释器实际加载的 `/usr/lib/i386-linux-gnu/libc.so.6` 不是同一份文件，`puts` 偏移相差 `0xa80`。脚本按后者计算基址，并与 `/proc/pid/maps` 交叉校验。

### ret2shellcode 的栈地址

`main` 用 `and esp,0xfffffff0` 对齐栈，缓冲区地址并不固定相对 EBP。脚本不猜常量，而是在 `gets` 调用返回处下断点：此时 `$esp + 0x1c` 就是活缓冲区，直接把 `main` 的返回地址改成该值，再 `detach` 让进程继续执行。因此这一项需要 `ptrace_scope=0`。

### smallest 的 SROP

入口只有 19 字节：`xor rax,rax; mov edx,0x400; mov rsi,rsp; mov rdi,rax; syscall; ret`。

- **泄漏**：先发 3 个 `start` 地址，再用一字节 `\xb3` 把队列中的返回地址改成 `start+3`，跳过清零使 `rax=1`，从而执行 `write(1, rsp, 0x400)`。缓冲区首 qword 是 `0x4000b0`，第二 qword 才是可用的栈内绝对地址。
- **触发**：`read` 返回 15 字节时 `rax=15`，`ret` 到 `syscall; ret` 即触发 `rt_sigreturn`。信号帧放在返回地址之后 `0x10` 处；分阶段输入之间要留出延时，避免多次 `read` 合并成一次。

## 栈权限实测

原样本的 `PT_GNU_STACK` 为 `RWE`：进程 `[stack]` 映射为 `rwxp`，栈上 shellcode 可执行；同一进程的 `.bss`（0x804a000-0x804b000）为 `rw-p`，跳到 `buf2` 立即 SIGSEGV（内核日志 `error 15`，取指阶段触发保护）。

用 `make_noexecstack.py` 把 `PT_GNU_STACK` 改成 `RW` 后，`[stack]` 变为 `rw-p`，栈上 shellcode 同样 SIGSEGV。该变体即 `samples/ret2shellcode_nx`，与原始样本构成一组对照。

## 日志

`logs/` 下的文件均由 `exploits/collect_logs.sh` 生成。该脚本可指定目标目录，默认当前目录；目标目录中需要同时存在样本与脚本（即 `run/` 里的布局）：

```bash
cd run
../exploits/collect_logs.sh .   # 日志写入 run/logs，dmesg 部分需要 sudo
cp -r logs/* ../logs/          # 覆盖仓库内的旧日志
```

| 文件 | 内容 |
| --- | --- |
| `versions.txt` | 内核、发行版、glibc、pwntools、gcc、ASLR 与 ptrace 设置 |
| `checksec.txt` | 各样本的 RELRO / Canary / NX / PIE |
| `elfinfo.txt` | `readelf -h` 与 `readelf -lW` 输出 |
| `disasm.txt` | `secure`、`main` 及 `smallest` 的反汇编 |
| `gadgets.txt` | ROPgadget 筛选结果与关键符号表项 |
| `maps.txt` | 两种栈权限下进程的实际内存映射 |
| `dmesg.txt` | 对照实验产生的 SIGSEGV 内核记录 |
| `verify_all.log` | 一次完整的 12 项验证输出 |

`dmesg.txt` 中的段错误是对照实验的预期结果，不是失败。

## 说明

样本版权归 CTF-Wiki 及各题目原作者所有，本仓库仅保留课程实验所需的源码、脚本与取证日志。
