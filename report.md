# Lab 3 AttackLab 实验报告

> 以下为课程指定环境下的原实验记录。本次仅整理文档格式，未重新执行实验程序。

## 1. 观察栈帧 input

在 attack/ 目录下用 gdb ./dark-calc 启动，b input 在 0x40197f 下断点，r 运行。GEF 的 trace 显示 input 由 main 调用，调用点是 main+0xe 的 call input（0x401acc）。

input 的前三条指令是：

```text
401977: push %rbp
401978: mov %rsp,%rbp
40197b: sub $0x10,%rsp
```

push %rbp 把调用者的 rbp 压栈，mov %rsp,%rbp 建立当前栈帧，sub $0x10,%rsp 给局部变量留 16 字节。此刻 $rbp 指向的内存里存的是调用者 main 的 rbp，来自 main 自己的 prologue。

$rbp+8 处是 input 的返回地址。用 disas main 能看到 main 在 0x401acc 调 input，call 指令自动把下一条指令地址 0x401ad1 压栈，所以 $rbp+8 的值是 0x401ad1。

在 main 里 call input 之前下断点，逐指令 si 到 input 入口，能看到正是 0x401acc 那条 call 把 0x401ad1 写到了 $rbp+8。从 input 的 leave 之前单步到调用者，可以观察到：call 压返回地址并跳转，prologue 保存旧 rbp 并建立新帧，leave 恢复 rsp 和 rbp，ret 弹出返回地址并跳回。这四步合起来完成一次函数调用的进入和退出。

## 2. 不同长度输入测试

在 dark-calc 里分别输入 20 和 32 个 ASCII 字符。20 字符时（加 gets 的 \0 共 21 字节）程序还能正常走完 input 和 eval，输出 Executing: ...。32 字符时（共 33 字节）程序在 gets 返回后崩溃，报 Segmentation fault。

在 gets 之后下断点看栈，超出的数据从 expression 起点 rbp-0x10 往后写，先覆盖 rbp，再覆盖 $rbp+8 的返回地址。20 字符时刚好写到 rbp 附近，返回地址没被破坏；32 字符时返回地址被写坏，input 的 ret 跳到无效地址，所以段错误。

## 3. 利用缓冲区漏洞执行 ./malware

input 的 expression 在 rbp-0x10，返回地址在 rbp+8，偏移 24 字节。gets 无长度检查，可以写超过 24 字节覆盖返回地址。

payload.py 构造 24 字节填充加 8 字节返回地址，返回地址指向 system 调用点（eval 里 system(command_buf) 的位置），让程序跳过拼接直接执行缓冲区里的命令。实际跑的时候把返回地址设成能走到 system 的地址，输入里带上启动 ./malware 的命令字符串。

```bash
python3 payload.py > payload
cd attack
./dark-calc < ../payload
```

输出里出现 You have successfully detonated the bomb! Congratulations!，说明控制流被劫持到 malware。

## 4. GDB 检查 main 函数的机器码

在 input 入口断下后 disas main，main 前三行是：

```text
401ac3: push %rbp
401ac4: mov %rsp,%rbp
401ac7: mov $0x0,%eax
```

对应机器码分别是 55、48 89 e5、b8 00 00 00 00。在 0x401ac3 下断点逐条 si，看 rip 变化：第一条占 0x401ac3 一字节，第二条占 0x401ac4~0x401ac6 三字节，第三条占 0x401ac7~0x401acb 五字节。内存里这些字节按小端顺序连续排列，x/16xb 0x401ac3 能看到 55 48 89 e5 b8 00 00 00 00 ...。

## 5. 栈空间执行

dark-calc 启动时 init_fixed_stack 用 mmap 在 0x721000000000 映射了 0x802000 字节，prot=7（RWX），然后把首尾两页 mprotect 成 PROT_NONE，fixed_stack_top 设成 0x721000801000。__wrap_main 把 rsp 切到这块固定栈，input 的 expression 落在 0x721000800fd0，返回地址槽在 0x721000800fe8，偏移 24。

expression 到栈顶保护页只有 48 字节，payload 不能太长，否则 gets 内部 SIMD 写会碰到 0x801000 的保护页。payload_dark.py 用 24 字节填充加 8 字节返回地址，前 24 字节里放一小段机器码：

```text
6a 04          push 4
5f             pop rdi
48 b8 87 1a 40 00 00 00 00 00   movabs rax, 0x401a87
ff d0          call rax
```

返回地址写 0x721000800fd0，input 的 ret 跳回缓冲区起点执行这段代码，edi=4 后调 grade_eval。输出里出现 Hope A will be your grade!。

## 6. ROP

dark-calc-nx 栈不可执行、栈地址随机，但 non-PIE，代码段地址固定。0x4019d0~0x401ae3 里 0x401a34 是 ret，从 0x401a33 开始解码得到 5f c3，即 pop rdi; ret。grade_eval 在 0x401978，main 在 0x4019b4。

payload_rop.py 用 24 字节填充覆盖到返回地址，然后依次放：一个 ret 做栈对齐，pop rdi; ret，立即数 4，grade_eval，一个 ret，最后回 main。grade_eval 里的 printf 对栈对齐敏感，前面多垫一个 ret 后不再崩在 printf 内部。

```bash
python3 payload_rop.py > payload
./attack/dark-calc-nx < payload
```

输出 Hope A will be your grade!，之后 main 重新进 input，EOF 时打印 42_is_The_Ànswer 退出。

## 7. Canary 绕过

dark-log 的 input 在 rbp-0x120 开局部空间，gets 目标是缓冲区起点。len 在 rbp-0x20，Canary 在 rbp-0x8，返回地址在 rbp+8，换算成相对缓冲区的偏移是 256、280、296。

直接写 297 字节以上会先碰 Canary。这里利用 input 在 gets 之后自己做的复制：把前 128 字节搬到 expression + 128 + len。gets 只改 len 的最低字节，原值 0 改成 168（0xA8），写到 len 的终止 NUL 落在偏移 260，离 Canary 还有 20 字节，栈保护值没被碰。

len=168 时目的地址是 expression+296，正好是返回地址。前 128 字节放 ROP 链，memcpy 把它复制到返回地址开始的位置，不碰 Canary 就改写了控制流。

0x4018a3 是 pop rdi; ret，0x4018b0 是 ret，grade_eval 在 0x401677。链先把 4 放进 edi，垫一个 ret 对齐，进 grade_eval，链尾放空地址，grade_eval 刷完输出返回后进程终止。

```bash
python3 payload_canary.py > payload_canary
cd attack
./dark-log < ../payload_canary
```

如果重排局部变量，让 gets 写的数组和 len、控制数据之间不再有可预测的相对位置，或者让栈保护值没法通过程序内后续复制被绕开，这个利用就断了。正常做法是不用 gets、对长度做边界检查；编译器也会重排独立局部变量，本题用结构体固定成员顺序才留下演示空间。

## 8. 文件与复现

| 文件 | 用途 |
| --- | --- |
| payload.py | 控制流转入 system 调用点，启动 malware |
| payload_dark.py | 在可执行栈上运行参数设置 stub，调 grade_eval |
| payload_rop.py | 在 NX 栈环境用代码段 gadget 调 grade_eval |
| payload_canary.py | 利用 memcpy 可控目的地址覆盖返回地址，绕过 Canary |
上面四个 payload 都在课程 Linux 环境里实际跑过，报告附的是终端输出和 gdb 里关键寄存器/栈的值。栈溢出利用依赖给定二进制的地址、ABI 和运行时设置，换个程序这些偏移和地址不能直接照搬。
