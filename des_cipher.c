/* ==============================================================
DES 分组密码实验：以姓名为明文、示例编号为密钥，跟踪中间加密过程
----------------------------------------------------------
编译（本机 gcc 3.4.2 的自动链接会崩溃，故分两步）：
gcc -O2 -std=gnu99 -c des_cipher.c -o des_cipher.o
ld  -o des_cipher.exe <crt2.o> <crtbegin.o> des_cipher.o ...
运行：des_cipher.exe [key|round|block|avalanche|mode|all]

程序做的事：
1) 把示例文本按 PKCS#7 补齐成整数个 64 位分组；
2) 把 11 位示例编号折算成 8 字节密钥，按 DES 密钥编排生成 16 个子密钥；
3) 逐轮打印 IP、E 扩展、异或、S 盒、P 置换、L/R 的中间值；
4) 用逆序子密钥解密还原姓名，并做雪崩与 ECB/CBC 的对比。

接口约定（与古典密码实验一致，不写参数校验）：
明文长度 ≤ 128 字节；密钥为 8 字节数组，由调用者准备好；
所有打印缓冲区由本文件内的静态数组提供。
========================================================== */
#include <stdio.h>
#include <string.h>

typedef unsigned long long u64;        /* 64 位：一个 DES 分组或密钥 */
typedef unsigned int u32;              /* 32 位：半个分组（L 或 R） */

/* ---------------- 标准置换表（位号从 1 开始，1 = 最高位） ---------------- */
/* 初始置换 IP：把 64 位明文打乱成 64 位 */
static const int IP_TAB[64] = {
58, 50, 42, 34, 26, 18, 10, 2,  60, 52, 44, 36, 28, 20, 12, 4,
62, 54, 46, 38, 30, 22, 14, 6,  64, 56, 48, 40, 32, 24, 16, 8,
57, 49, 41, 33, 25, 17, 9, 1,   59, 51, 43, 35, 27, 19, 11, 3,
61, 53, 45, 37, 29, 21, 13, 5,  63, 55, 47, 39, 31, 23, 15, 7};

/* 逆初始置换 FP = IP 的逆置换 */
static const int FP_TAB[64] = {
40, 8, 48, 16, 56, 24, 64, 32,  39, 7, 47, 15, 55, 23, 63, 31,
38, 6, 46, 14, 54, 22, 62, 30,  37, 5, 45, 13, 53, 21, 61, 29,
36, 4, 44, 12, 52, 20, 60, 28,  35, 3, 43, 11, 51, 19, 59, 27,
34, 2, 42, 10, 50, 18, 58, 26,  33, 1, 41, 9, 49, 17, 57, 25};

/* E 扩展：32 位 R 扩展成 48 位（每组 4 位借相邻位，首尾相接） */
static const int E_TAB[48] = {
32, 1, 2, 3, 4, 5,      4, 5, 6, 7, 8, 9,
8, 9, 10, 11, 12, 13,   12, 13, 14, 15, 16, 17,
16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1};

/* P 置换：把 32 位 S 盒输出重新排序 */
static const int P_TAB[32] = {
16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25};

/* PC-1：64 位密钥 → 56 位有效位（8 个校验位被丢弃） */
static const int PC1_TAB[56] = {
57, 49, 41, 33, 25, 17, 9,   1, 58, 50, 42, 34, 26, 18,
10, 2, 59, 51, 43, 35, 27,  19, 11, 3, 60, 52, 44, 36,
63, 55, 47, 39, 31, 23, 15,  7, 62, 54, 46, 38, 30, 22,
14, 6, 61, 53, 45, 37, 29,  21, 13, 5, 28, 20, 12, 4};

/* PC-2：56 位 C||D → 48 位子密钥 */
static const int PC2_TAB[48] = {
14, 17, 11, 24, 1, 5,    3, 28, 15, 6, 21, 10,
23, 19, 12, 4, 26, 8,    16, 7, 27, 20, 13, 2,
41, 52, 31, 37, 47, 55,  30, 40, 51, 45, 33, 48,
44, 49, 39, 56, 34, 53,  46, 42, 50, 36, 29, 32};

/* 16 轮 C/D 寄存器的循环左移位数 */
static const int SHIFT[16] = {1, 1, 2, 2, 2, 2, 2, 2,
1, 2, 2, 2, 2, 2, 2, 1};

/* S 盒：4 行 16 列，首末位定行、中间 4 位定列 */
static const int SBOX[8][64] = {
{14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13},
{15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9},
{10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12},
{ 7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14},
{ 2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3},
{12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13},
{ 4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12},
{13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11}};

/* ----------------------------------------------------------
通用位置换
----------------------------------------------------------
参数：in  —— 待置换的数据（右对齐放在 u64 里）
tab —— 置换表，tab[i] 表示输出的第 i+1 位取自输入的第 tab[i] 位
n   —— 输出位数
w   —— 输入的有效位数（64 / 56 / 32），决定"第 1 位"落在哪一位上
返回：置换结果
要点：DES 的位号从最高位开始数。输入的有效位宽不同（IP 是 64 位、
PC-2 是 56 位、E 和 P 是 32 位），所以取位必须写成
in >> (w - tab[i])，否则会把"第 1 位"错算到 64 位最高位上。
---------------------------------------------------------- */
static u64 permute(u64 in, const int *tab, int n, int w) {
u64 out = 0;
int i;
for (i = 0; i < n; i++)
out = (out << 1) | ((in >> (w - tab[i])) & 1ULL);
return out;
}

/* 打印 n 位十六进制（无前缀），用于 48 位子密钥等 */
static void print_hex(u64 v, int digits) {
char buf[32];
int i;
for (i = 0; i < digits; i++) {
buf[i] = "0123456789ABCDEF"[(v >> (4 * (digits - 1 - i))) & 0xF];
}
buf[digits] = '\0';
printf("%s", buf);
}

/* 打印 u64 的 64 位二进制，每 4 位空一格，便于肉眼对比差异 */
static void print_bits64(u64 v) {
int i;
for (i = 63; i >= 0; i--) {
putchar(((v >> i) & 1) ? '1' : '0');
if (i % 4 == 0 && i) putchar(' ');
}
}

/* 打印字节数组的十六进制，字节之间用空格分隔 */
static void print_bytes(const unsigned char *p, int n) {
int i;
for (i = 0; i < n; i++) printf("%02X%s", p[i], i + 1 < n ? " " : "");
}

/* 把 8 字节数组按大端拼成 u64（DES 的位序约定） */
static u64 bytes_to_u64(const unsigned char *p) {
u64 v = 0;
int i;
for (i = 0; i < 8; i++) v = (v << 8) | p[i];
return v;
}

/* 把 u64 拆回 8 字节（大端） */
static void u64_to_bytes(u64 v, unsigned char *p) {
int i;
for (i = 7; i >= 0; i--) { p[i] = (unsigned char)(v & 0xFF); v >>= 8; }
}

/* ----------------------------------------------------------
f 函数：32 位 R 与 48 位子密钥 K 混合成 32 位输出
----------------------------------------------------------
参数：r     —— 右半分组
k     —— 本轮 48 位子密钥
round —— 轮次（仅用于打印）
trace —— 1 打印每一步中间值，0 只算不打印
返回：f(r, k)
步骤：① E 扩展 32→48；② 与 K 异或；③ 8 组 6 位过 S 盒压缩成 8 个 4 位；
④ 拼接成 32 位；⑤ P 置换。S 盒是 DES 唯一的非线性部件。
---------------------------------------------------------- */
static u32 f_func(u32 r, u64 k, int round, int trace) {
u64 e, x;
u32 s = 0;
int i, six, row, col, val;

e = permute((u64)r, E_TAB, 48, 32);          /* E 扩展 */
x = e ^ k;                                   /* 与子密钥异或 */
if (trace >= 3) {
printf("    E(R)   = "); print_hex(e, 12); printf("\n");
printf("    K%-2d    = ", round); print_hex(k, 12); printf("\n");
printf("    E xor K= "); print_hex(x, 12); printf("\n");
}
if (trace >= 2) printf("    S盒: ");
for (i = 0; i < 8; i++) {
six = (int)((x >> (42 - 6 * i)) & 0x3F);   /* 第 i 组 6 位 */
row = ((six & 0x20) >> 4) | (six & 0x01);  /* 首末位成行号 0~3 */
col = (six >> 1) & 0x0F;                    /* 中间 4 位成列号 0~15 */
val = SBOX[i][row * 16 + col];
s = (s << 4) | (u32)val;
if (trace >= 2)
printf("S%d(%02X)=%X%s", i + 1, six, val, i < 7 ? "  " : "");
}
if (trace >= 2) printf("\n");
s = (u32)permute((u64)s, P_TAB, 32, 32);      /* P 置换 */
if (trace >= 3) { printf("    P(S)   = "); print_hex(s, 8); printf("\n"); }
return s;
}

/* ----------------------------------------------------------
密钥编排：64 位密钥 → 16 个 48 位子密钥
----------------------------------------------------------
参数：key   —— 8 字节密钥按大端拼成的 u64
sub   —— 输出的 16 个子密钥（sub[0] 即 K1）
trace —— 1 打印 PC-1、C/D 与每个子密钥
步骤：PC-1 得 56 位 → 均分 C0、D0 → 每轮按 SHIFT 循环左移 →
拼成 56 位过 PC-2 得 48 位子密钥 K_i
---------------------------------------------------------- */
static void key_schedule(u64 key, u64 sub[16], int trace) {
u64 k56, c, d;
int i, sh, j;
int distinct = 0;

k56 = permute(key, PC1_TAB, 56, 64);
c = (k56 >> 28) & 0xFFFFFFFULL;              /* 高 28 位 C0 */
d = k56 & 0xFFFFFFFULL;                      /* 低 28 位 D0 */
if (trace) {
printf("  PC-1(K) : "); print_hex(k56, 14); printf("\n");
printf("  C0      : "); print_hex(c, 7);
printf("    D0      : "); print_hex(d, 7); printf("\n");
printf("  轮  移位数  C(28位)          D(28位)          子密钥 K(48位)\n");
}
for (i = 0; i < 16; i++) {
sh = SHIFT[i];
c = ((c << sh) | (c >> (28 - sh))) & 0xFFFFFFFULL;
d = ((d << sh) | (d >> (28 - sh))) & 0xFFFFFFFULL;
sub[i] = permute((c << 28) | d, PC2_TAB, 48, 56);
if (trace) {
printf("  %2d    %d      ", i + 1, sh);
print_hex(c, 7); printf("   "); print_hex(d, 7); printf("   ");
print_hex(sub[i], 12); printf("\n");
}
}
/* 统计 16 个子密钥中有多少个互不相同（弱密钥会出现重复） */
for (i = 0; i < 16; i++) {
for (j = 0; j < i; j++) if (sub[i] == sub[j]) break;
if (j == i) distinct++;
}
if (trace) printf("  16 个子密钥中互不相同的个数：%d\n", distinct);
}

/* ----------------------------------------------------------
单分组加密（含可选逐轮跟踪）
----------------------------------------------------------
参数：m     —— 64 位明文分组
sub   —— 16 个子密钥（加密用正序，解密由调用者反序传入）
trace —— 1 打印 IP、每轮 L/R、FP；0 只返回结果
返回：64 位密文分组
要点：最后一轮后 L16 与 R16 不交换，直接按 R16||L16 做 FP，
这是 DES 规定，也是解密能对称工作的原因之一。
---------------------------------------------------------- */
static u64 des_block(u64 m, u64 sub[16], int trace) {
u64 ip;
u32 l, r, t;
int i;

ip = permute(m, IP_TAB, 64, 64);
l = (u32)(ip >> 32);
r = (u32)(ip & 0xFFFFFFFFULL);
if (trace) {
printf("  M       = "); print_hex(m, 16); printf("\n");
printf("  IP(M)   = "); print_hex(ip, 16); printf("\n");
printf("  L0      = "); print_hex(l, 8);
printf("    R0      = "); print_hex(r, 8); printf("\n");
}
for (i = 0; i < 16; i++) {
if (trace) printf("  第 %2d 轮（用 K%d）:\n", i + 1, i + 1);
t = f_func(r, sub[i], i + 1, trace);
if (trace) {
printf("    f(R%d,K%d)= ", i, i + 1); print_hex(t, 8); printf("\n");
}
t ^= l;                                  /* R_i = L_{i-1} xor f */
l = r;                                   /* L_i = R_{i-1} */
r = t;
if (trace) {
printf("    L%-2d     = ", i + 1); print_hex(l, 8);
printf("    R%-2d     = ", i + 1); print_hex(r, 8); printf("\n");
}
}
if (trace) {
printf("  末轮后   L16 = "); print_hex(l, 8);
printf("    R16 = "); print_hex(r, 8); printf("\n");
printf("  FP 输入 R16||L16 = "); print_hex(((u64)r << 32) | l, 16);
printf("\n");
}
return permute(((u64)r << 32) | (u64)l, FP_TAB, 64, 64);
}

/* 统计两个 u64 之间不同的比特数（汉明距离），用于雪崩效应 */
static int bit_diff(u64 a, u64 b) {
u64 x = a ^ b;
int n = 0;
while (x) { n += (int)(x & 1); x >>= 1; }
return n;
}

/* ----------------------------------------------------------
PKCS#7 填充：不足 8 字节的整数倍时，补 k 个值为 k 的字节
----------------------------------------------------------
参数：p   —— 明文缓冲区（要足够大）
len —— 原长度
返回：填充后的长度（必为 8 的倍数）
要点：即使原长度正好是 8 的倍数也要补一整块 0x08，
这样解密端才能无歧义地去掉填充。
---------------------------------------------------------- */
static int pkcs7_pad(unsigned char *p, int len) {
int k = 8 - len % 8;
int i;
for (i = 0; i < k; i++) p[len + i] = (unsigned char)k;
return len + k;
}

/* 去掉 PKCS#7 填充，返回去掉后的长度 */
static int pkcs7_unpad(const unsigned char *p, int len) {
return len - p[len - 1];
}

/* 各演示共用的一点点全局状态：姓名、示例编号、密钥、子密钥 */
static const char *NAME = "LabExampleX";        /* 示例文本，11 字节 */
static const char *SID  = "20260000001";        /* 示例编号，11 位数字 */
static unsigned char KEY[8];                    /* 由示例编号折算出的 8 字节密钥 */
static u64 SUB[16];                             /* 由 KEY 编排出的子密钥 */

/* ----------------------------------------------------------
由示例编号构造 8 字节 DES 密钥
----------------------------------------------------------
参数：how —— 0：取示例编号前 8 位；1：取示例编号后 8 位；2：11 位异或折叠
说明：DES 密钥固定 64 位（其中 8 位是校验位，实际有效 56 位），
而示例编号有 11 位十进制数字，必须约定折算规则；
本实验主用方式 0，方式 1、2 只用于第六节对比密钥敏感性。
---------------------------------------------------------- */
static void make_key(int how) {
int i, n = (int)strlen(SID);
if (how == 0) {
for (i = 0; i < 8; i++) KEY[i] = (unsigned char)SID[i];
} else if (how == 1) {
for (i = 0; i < 8; i++) KEY[i] = (unsigned char)SID[n - 8 + i];
} else {
for (i = 0; i < 8; i++) KEY[i] = (unsigned char)SID[i % n];
for (i = 8; i < n; i++) KEY[i % 8] ^= (unsigned char)SID[i];
}
}

/* 打印 8 字节密钥及其二进制（每 8 位一组） */
static void print_key(const unsigned char *k) {
int i;
printf("  字节: "); print_bytes(k, 8); printf("\n");
for (i = 0; i < 8; i++) {
printf("  k[%d] = %c 0x%02X  ", i, k[i] >= 32 && k[i] < 127 ? k[i] : '.', k[i]);
print_hex(k[i], 2); printf("  ");
{ int b; for (b = 7; b >= 0; b--) putchar(((k[i] >> b) & 1) ? '1' : '0'); }
printf("\n");
}
}

/* 奇校验调整：DES 规定每个字节最低位为奇校验位，PC-1 会丢弃它 */
static void set_odd_parity(unsigned char *k) {
int i, b, n;
for (i = 0; i < 8; i++) {
k[i] &= 0xFE;
n = 0;
for (b = 0; b < 7; b++) n += (k[i] >> b) & 1;
if (n % 2 == 0) k[i] |= 1;
}
}

/* ======================= 演示 1：密钥编排 ======================= */
static void demo_key(void) {
unsigned char k2[8];
u64 sub2[16];
int i;

printf("====== 1. 示例编号 → DES 密钥 ======\n");
printf("示例编号（11 位）: %s\n", SID);
printf("约定：DES 密钥为 8 字节，取示例编号前 8 位作为密钥字节（ASCII 码）\n");
make_key(0);
printf("密钥串 \"%.8s\":\n", SID);
print_key(KEY);

memcpy(k2, KEY, 8);
set_odd_parity(k2);
printf("奇校验调整后（每字节最低位为奇校验位，PC-1 会丢弃）:\n");
printf("  "); print_bytes(k2, 8); printf("\n");

printf("\n====== 2. 密钥编排（PC-1 → 16 轮移位 → PC-2）======\n");
key_schedule(bytes_to_u64(KEY), SUB, 1);
printf("  校验位只在 PC-1 之前起作用，改奇偶性不改变任何子密钥：");
key_schedule(bytes_to_u64(k2), sub2, 0);
for (i = 0; i < 16; i++) if (sub2[i] != SUB[i]) break;
printf("%s\n", i == 16 ? "16 个子密钥完全相同（符合预期）" : "不一致（异常）");
}

/* ======================= 演示 3：分组加密逐轮跟踪 ======================= */
static void demo_round(void) {
unsigned char pt[256];
int n, blocks, b;
u64 c;

printf("\n====== 3. 明文分组与 PKCS#7 填充 ======\n");
n = (int)strlen(NAME);
memcpy(pt, NAME, n);
blocks = pkcs7_pad(pt, n);
printf("示例文本: \"%s\"  长度 %d 字节\n", NAME, n);
printf("原始字节: "); print_bytes((unsigned char *)NAME, n); printf("\n");
printf("补齐到 %d 字节，补入 %d 个 0x%02X：\n", blocks, blocks - n, blocks - n);
for (b = 0; b < blocks; b += 8) {
printf("  分组 %d: ", b / 8 + 1);
print_bytes(pt + b, 8); printf("\n");
}

printf("\n====== 4. 第 1 分组（LabExample）的中间加密过程 ======\n");
c = des_block(bytes_to_u64(pt), SUB, 3);
printf("  密文分组 1 = "); print_hex(c, 16); printf("\n");
printf("  二进制     = "); print_bits64(c); printf("\n");

printf("\n====== 5. 第 2 分组（Jie+填充）的中间加密过程 ======\n");
printf("  子密钥与第 1 分组相同，故只列每轮 L/R：\n");
c = des_block(bytes_to_u64(pt + 8), SUB, 1);
printf("  密文分组 2 = "); print_hex(c, 16); printf("\n");

printf("\n  完整密文（2 个分组，16 字节）：\n  ");
{
unsigned char ct[16], tmp[8];
u64 c1 = des_block(bytes_to_u64(pt), SUB, 0);
u64 c2 = des_block(bytes_to_u64(pt + 8), SUB, 0);
u64_to_bytes(c1, ct); u64_to_bytes(c2, ct + 8);
print_bytes(ct, 16); printf("\n");
/* 解密验证：子密钥逆序 */
printf("\n====== 6. 解密（同一算法，子密钥逆序）======\n");
{
u64 rev[16];
u64 d1, d2;
int i;
for (i = 0; i < 16; i++) rev[i] = SUB[15 - i];
d1 = des_block(c1, rev, 0);
d2 = des_block(c2, rev, 0);
u64_to_bytes(d1, tmp);
printf("  解密分组 1 = "); print_hex(d1, 16);
printf("  字节 "); print_bytes(tmp, 8); printf("\n");
u64_to_bytes(d2, tmp);
printf("  解密分组 2 = "); print_hex(d2, 16);
printf("  字节 "); print_bytes(tmp, 8); printf("\n");
{
unsigned char all[16];
u64_to_bytes(d1, all); u64_to_bytes(d2, all + 8);
printf("  去填充后长度 %d，还原明文 \"%.*s\"  %s\n",
pkcs7_unpad(all, 16), pkcs7_unpad(all, 16), all,
strncmp((char *)all, NAME, n) == 0 ? "与原文一致" : "不一致");
}
}
}
}

/* ======================= 演示 7：雪崩效应 ======================= */
static void demo_avalanche(void) {
unsigned char pt[16];
u64 m, c0, c1, k0, sub[16];
int n = (int)strlen(NAME);
int i, bits;

memset(pt, 0, sizeof(pt));
memcpy(pt, NAME, n);
pkcs7_pad(pt, n);
m = bytes_to_u64(pt);
c0 = des_block(m, SUB, 0);

printf("\n====== 7. 雪崩效应（改 1 位，看密文变多少位）======\n");
printf("  原明文  = "); print_hex(m, 16); printf("\n");
printf("  原密文  = "); print_hex(c0, 16);
printf("  （%d 位）\n", 64);

printf("\n  (1) 明文第 1 位取反：\n");
c1 = des_block(m ^ 0x8000000000000000ULL, SUB, 0);
printf("      新密文 = "); print_hex(c1, 16); printf("\n");
bits = bit_diff(c0, c1);
printf("      密文差异 = %d/64 位（%.1f%%）\n", bits, bits * 100.0 / 64);

printf("\n  (2) 密钥第 1 位取反：\n");
k0 = bytes_to_u64(KEY) ^ 0x8000000000000000ULL;
key_schedule(k0, sub, 0);
c1 = des_block(m, sub, 0);
printf("      新密文 = "); print_hex(c1, 16); printf("\n");
bits = bit_diff(c0, c1);
printf("      密文差异 = %d/64 位（%.1f%%）\n", bits, bits * 100.0 / 64);

printf("\n  (3) 逐位翻转子密钥 K1（观察第 1 轮就发生的变化）：\n");
for (i = 0; i < 6; i++) {
u64 save = SUB[0];
SUB[0] ^= (1ULL << (47 - 4 * i));
c1 = des_block(m, SUB, 0);
printf("      K1 第 %2d 位取反 → 密文差异 %d/64 位\n", 4 * i + 1, bit_diff(c0, c1));
SUB[0] = save;
}
}

/* ======================= 演示 8：ECB 与 CBC ======================= */
static void demo_mode(void) {
unsigned char pt[16], ct[16];
u64 iv, c1, c2;
int n = (int)strlen(NAME);

printf("\n====== 8. 分组工作模式：ECB 与 CBC ======\n");
printf("  用\"姓名重复两次\"构造两块相同明文，比较两种模式：\n");
memset(pt, 0, sizeof(pt));
memcpy(pt, "LabExample", 8);
memcpy(pt + 8, "LabExample", 8);
printf("  明文 = \""); print_bytes(pt, 16); printf("\"  即 \"LabExampleLabExample\"\n");

c1 = des_block(bytes_to_u64(pt), SUB, 0);
c2 = des_block(bytes_to_u64(pt + 8), SUB, 0);
u64_to_bytes(c1, ct); u64_to_bytes(c2, ct + 8);
printf("  ECB 密文 = "); print_bytes(ct, 16); printf("\n");
printf("  两块密文%s（相同的明文块得到相同的密文块）\n",
c1 == c2 ? "完全相同" : "不同");

/* CBC：C1 = E(P1^IV)，C2 = E(P2^C1) */
iv = 0x3235313839313030ULL;                   /* 直接拿示例编号前 8 字节当 IV */
c1 = des_block(bytes_to_u64(pt) ^ iv, SUB, 0);
c2 = des_block((bytes_to_u64(pt + 8)) ^ c1, SUB, 0);
u64_to_bytes(c1, ct); u64_to_bytes(c2, ct + 8);
printf("  CBC 密文 = "); print_bytes(ct, 16); printf("\n");
printf("  两块密文%s（后一块被前一块\"链\"住，重复图案被掩盖）\n",
c1 == c2 ? "相同" : "不同");

printf("\n  真实明文 \"%s\" 的 ECB 加密：\n", NAME);
memset(pt, 0, sizeof(pt));
memcpy(pt, NAME, n);
n = pkcs7_pad(pt, n);
c1 = des_block(bytes_to_u64(pt), SUB, 0);
c2 = des_block(bytes_to_u64(pt + 8), SUB, 0);
printf("    ECB  ");
{ u64_to_bytes(c1, ct); print_bytes(ct, 8); u64_to_bytes(c2, ct + 8); printf(" "); print_bytes(ct + 8, 8); }
printf("\n    CBC  ");
iv = 0x3235313839313030ULL;
c1 = des_block(bytes_to_u64(pt) ^ iv, SUB, 0);
c2 = des_block(bytes_to_u64(pt + 8) ^ c1, SUB, 0);
u64_to_bytes(c1, ct); print_bytes(ct, 8);
u64_to_bytes(c2, ct + 8); printf(" "); print_bytes(ct + 8, 8);
printf("\n");
}

/* ======================= 演示 9：密钥构造的敏感性 ======================= */
static void demo_keysens(void) {
unsigned char pt[16];
u64 m, sub[16];
int n = (int)strlen(NAME), how;

memset(pt, 0, sizeof(pt));
memcpy(pt, NAME, n);
pkcs7_pad(pt, n);
m = bytes_to_u64(pt);

printf("\n====== 9. 密钥构造方式对结果的影响 ======\n");
printf("  同一示例编号按三种约定折算，密文与 K1 都不一样：\n");
printf("  方式              密钥(8字节)        密文分组 1        K1\n");
for (how = 0; how < 3; how++) {
make_key(how);
key_schedule(bytes_to_u64(KEY), sub, 0);
printf("  %s  ", how == 0 ? "取前 8 位       " :
how == 1 ? "取后 8 位       " : "11 位异或折叠   ");
print_bytes(KEY, 8);
printf("  "); print_hex(des_block(m, sub, 0), 16);
printf("  "); print_hex(sub[0], 12);
printf("\n");
}
make_key(0);
key_schedule(bytes_to_u64(KEY), SUB, 0);
printf("  结论：算法本身不变，密钥的折算约定必须在报告中写明，否则结果不可复现。\n");
}

/* ======================= 主程序 ======================= */
int main(int argc, char *argv[]) {
const char *what = argc > 1 ? argv[1] : "all";

printf("DES 分组密码实验  ——  合成输入与公开测试向量\n");
printf("示例文本: %s（%d 字节）   示例编号: %s（%d 位）\n\n", NAME, (int)strlen(NAME),
SID, (int)strlen(SID));

/* 先做已知答案测试，确认实现与标准一致，后面的数据才可信 */
printf("====== 0. 已知答案测试（验证实现正确性）======\n");
{
u64 k, sub[16];
u64 tests_k[2] = {0x133457799BBCDFF1ULL, 0x0123456789ABCDEFULL};
u64 tests_p[2] = {0x0123456789ABCDEFULL, 0x4E6F772069732074ULL};
u64 tests_c[2] = {0x85E813540F0AB405ULL, 0x3FA40E8A984D4815ULL};
int i;
for (i = 0; i < 2; i++) {
u64 got;
k = tests_k[i];
key_schedule(k, sub, 0);
got = des_block(tests_p[i], sub, 0);
printf("  K="); print_hex(k, 16);
printf(" P="); print_hex(tests_p[i], 16);
printf(" -> "); print_hex(got, 16);
printf("  期望 "); print_hex(tests_c[i], 16);
printf("  %s\n", got == tests_c[i] ? "[通过]" : "[失败]");
}
}

make_key(0);
key_schedule(bytes_to_u64(KEY), SUB, 0);

if (!strcmp(what, "key") || !strcmp(what, "all")) demo_key();
if (!strcmp(what, "round") || !strcmp(what, "all")) demo_round();
if (!strcmp(what, "avalanche") || !strcmp(what, "all")) demo_avalanche();
if (!strcmp(what, "mode") || !strcmp(what, "all")) demo_mode();
if (!strcmp(what, "keysens") || !strcmp(what, "all")) demo_keysens();
return 0;
}
