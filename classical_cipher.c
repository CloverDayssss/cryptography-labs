/* ==============================================================
古典密码实验：凯撒 / 列置换 / 维吉尼亚密码，以及两种密码的破解
----------------------------------------------------------
编译：zig cc -std=c11 -O2 classical_cipher.c -o classical.exe
运行：classical.exe [letters|ascii|caesar|column|vig|crack|all]

建议阅读顺序：
letter_index -> caesar -> chi_square -> break_caesar
columnar -> vigenere -> break_vigenere -> main

接口约定（本程序不做参数检查，全部由调用者保证）：
1) 密钥只能是 ASCII 字母，长度 1~64；
2) 输出缓冲区由调用者准备，长度不小于输入串长度加 1；
3) 文本按字节处理，汉字（UTF-8）的每个字节都大于 126，
不在任何字母表内，因此会被原样保留。
========================================================== */
#include <stdio.h>
#include <string.h>

#define MAXLEN 8192                    /* 输入 / 输出缓冲区大小 */

/* 英语中 26 个字母的出现频率（a~z），用于卡方检验。
取自通用的英文统计结果：e≈12.7%、t≈9.1%、a≈8.2% …… */
static const double ENGLISH[26] = {
0.08167, 0.01492, 0.02782, 0.04253, 0.12702, 0.02228,
0.02015, 0.06094, 0.06966, 0.00153, 0.00772, 0.04025,
0.02406, 0.06749, 0.07507, 0.01929, 0.00095, 0.05987,
0.06327, 0.09056, 0.02758, 0.00978, 0.02360, 0.00150,
0.01974, 0.00074};

/* 两个公共工作缓冲区：buf 放待处理文本，out 放处理结果 */
static char buf[MAXLEN], out[MAXLEN];

/* ----------------------------------------------------------
把字母映射为 0~25 的下标
----------------------------------------------------------
参数：c —— 待判断的字符
返回：'A'~'Z' 或 'a'~'z' → 0~25；其它字符 → -1
作用：所有算法都靠它判断“是不是字母”，实现“其它字符保持不变”
---------------------------------------------------------- */
static int letter_index(char c) {
if (c >= 'A' && c <= 'Z') return c - 'A';
if (c >= 'a' && c <= 'z') return c - 'a';
return -1;                         /* 非字母 */
}

/* ----------------------------------------------------------
凯撒加解密（26 字母表与 95 可打印字符表共用）
----------------------------------------------------------
参数：s         —— 输入串
k         —— 密钥，任意整数（可负、可大于字母表长度）
printable —— 0：只变换英文字母
1：变换 ASCII 32~126（空格到 '~' 共 95 个）
dec       —— 0 加密，1 解密
d         —— 输出缓冲区（长度不小于 strlen(s)+1）
原理：字母表长 m 时，加密 c → (c+k) mod m，解密做反向移位
细节：① C 语言对负数取余会得到负值（−1 % 26 = −1），
所以密钥先归一化到 0~m-1，保证负数密钥也能正确工作；
② 解密写成 (m-k)%m，而不是把 k 取负：k 若为 INT_MIN，
取负会溢出（未定义行为）；
③ 大小写分别以 'a'、'A' 为基准，做到“小写换小写、大写换大写”
---------------------------------------------------------- */
void caesar(const char *s, int k, int printable, int dec,
char *d) {
int m = printable ? 95 : 26;       /* 字母表大小：95 或 26 */
int base;                          /* 字母表起始字符 */
k = ((k % m) + m) % m;             /* 密钥归一化到 0~m-1 */
if (dec) k = (m - k) % m;          /* 解密：反向移位 */
for (; *s; s++, d++) {
unsigned char c = *s;
base = -1;                     /* -1 表示非字母 */
if (printable) {
if (c >= 32 && c <= 126) base = 32;
} else if (letter_index(c) >= 0) {
base = c >= 'a' ? 'a' : 'A';
}
if (base < 0) *d = (char)c;    /* 字母表外字符原样输出 */
else *d = (char)(base + (c - base + k) % m);
}
*d = '\0';
}

/* ----------------------------------------------------------
卡方检验：衡量“密文按某密钥解密后”与英语频率的接近程度
----------------------------------------------------------
参数：s     —— 待检验的密文
shift —— 假设的加密密钥（每个字母被右移的位数）
返回：χ² = Σ (实测次数 − 期望次数)² / 期望次数，越小越像英语；
密文中没有字母时返回一个很大的数，表示无法判断
原理：明文第 i 个字母对应密文第 (i+shift)%26 个字母（i = 0~25），
因此“明文里 i 的次数” = “密文里 (i+shift)%26 的次数”；
期望次数 = 字母总数 n × ENGLISH[i]
---------------------------------------------------------- */
double chi_square(const char *s, int shift) {
int count[26] = {0};               /* 密文各字母的出现次数 */
int n = 0, i;                      /* n：密文中的字母总数 */
double x2 = 0.0, expect, diff;
for (; *s; s++)
if (letter_index(*s) >= 0) count[letter_index(*s)]++, n++;
if (n == 0) return 1e9;
for (i = 0; i < 26; i++) {
expect = n * ENGLISH[i];       /* 第 i 个字母的期望次数 */
diff = count[(i + shift) % 26] - expect;
x2 += diff * diff / expect;
}
return x2;
}

/* ----------------------------------------------------------
凯撒破解：暴力枚举 + 频率分析
----------------------------------------------------------
参数：s —— 密文（字母越多，频率分析越可靠）
方法：① 暴力枚举：k = 0~25 逐个解密并打印，由人挑出可读的一行；
② 频率分析：对每个 k 算卡方值，取最小者作为破解结果
输出：26 行枚举结果 + 一行频率分析结论 + 解密后的明文
---------------------------------------------------------- */
void break_caesar(const char *s) {
int k, best = 0;
double value, min = 1e9;
for (k = 0; k < 26; k++) {
caesar(s, k, 0, 1, out);       /* ① 用密钥 k 解密并打印 */
value = chi_square(s, k);      /* 该密钥的卡方值 */
printf("  k=%2d chi=%9.3f  %.46s\n", k, value, out);
if (value < min) min = value, best = k;   /* 更新更优解 */
}
caesar(s, best, 0, 1, out);        /* 用最优密钥解密 */
printf("频率分析 -> k=%d (chi=%.3f)\n%s\n", best, min, out);
}

/* ----------------------------------------------------------
列置换加解密（换位密码：只改字符顺序，不改字符本身）
----------------------------------------------------------
参数：s   —— 输入串
key —— 密钥字（ASCII 字母，长度 1~64）
dec —— 0 加密，1 解密
d   —— 输出缓冲区（长度不小于 strlen(s)+1）
加密：① 明文按行依次填入 m 列（m = 密钥长度）的矩阵；
② 密钥字母按字母表排序，得到各列的读出次序；
③ 按该次序自上而下逐列读出，即密文
解密：按同一列序，把密文依次写回各列原来的位置
细节：① 排序必须稳定：重复字母按它们在密钥中的原始位置排序，
否则加密与解密列序不一致，会整体错位（例：BALLOON）；
② 明文长度 n 不是 m 的整数倍时最后一行不满，第 col 列的
字符个数为 h = n/m + (col < n%m)，程序不做填充
---------------------------------------------------------- */
void columnar(const char *s, const char *key, int dec, char *d) {
int m = (int)strlen(key), n = (int)strlen(s);
int order[64];                     /* 各列的输出次序 */
int i, j, pos = 0;
for (i = 0; i < m; i++) order[i] = i;
for (i = 1; i < m; i++) {          /* 稳定插入排序 */
int cur = order[i];
for (j = i; j > 0 && key[order[j - 1]] > key[cur]; j--)
order[j] = order[j - 1];
order[j] = cur;
}
for (i = 0; i < m; i++) {          /* 按列序逐列处理 */
int col = order[i];            /* 当前列号 */
int height = n / m + (col < n % m);      /* 本列字符个数 */
for (j = 0; j < height; j++) {
if (dec) d[j * m + col] = s[pos++];  /* 解密：写回 */
else d[pos++] = s[j * m + col];      /* 加密：读出 */
}
}
d[n] = '\0';
}

/* ----------------------------------------------------------
维吉尼亚加解密（多表替换：密钥有几位就有几张凯撒表）
----------------------------------------------------------
参数：s   —— 输入串
key —— 密钥字（ASCII 字母，长度 1~64）
dec —— 0 加密，1 解密
d   —— 输出缓冲区（长度不小于 strlen(s)+1）
公式：C_i = (P_i + K_{i mod m}) mod 26，m 为密钥长度
细节：① 非字母字符原样输出，且不占用密钥位置，这样解密时的密钥
对位与加密完全一致（例：密钥 KEY 加密 "LabExampleX" 时，
D 与 M 都用 K）；
② 密钥字母大小写不敏感；
③ 解密用 (26-k)%26，避免出现负数移位
---------------------------------------------------------- */
void vigenere(const char *s, const char *key, int dec, char *d) {
int m = (int)strlen(key);
int j = 0, k;                      /* j：密钥字母序号 */
for (; *s; s++, d++) {
int x = letter_index(*s);
if (x < 0) {                 /* 非字母原样输出，j 不前进 */
*d = *s;
continue;
}
k = letter_index(key[j++ % m]);/* 取密钥字母对应的移位量 */
if (dec) k = (26 - k) % 26;    /* 解密：反向移位 */
*d = (*s >= 'a' ? 'a' : 'A') + (x + k) % 26;
}
*d = '\0';
}

/* ----------------------------------------------------------
维吉尼亚破解（选做）：先猜周期，再对每组单独做频率分析
----------------------------------------------------------
参数：s   —— 密文
max —— 尝试的最大周期（假设密钥长度不超过 max）
思路：① 假设密钥长度为 len（len = 1…max）；
② 把密文中第 0、len、2len… 个字母分成一组，第 1、len+1…
个字母分成另一组……共 len 组。若 len 是真实周期的倍数，
同一组字母使用同一种移位，组内频率分布就接近英语；
③ 每组单独调用卡方检验定出该组的移位，拼成候选密钥；
④ 各列卡方值之和是该周期的得分，得分最小的周期即答案
细节：周期的整数倍也能分对组、得分也低，但列数更多、卡方和更大，
所以直接取“卡方和最小”即可得到最短的真实周期
---------------------------------------------------------- */
void break_vigenere(const char *s, int max) {
char key[64], best[64] = "";       /* 候选密钥、目前最优密钥 */
double best_sum = 1e9;
int len, col, i, j, k;
for (len = 1; len <= max; len++) { /* 枚举所有可能的周期 */
double sum = 0.0;            /* 该周期得分：各列卡方和 */
for (col = 0; col < len; col++) {
char group[MAXLEN];    /* 第 col 组（同余位置）字母 */
int n = 0, best_shift = 0;
double min = 1e9, value;
for (i = j = 0; s[i]; i++) /* j 记录已取到的字母序号 */
if (letter_index(s[i]) >= 0 && j++ % len == col)
group[n++] = s[i];
group[n] = '\0';
for (k = 0; k < 26; k++) { /* 卡方检验定出该组移位 */
value = chi_square(group, k);
if (value < min) min = value, best_shift = k;
}
key[col] = (char)('A' + best_shift);
sum += min;
}
key[len] = '\0';
printf(" 周期%2d 密钥 %-18s 卡方和 %.2f\n", len, key, sum);
if (sum < best_sum) best_sum = sum, strcpy(best, key);
}
vigenere(s, best, 1, out);         /* 用破解出的密钥解密 */
printf("破解结果：密钥 %s\n%s\n", best, out);
}

/* 演示语料：一段普通英文（1202 个字母），用于频率分析与破解演示。
内容为自行编写的说明文字，不含人工构造的频率数据。 */
static const char SAMPLE[] =
"When students first study classical ciphers, they usually begin with "
"simple ideas: replace each letter by another one, or rearrange the "
"letters of the message. These methods are easy to compute by hand and "
"easy to explain, so they are good starting points for understanding how "
"secret writing works. A careful experiment records the message, the key, "
"the ciphertext and the recovered text. If the recovered text equals the "
"original message, the round trip is consistent, but consistency alone "
"does not prove that the algorithm is correct, because encryption and "
"decryption may share the same mistake. Known examples computed by hand "
"are therefore important as well. Language does not use its letters "
"evenly. Some letters appear far more often than others, and short words "
"such as the and and create familiar patterns. A single substitution "
"keeps those patterns, so an analyst can count letters in a secret "
"message and compare the result with an ordinary English distribution. "
"The comparison gives evidence for a possible key, and the evidence is "
"stronger when the message is long. If the key changes from position to "
"position, the whole message no longer behaves like one simple "
"substitution. Positions separated by the length of the key still share "
"the same shift, so the message can be divided into groups and each group "
"studied separately. Several possible lengths must be examined, because a "
"multiple of the true period can produce convincing statistics as well.";

/* ----------------------------------------------------------
主函数：按参数运行对应演示，每个演示都含“加密 -> 解密还原”往返
----------------------------------------------------------
参数：argv[1] 取 letters / ascii / caesar / column /
vig / crack；省略或写 all 时运行全部演示
---------------------------------------------------------- */
int main(int argc, char **argv) {
const char *mode = argc > 1 ? argv[1] : "all";
const char *p;                     /* 演示用的明文 */
if (!strcmp(mode, "letters") || !strcmp(mode, "all")) {
p = "LabExampleX";             /* 测试用例：姓名拼音 */
caesar(p, 3, 0, 0, out);       /* 加密：k = 3 */
caesar(out, 3, 0, 1, buf);     /* 解密：还原 */
printf("[1] 字母凯撒 k=3：%s -> %s -> %s\n", p, out, buf);
caesar("Az-Zz 09!", 3, 0, 0, out);   /* 字母表首尾回绕 */
printf("    边界用例：Az-Zz 09! -> %s\n", out);
}
if (!strcmp(mode, "ascii") || !strcmp(mode, "all")) {
p = "20260000001";             /* 测试用例：学号 */
caesar(p, 7, 1, 0, out);     /* 可打印字符表，k = 7 */
caesar(out, 7, 1, 1, buf);
printf("[2] 可打印凯撒 k=7：%s -> %s -> %s\n", p, out, buf);
}
if (!strcmp(mode, "caesar") || !strcmp(mode, "all")) {
caesar(SAMPLE, 11, 0, 0, buf); /* 先用 k=11 生成密文 */
printf("[3] 凯撒破解（密文用 k=11 加密）\n");
break_caesar(buf);             /* 再交给破解函数 */
}
if (!strcmp(mode, "column") || !strcmp(mode, "all")) {
p = "WEAREDISCOVEREDFLEEATONCE";         /* 教科书例子 */
columnar(p, "ZEBRAS", 0, out);
columnar(out, "ZEBRAS", 1, buf);
printf("[4] 列置换 ZEBRAS：%s -> %s\n", out, buf);
columnar("HELLO WORLD", "BALLOON", 0, out);   /* 重复字母密钥 */
columnar(out, "BALLOON", 1, buf);
printf("    重复字母 BALLOON：[%s] -> [%s]\n", out, buf);
}
if (!strcmp(mode, "vig") || !strcmp(mode, "all")) {
p = "ATTACKATDAWN";            /* 教科书例子 */
vigenere(p, "LEMON", 0, out);
vigenere(out, "LEMON", 1, buf);
printf("[5] 维吉尼亚 LEMON：%s -> %s -> %s\n", p, out, buf);
vigenere("Lab Demo, 2026!", "KEY", 0, out);  /* 含标点 */
printf("    混合文本：%s\n", out);
}
if (!strcmp(mode, "crack") || !strcmp(mode, "all")) {
vigenere(SAMPLE, "LEMON", 0, buf);   /* 用 LEMON 生成密文 */
printf("[6] 维吉尼亚破解（选做，密文用 LEMON 加密）\n");
break_vigenere(buf, 16);             /* 再尝试破解 */
}
return 0;
}
