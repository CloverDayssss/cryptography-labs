# Cryptography Labs in C

课程实验里的两份 C11 程序，使用合成输入和公开教学向量。

| 源码 | 内容 |
| --- | --- |
| `classical_cipher.c` | 凯撒、列置换、维吉尼亚的加解密，小型英文样本的频率分析 |
| `des_cipher.c` | DES 的子密钥、分组加解密和中间状态，ECB 与 CBC 的课堂对照 |

## 编译与检查

使用带有 C 编译器和 Make 的 Linux、macOS 或 WSL 环境。

```sh
make
make check
./classical_cipher all
./des_cipher all
```

`make check` 核对凯撒的字母边界、列置换和维吉尼亚的来回转换，以及两个 DES 已知答案。比如，`ATTACKATDAWN` 用 `LEMON` 加密得到 `LXFOPVEFRNHR`，用相同密钥解密还原。

DES 演示中的一个已知答案：

| 字段 | 十六进制 |
| --- | --- |
| 密钥 | `133457799BBCDFF1` |
| 明文 | `0123456789ABCDEF` |
| 密文 | `85E813540F0AB405` |

这两份程序能单独运行。实验里的合成姓名和编号仅供显示流程。[课程实验记录](https://cloverdayssss.top/?p=600)
