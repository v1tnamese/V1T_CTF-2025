# Writeup — V1T CTF 2025: *Fuck Da Binary*

In this challenge, we are provided with a ZIP file. The first step is to check it out.

```bash
┌──(venv)─(kali㉿kali)-[]
└─$ exiftool idontlikebinaries.zip\?token=eyJ1c2VyX2lkIjoxNTg5LCJ0ZWFtX2lkIjo4NTQsImZpbGVfaWQiOjMwfQ.aQr8SQ.8dNjLlaf725wdc31PXoLuis1QmQ 
ExifTool Version Number         : 13.25
File Name                       : idontlikebinaries.zip?token=eyJ1c2VyX2lkIjoxNTg5LCJ0ZWFtX2lkIjo4NTQsImZpbGVfaWQiOjMwfQ.aQr8SQ.8dNjLlaf725wdc31PXoLuis1QmQ
Directory                       : .
File Size                       : 519 bytes
File Modification Date/Time     : 2025:10:16 12:27:58-04:00
File Access Date/Time           : 2025:11:05 02:28:34-05:00
File Inode Change Date/Time     : 2025:11:05 02:28:31-05:00
File Permissions                : -rw-rw-r--
Comment                         : i love S*cking H*es A*s more than 255 times
File Type                       : ZIP
File Type Extension             : zip
MIME Type                       : application/zip
Zip Required Version            : 10
Zip Bit Flag                    : 0
Zip Compression                 : None
Zip Modify Date                 : 2025:10:16 09:49:44
Zip CRC                         : 0x5efab170
Zip Compressed Size             : 302
Zip Uncompressed Size           : 302
Zip File Name                   : challenge.7z
```

The file metadata contains a curious comment: **`i love S*cking H*es A*s more than 255 times`**. The capitalized letters `S`, `H`, and `A` stand out, hinting at the **SHA** hashing algorithm. The number `255` is close to `256`, strongly suggesting **SHA256**.

Extracting the ZIP file reveals another archive: `challenge.7z`. This inner archive is password-protected.

![Quack image](challenge.png)


The challenge description provides the crucial hint for finding the password:

> *I usually secure important files using password hashes derived from the software I frequently use or tools that hold personal significance to me. Let me introduce you to Unikey — it’s more than just a typing tool, it represents the creativity and ingenuity of Vietnamese developers. As an open-source input method specifically designed for the Vietnamese language, Unikey has empowered millions to communicate, work, and code efficiently in their native tongue. It stands as a symbol of how local innovation can reach global standards, embodying the pride and technical spirit of Vietnam’s software community. Go check the latest version, u gonna love it.*

The description clearly points to the following:
- using password hashes derived from the software
- The software is **Unikey**
- We need the **latest version**

Connecting this with the ZIP file comment, we deduce that the password is the **SHA256 hash of the latest Unikey installer**.

Lets download the latest `UniKeyNT.exe` and compute its hash:

```bash
┌──(venv)─(kali㉿kali)-[]
└─$ sha256sum UniKeyNT.exe 
b732b1c198e7b0ebfcb0ef2f5d99f1888b5900460c1fa36ea27d47e8386684b1  UniKeyNT.exe
```

Using this hash as the password, we successfully extract the `challenge.7z` archive.

```bash
┌──(venv)─(kali㉿kali)-[]
└─$ 7z x challenge.7z -pb732b1c198e7b0ebfcb0ef2f5d99f1888b5900460c1fa36ea27d47e8386684b1  

7-Zip 24.09 (x64) : Copyright (c) 1999-2024 Igor Pavlov : 2024-11-29
 64-bit locale=en_US.UTF-8 Threads:32 OPEN_MAX:1024, ASM

Scanning the drive for archives:
1 file, 302 bytes (1 KiB)

Extracting archive: challenge.7z
--
Path = challenge.7z
Type = 7z
Physical Size = 302
Headers Size = 190
Method = LZMA2:12 7zAES
Solid = -
Blocks = 1

Everything is Ok

Size:       1105
Compressed: 302
```

After extract it give us a text file `sus.txt`.

```bash
┌──(venv)─(kali㉿kali)-[]
└─$ cat sus.txt
==============================>>==>=====>===========>=======================>================================>>=>>=>>=>>==>>>>=>==>==>==>===>==>==>==>==>==>==>==>==>==>==>==>==>==>>===>>=>>=========================================================>===>==>===========================================================================================>=======================>====>==>==>==>==>==>==>>====>==>==>==>==>==>==>==>==>==>==>==>>=====>================================>====>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>>================================>================================>====>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>>==========================================================================>====>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>==>>==========================================================================>===>>===========================================================================>===>===>==>==>==>==>>====>==>==>==>==>>==>===>>>====================>====>==>==>==>>===>=============>====================>==============>==
```

The content of `sus.txt` resembles a sequence of two characters: `=` and `>`. While this looks similar to Brainfuck code, attempting to decode it as such yields no meaningful result.

The next logical step is to interpret this sequence as a binary string. We replace `=` with `0` and `>` with `1`.

```bash
┌──(venv)─(kali㉿kali)-[]
└─$ tr '=>' '01' < sus.txt > sus_bits.txt
```

```bash
┌──(venv)─(kali㉿kali)-[]
└─$ cat sus_bits.txt 
000000000000000000000000000000110010000010000000000010000000000000000000000010000000000000000000000000000000011011011011001111010010010010001001001001001001001001001001001001001001100011011000000000000000000000000000000000000000000000000000000000100010010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000100001001001001001001001100001001001001001001001001001001001001100000100000000000000000000000000000000100001001001001001001001001001001001001001001001001001001001001100000000000000000000000000000000100000000000000000000000000000000100001001001001001001001001001001001001001001001001001001001001100000000000000000000000000000000000000000000000000000000000000000000000000100001001001001001001001001001001001001001001001001001001001001001001100000000000000000000000000000000000000000000000000000000000000000000000000100011000000000000000000000000000000000000000000000000000000000000000000000000000100010001001001001001100001001001001001100100011100000000000000000000100001001001001100010000000000000100000000000000000000100000000000000100
```
![Quack image](ciphertext_identifier.png)


This binary string is the key. The challenge name, "I Don't Like Binaries," and the transformed data suggest this is a **BinaryFuck** program—a variant of Brainfuck that uses binary input.

We decode the binary string using a BinaryFuck interpreter.
![Quack image](decoded.png)


**Success!** The decoding process reveals the final flag.

**Flag: `V1t{this_is_way_too_easy}`**

