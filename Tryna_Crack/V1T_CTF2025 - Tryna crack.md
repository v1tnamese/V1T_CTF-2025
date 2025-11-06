# Writeup — V1T CTF: *Tryna crack?*

## Step 1 — Inspect the ZIP and choose an attack method

1. List archive content:

```bash
┌──(kali㉿kali)-[]
└─$ zipinfo challenge.zip
Archive:  challenge.zip
Zip file size: 19934 bytes, number of entries: 1
-rw-rw-rw-  3.0 unx    19718 BX stor 25-Oct-16 09:16 quackquackquack.png
1 file, 19718 bytes uncompressed, 19718 bytes compressed:  0.0%
```
Explanation:

* `BX stor` → the entry is **stored** (no compression). That implies two important things:

  * If the archive uses ZipCrypto, the ciphertext corresponds byte-for-byte to the plaintext (since there is no compression). This makes **known-plaintext attacks** practical.
  * We can use fixed PNG structures (header + chunk names) as partial known plaintext to recover the key/keystream.

---

## Step 2 — Known-plaintext attack (concept & example)

### Concept

PNG files have a fixed header (`89 50 4E 47 0D 0A 1A 0A`) and well-known chunk names (`IHDR`, `IDAT`, `IEND`). Because the ZIP entry is stored, an attacker can feed a few bytes of known PNG plaintext to a ZipCrypto attack tool (e.g., `bkcrack` or `pkcrack`) to recover the keys and decrypt the entry.

1. Prepare a small plaintext file containing the PNG header + the beginning of IHDR:

```bash
┌──(kali㉿kali)-[]
└─$  /bkcrack -C challenge.zip -c quackquackquack.png -p png.bin -d decrypted.png
bkcrack 1.7.1 - 2024-12-21
[05:25:47] Z reduction using 9 bytes of known plaintext
100.0 % (9 / 9)
[05:25:47] Attack on 783459 Z values at index 6
Keys: 4672d551 bcb3adcb c76d52c5
44.5 % (348404 / 783459)
Found a solution. Stopping.
You may resume the attack with the option: --continue-attack 348404
[05:46:38] Keys
4672d551 bcb3adcb c76d52c5
[05:46:38] Writing deciphered data decrypted.zip
Wrote deciphered data (not compressed).

┌──(kali㉿kali)-[]
└─$ ls
challenge.zip  decrypted.png  png.bin
```

After success you will have `decrypted.png` in your directory.

---

## Step 3 — Inspect the decrypted image

![Quack image](quackquackquack.png)

```bash
┌──(kali㉿kali)-[]
└─$ exiftool decrypted.zip 
ExifTool Version Number         : 13.25
File Name                       : decrypted.zip
Directory                       : .
File Size                       : 20 kB
File Modification Date/Time     : 2025:11:03 05:46:38-05:00
File Access Date/Time           : 2025:11:03 05:56:41-05:00
File Inode Change Date/Time     : 2025:11:03 05:46:38-05:00
File Permissions                : -rw-rw-r--
File Type                       : PNG
File Type Extension             : png
MIME Type                       : image/png
Image Width                     : 806
Image Height                    : 184
Bit Depth                       : 8
Color Type                      : RGB with Alpha
Compression                     : Deflate/Inflate
Filter                          : Adaptive
Interlace                       : Noninterlaced
Exif Byte Order                 : Little-endian (Intel, II)
User Comment                    : password for zip file =)))) D4mn_br0_H0n3y_p07_7yp3_5h1d
SRGB Rendering                  : Perceptual
Gamma                           : 2.2
Pixels Per Unit X               : 3779
Pixels Per Unit Y               : 3779
Pixel Units                     : meters
Image Size                      : 806x184
Megapixels                      : 0.148
```

```
User Comment                    : password for zip file =)))) D4mn_br0_H0n3y_p07_7yp3_5h1d
```

That string is a **bait** — not the real flag. It’s intended to mislead you into thinking the password is the final flag.

---

## Step 4 — Analyze the PNG file (hex) to “extend” the image

Goal: modify the chunk parameters in the PNG (or IEND) to **make the image viewer read additional existing data in the file** (or allow hidden bytes to be decoded/displayed). General procedure:

1. View the hex / locate important chunks:

```bash
xxd quackquackquack.png | head 
00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
00000010: 0000 0326 0000 00b8 0806 0000 00bc a986  ...&............
00000020: ec00 0000 a465 5849 6649 492a 0008 0000  .....eXIfII*....
00000030: 0001 0069 8704 0001 0000 001a 0000 0000  ...i............
00000040: 0000 0001 0086 9207 0078 0000 002c 0000  .........x...,..
00000050: 0000 0000 0055 4e49 434f 4445 0070 0061  .....UNICODE.p.a
00000060: 0073 0073 0077 006f 0072 0064 0020 0066  .s.s.w.o.r.d. .f
00000070: 006f 0072 0020 007a 0069 0070 0020 0066  .o.r. .z.i.p. .f
00000080: 0069 006c 0065 0020 003d 0029 0029 0029  .i.l.e. .=.).).)
00000090: 0029 0020 0044 0034 006d 006e 005f 0062  .). .D.4.m.n._.b
```

Read the documentation about the PNG header signature:
[https://asecuritysite.com/forensics/png?file=%2Flog%2Fbasn0g01.png](https://asecuritysite.com/forensics/png?file=%2Flog%2Fbasn0g01.png)

From there, we can identify the position of the bytes containing the image height.
For a PNG file: after the PNG signature, skip 4 bytes of IHDR and 2 bytes of width to locate 2 bytes of height.

Change the height value to increase the visible area of the image:

before: `00000010: 0000 0326 0000 00b8`
after:  `00000010: 0000 0326 0000 032b`


## Step 5 — Result: revealing the real flag (SHA512)

![Quack image](quackquackquack_fixed.png)

After extending the image, we get a complete sentence visible in the picture, but there’s also a Morse code sequence at the bottom:

`... .... .- ..... .---- ..---`

![Quack image](morse_dcode.png)

Decode it and we have the full message:
**"just kidding the real flag is the password in SHA512"**

This means we need to take the ZIP password obtained earlier and convert it to SHA512:

```bash
┌──(kali㉿kali)-[]
└─$ echo -n "D4mn_br0_H0n3y_p07_7yp3_5h1d" | sha512sum
7083748baa3a42dc0a93811e4f5150e7ae1a050a0929f8c304f707c8c44fc95d86c476d11c9e56709edc30eba5f2d82396f426d93870b56b1a9573eaac8d0373
```


Flag: V1t{7083748baa3a42dc0a93811e4f5150e7ae1a050a0929f8c304f707c8c44fc95d86c476d11c9e56709edc30eba5f2d82396f426d93870b56b1a9573eaac8d0373}



