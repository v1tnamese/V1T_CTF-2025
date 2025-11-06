# Writeup — V1T CTF 2025: *Thirsty Sick 🥵💦*

First, when receiving the challenge ZIP file 360degree.zip and extracting it, we get a comment as follows:
```bash
┌──(kali㉿kali)-[]
└─$ unzip 360degree.zip
Archive:  360degree.zip
i am very Thirsty and feeling Sick
  inflating: capture.pcap   
```
The comment "i am very Thirsty and feeling Sick" reminded me of the challenge title. And "Thirsty Sick" sounds similar to "Thirty Six" (36). I thought this was a hint for this challenge.


After receiving the `capture.pcap` file, opening and examining it, I saw many packets with the same length.

![Quack image](samelengthpacket.png)
![Quack image](1.png)
![Quack image](2.png)
![Quack image](3.png)

Upon checking the content of these packets, I found a string of 360 characters, and other packets were the same.

![Quack image](zip_header.png)

Looking at the string in the first packet, I immediately guessed it was the header of a ZIP file. So, I tried to extract all these strings into a text file.

```python
from scapy.all import *
import re

PCAP_FILE = "capture.pcap"
OUTPUT_FILE = "hex_strings.txt"
HEX_PATTERN = re.compile(r'Content-Length:\s*360\s*([0-9a-fA-F]{360})', re.DOTALL)
hex_strings = []
packets = rdpcap(PCAP_FILE)
for pkt in packets:
    if pkt.haslayer(TCP) and pkt.haslayer(Raw):
        payload = pkt[Raw].load
        if len(payload) == 476:
            try:
                data = payload.decode('utf-8', errors='ignore')
            except:
                continue
            match = HEX_PATTERN.search(data)
            if match:
                hex_str = match.group(1)
                hex_strings.append(hex_str)
                print(f"found: {hex_str[:64]}...")

with open(OUTPUT_FILE, 'w') as f:
    for h in hex_strings:
        f.write(h)

print(f"\nDone {len(hex_strings)} ")
print(f"Saved: {OUTPUT_FILE}")
```
```bash
┌──(kali㉿kali)-[]
└─$ python3 extract.py
found: 504b03041400000008008d54505bfa42b32b633a00007a49000005001c006d69...
found: 24130018b84f1ca7bd6c1ca47048fbf55feffccf93c153ffbe2a50dcc3bb447b...
found: ca54859d6d2602eb4f221d986560b935e939890e00f0f947ca543300948e33d3...
found: a10b9f087a0e7df8d073e8c2a7859e431f3ef41cbaf099a1e7d0870f3d872e7c...
found: 37ace8e1330f25fe9bfc6cb1a75f81cb0894e1712efde981f6cc7a2f43cf71cc...
found: 5071ddfe168a9e93da7cb0069d3236d63647e3ee50c9dd65487a0e78621f1f42...
(...)
```
After extracting to a text file, I converted the hex string into a ZIP file and extracted it, resulting in the `mixed` file.

```bash
┌──(kali㉿kali)-[]
└─$ unzip file.zip
Archive:  file.zip
  inflating: mixed
```

After checking the `mixed` file, I could see the header of a PNG file. Furthermore, upon checking the PNG tail, it was not located at the end of the file. This indicated that this file was a PNG that had been mixed with another file according to some rule.

Let's check the total number of hex characters in the entire `mixed` file: we have 37620 characters. I noticed it was divisible by 36, so possibly the entire file was mixed in blocks, with each block containing 36 characters.

I tried to extract them into two files using the rule above and stopped at the PNG tail 'AE426082'.

```bash
┌──(kali㉿kali)-[]
└─$ xxd -p mixed | tr -d '\n' > hex_mixed.txt
```
Export all hex of the mixed file to a text file.

```python
INPUT_FILE = "hex_mixed.txt"
PNG_OUTPUT = "png_hex.txt"
OTHER_OUTPUT = "other_hex.txt"
BLOCK_SIZE = 36
PNG_TAIL = "AE426082"

with open(INPUT_FILE, 'r') as f:
    data = f.read().strip().upper()

png_parts = []
other_parts = []
png_ended = False

for i in range(0, len(data), BLOCK_SIZE):
    block = data[i:i + BLOCK_SIZE]
    if len(block) < BLOCK_SIZE:
        other_parts.append(block)
        break
    if i % (BLOCK_SIZE * 2) == 0:  # Block 0, 2, 4,... → PNG
        if not png_ended:
            png_parts.append(block)
            png_so_far = ''.join(png_parts)
            if PNG_TAIL in png_so_far:
                tail_pos = png_so_far.find(PNG_TAIL) + len(PNG_TAIL)
                final_png = png_so_far[:tail_pos]
                png_parts = [final_png]
                png_ended = True
                print(f"PNG end at {i//BLOCK_SIZE + 1}, {tail_pos} byte")
        else:
            other_parts.append(block)
    else:  # Block 1, 3, 5,...
        other_parts.append(block)

with open(PNG_OUTPUT, 'w') as f:
    f.write(''.join(png_parts))
with open(OTHER_OUTPUT, 'w') as f:
    f.write(''.join(other_parts))

print(f"→ {PNG_OUTPUT}: {len(''.join(png_parts))} chars (PNG)")
print(f"→ {OTHER_OUTPUT}: {len(''.join(other_parts))} chars")
```

```bash
┌──(kali㉿kali)-[]
└─$ python3 extract_mixed.py
PNG end at 677, 12192 byte
→ png_hex.txt: 12192 chars (PNG)
→ other_hex.txt: 25416 chars
```

After exporting into two files, I obtained the desired PNG hex file.

 ```bash
┌──(kali㉿kali)-[]
└─$ cat png_hex.txt
89504E470D0A1A0A0000000D494844520000029F0000011A0806000000577D3CFE000000017352474200AECE1CE90000000467414D410000B18F0BFC6105000000097048597300000EC300000EC301C76FA8640000176549444154785EEDDD0B94ADF5F807F0B7C82289509242371162115D961C24B9954BB9
...
8CF009004019E113008032C227000065844F0000CA089F000094113E010028237C02005046F80400A08CF009004019E113008032C227000065844F0000CA089F000094113E010028237C02005046F80400A08CF009004019E1130000459AE6FF006A4B2B21A783C0800000000049454E44AE426082
```
I converted that string to a PNG file and saw the first half of the flag.

![Quack image](png_file.png)


Now, let's recall the challenge description:

I could see that the parts in the description described the steps I had just solved:

*I chopped it into many pieces, put it back together, extracted it, tore it down again, twisted it, and rebuilt it once more.*

- **I chopped it into many pieces**: This refers to the pcap file.
- **put it back together**: We combined them and got the ZIP file in this step.
- **extracted it**: Describes the step where we extracted the ZIP file to get the mixed file.
- **tore it down again**: This is the step we just did, which is splitting the mixed file into two different files.
- **twisted it**: This step definitely applies to the remaining hex file, meaning we had to twist (reverse) the entire hex string.

Let's try it.

```bash
┌──(kali㉿kali)-[]
└─$ cat other_hex.txt
0000000000009DFF00A82A8200A82A8200A82A8200A82A8200A82A8200A82A8200A82A8200A82A8200A82A8200A82A8200A82A8200A82A8200A82A8200A82A8200A82A8200A82A8200A82
...
414141414141414141414141414141414141414141414141D0B0D04190505090504050404030103400BDFF415141218141618171F0C0515151413111016101B0B0E011E0D00121E0D0B0B0A0B0C0C0A0C080607070A0504040505080504030304030303030202030202030003400BDFF00000600060010101000649464A401000EFF8DFF
```

```bash
┌──(kali㉿kali)-[]
└─$ rev other_hex.txt > upsidedown.txt

FFD8FFE000104A46494600010101006000600000FFDB0043000302020302020303030304030304050805050404050A070706080C0A0C0C0B0A0B0B0D0E12100D0E110E0B0B1016101113141515150C0F171816141812141514FFDB00430103040405040509050509140D0B0D141414141414141414141
...
28A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A0028A28A00FFD9
```

After revers, the header of a JPG file appeared. I tried to convert it to a JPG image file.
And we got the other half of the flag.

![Quack image](jpeg_file.jpg)

Finally, combine the two halves, and we have obtained a complete flag:

**Flag: V1t{ju57_4_fun_1_l1k3_p3nnyw0r7_b7w}**

