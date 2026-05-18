import re
from pathlib import Path

asm = Path("/home/sandy/code/Safedisc2Cleaner/src/data/shellcode.asm").read_text()

cur_off = 0
labels = {}
bytes_out = bytearray()

def parse_db(line: str):
    out = bytearray()
    m = re.match(r'\s*db\s+(.*)$', line)
    if not m:
        return out
    rest = m.group(1)
    # strip trailing comment
    if ';' in rest:
        rest = rest.split(';', 1)[0]
    i = 0
    while i < len(rest):
        c = rest[i]
        if c in ' \t,':
            i += 1; continue
        if c == "'":
            j = i + 1
            while j < len(rest) and rest[j] != "'":
                j += 1
            out.extend(rest[i+1:j].encode('latin-1'))
            i = j + 1
        else:
            j = i
            while j < len(rest) and rest[j] not in ', \t':
                j += 1
            tok = rest[i:j]
            if tok:
                # hex (Nh) or decimal
                if tok.lower().endswith('h'):
                    val = int(tok[:-1], 16)
                else:
                    val = int(tok, 10)
                out.append(val & 0xFF)
            i = j
    return out

for ln in asm.splitlines():
    m = re.match(r'^([A-Za-z_][A-Za-z0-9_]*) +LABEL +DWORD', ln)
    if m:
        labels[m.group(1)] = len(bytes_out)
        continue
    bytes_out.extend(parse_db(ln))

print(f"total = {len(bytes_out)}")

# Emit Rust array
rust = []
rust.append("#![allow(dead_code, non_upper_case_globals)]")
rust.append("// Auto-generated from src/data/shellcode.asm")
rust.append("")
rust.append(f"pub const SHELLCODE_DATA: [u8; {len(bytes_out)}] = [")
for i in range(0, len(bytes_out), 16):
    chunk = bytes_out[i:i+16]
    line = "    " + ", ".join(f"0x{b:02X}" for b in chunk) + ","
    rust.append(line)
rust.append("];")
rust.append("")
rust.append("// Shellcode offsets")
for k, v in sorted(labels.items(), key=lambda x: x[1]):
    rust.append(f"pub const {k}_OFF: usize = {v};")

Path("/tmp/new_shellcode.rs").write_text("\n".join(rust))
print("wrote /tmp/new_shellcode.rs")
for k, v in sorted(labels.items(), key=lambda x: x[1]):
    print(f"  {k} = {v}")
