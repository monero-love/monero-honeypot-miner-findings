#!/usr/bin/env python3
import struct
import sys


def cstring(data, offset):
    end = data.index(b"\0", offset)
    return data[offset:end].decode("utf-8", "replace")


def elf_section(data, wanted):
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    shstr = shoff + shstrndx * shentsize
    strings_off = struct.unpack_from("<Q", data, shstr + 0x18)[0]
    for index in range(shnum):
        entry = shoff + index * shentsize
        name_off = struct.unpack_from("<I", data, entry)[0]
        if cstring(data, strings_off + name_off) == wanted:
            address = struct.unpack_from("<Q", data, entry + 0x10)[0]
            offset = struct.unpack_from("<Q", data, entry + 0x18)[0]
            size = struct.unpack_from("<Q", data, entry + 0x20)[0]
            return address, offset, size
    raise ValueError(f"ELF section {wanted} not found")


def main(path):
    data = open(path, "rb").read()
    header = b"\xf1\xff\xff\xff\x00\x00\x01\x08"
    base = data.index(header)
    words = struct.unpack_from("<8Q", data, base + 8)
    nfunc = words[0]
    text_start = words[2]
    funcname = base + words[3]
    pcln = base + words[7]
    if text_start == 0:
        text_start = elf_section(data, ".text")[0]
    print(f"pclntab_offset=0x{base:x} text=0x{text_start:x} functions={nfunc}")
    for index in range(nfunc):
        entry_off, func_off = struct.unpack_from("<II", data, pcln + index * 8)
        next_off = struct.unpack_from("<I", data, pcln + (index + 1) * 8)[0]
        _, name_off = struct.unpack_from("<Ii", data, pcln + func_off)
        name = cstring(data, funcname + name_off)
        print(f"0x{text_start + entry_off:x}\t0x{text_start + next_off:x}\t{name}")


if __name__ == "__main__":
    main(sys.argv[1])
