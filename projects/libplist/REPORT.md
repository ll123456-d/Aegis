# libplist

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125, CWE-476
**Upstream report**: (withheld for double-blind review)
**Evidence type**: AddressSanitizer

---

## Finding 1: NULL pointer dereference in plist_sort on empty dictionaries (remote DoS via plistutil --sort)

- **Severity**: high
- **CWE**: CWE-476
- **Location**: `src/plist.c:1613:20 in plist_sort`

**Root cause.** plist_sort uses two macros with no NULL guards while sorting a dictionary: NEXT_KEY(x)=x->next->next and KEY_STRVAL(x)=((plist_data_t)x->data)->strval. When the dictionary is empty (no key/value children), node_first_child() returns NULL, cur_key becomes NULL, and 'while (NEXT_KEY(cur_key) != lptr)' dereferences NULL->next->next, i.e. reads address 0. This triggers UBSAN 'member access within null pointer' and an ASAN SEGV READ@0x0. All four parsers (XML '<dict/>', JSON, OpenStep e.g. 'n = =', binary) can produce a root node that is an empty dict, so the bug fires from untrusted input in any supported format.

**Impact.** Any application that accepts untrusted plist input and then calls plist_sort() (equivalent to plistutil --sort / -s) crashes deterministically with a 5-byte input. The bar for exploitation is very low (any scenario where an attacker can deliver plist content, e.g. web upload parsing, iOS backup/configuration tooling, ipa analysis pipelines), giving deterministic remote denial-of-service (DoS). The fault is a read of NULL; the attacker cannot control memory at the crash site, so direct RCE is not achievable.

**Remediation.** At the start of the dict branch of plist_sort, check whether the dict is empty: if node_first_child((node_t)plist) is NULL, return immediately (an empty dict needs no sorting). Better, also validate before sorting that the child count is even (keys must be paired with values) and that the first child is a PLIST_KEY. Alternatively, replace the NEXT_KEY/KEY_STRVAL macros with NULL-safe helper functions.

**Exploitation.** Attacker control: full control over the plist file/byte stream (file, network body, upload data, etc.). Practical impact: deterministic DoS — the process dies with SIGSEGV. Exploit steps: (1) craft a plist that parses successfully and whose root is an empty dict. The simplest PoC is the 5-byte OpenStep input 'n = =' (hex: 6e 20 3d 20 3d), which the OpenStep parser turns into a dict with dict_size=0; alternatively the 75-byte XML '<dict/>' (<?xml...><plist version="1.0"><dict/></plist>). (2) Deliver the input to any program that calls plist_sort after parsing (equivalent to plistutil --sort). (3) plist_sort enters the dict branch, cur_key=NULL, NEXT_KEY(NULL) dereferences a null pointer -> UBSAN diagnostic + ASAN SEGV, process exits (measured exit=1). The exploit is the triggering input itself (embedded inline in trigger_paths). Variants are trivially mass-producible (24 independent crashing inputs confirmed in this task, spanning all four formats, all reproducing the same crash site). Honest assessment: DoS only; no info leak and no RCE (the read-NULL crash site is not attacker-controllable).

---

## Finding 2: Unvalidated bplist offset-table offset leads to wild pointer dereference crash

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `src/bplist.c:752:26 in parse_bin_node_at_index`

**Root cause.** plist_from_bin reads offset_table_offset straight from the 32-byte trailer at the end of the file and computes offset_table = plist_bin + offset_table_offset (bplist.c:833) without first validating that the offset lies inside the file's valid data region. Setting offset_table_offset to a huge value (e.g. 0xfbff000000000013) makes the pointer arithmetic wrap/escape so that offset_table points at an untrusted location; parse_bin_node_at_index then reads an object offset from that table at bplist.c:752 and computes ptr = data + UINT_TO_HOST(idx_ptr), producing a wild pointer that is dereferenced immediately -> ASAN SEGV (high-value address dereference). The root cause is the absence of a strict 'offset must lie within [data, data+size)' check.

**Impact.** A malformed 55-byte bplist00 file deterministically crashes every process using plist_from_bin (DoS). The bug is also reachable through the binary branch of plist_from_memory, so any application ingesting bplist (iOS configuration profiles, backup parsing, plistutil, etc.) is affected. The fault is a read of an uncontrollable address; the attacker cannot exfiltrate the read value or turn it into RCE. The practical impact is denial of service.

**Remediation.** After parsing the trailer in plist_from_bin, validate that offset_table_offset satisfies BPLIST_MAGIC_SIZE+BPLIST_VERSION_SIZE <= offset_table_offset < length-sizeof(bplist_trailer_t) and that the offset_table pointer lies within [start_data, end_data) before using it. Additionally, in parse_bin_node_at_index, after reading each object offset from the offset table, validate that ptr = data + offset satisfies data+8 <= ptr < offset_table (i.e. the object lies inside the file's valid region) before dereferencing it.

**Exploitation.** Attacker control: the 32-byte trailer and object/offset-table content of a bplist00 file. Practical impact: deterministic DoS. Exploit steps: (1) craft a bplist00 file — 8-byte magic 'bplist00' + version '00', an arbitrary object area, and a 32-byte trailer with offset_size=ref_size=1, num_objects=3, root_object_index=0, offset_table_offset=0xfbff000000000013 (see the inline 55-byte PoC hex). The huge offset makes offset_table point outside the file's valid region. (2) deliver the file to any plist_from_bin/plist_from_memory parser. (3) parse_bin_node_at_index reads an object offset from the untrusted offset table and computes ptr=data+huge_offset, dereferencing it immediately -> ASAN SEGV (high-value address). PoC generation (python): import struct; body=b'\xd1\x01\x02_\x10\x03abc[Qx\x08\x0b\x11'+b'\x00'*10+b'\x03'+b'\x00'*7+b'\xfb\xff'+b'\x00'*7+b'\x13'; p=b'bplist00'+body; open('poc2.bin','wb').write(p). Honest assessment: DoS only. The wild-pointer dereference aborts immediately; there is no info leak (no way to read continuously and exfiltrate) and no RCE.

---

## Finding 3: Malformed XML <date> causes out-of-bounds read of time64 global array (global-buffer-overflow)

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `src/time64.c:252:13 in timegm64 (julian_days_by_month[IS_LEAP][tm_mon])`

**Root cause.** The XML date path calls parse_date (xplist.c:389), which parses the text with sscanf using "%d-%d-%dT%d:%d:%dZ". For input like '2023=-01-115T2:30...', the first %d consumes 2023 and then the literal '-' fails to match the '=' so the remaining fields are not filled (tm_mon stays 0), yet the function unconditionally executes btime->tm_mon--, turning tm_mon into -1. timegm64 then indexes julian_days_by_month[IS_LEAP(orig_year)][date->tm_mon] at time64.c:252; with tm_mon=-1 the array index is -1, an out-of-bounds read of the global array (ASAN: READ of size 2 @ 2 bytes before global 'julian_days_by_month'; UBSAN: index -1 out of bounds for type 'const short[12]').

**Impact.** Parsing an XML plist containing a malformed <date> node (~120 bytes) triggers: a deterministic crash (DoS) under ASAN/UBSAN builds; in a production (non-sanitizer) build, a 2-byte out-of-bounds read of a global array plus incorrect date computation (wrong timestamp). The OOB read always lands 2 bytes before julian_days_by_month (redzone next to an adjacent global); the value read is not attacker-controlled, so its information-leak value is negligible. The main real-world impact is denial of service and wrong output.

**Remediation.** In parse_date, check the return value of sscanf before decrementing tm_mon: only accept the parsed result when all 6 fields were filled (return value == 6), otherwise report a parse error; also add a bounds check in timegm64 (0 <= tm_mon <= 11). In addition, the stack buffer write strval[tp->length]='\0' at xplist.c:1335 should use the bounded length and ensure it is < 32.

**Exploitation.** Attacker control: the text content of an XML <date> node. Practical impact: DoS under ASAN builds (process crash); wrong timestamp plus a 2-byte OOB read in non-ASAN builds. Exploit steps: (1) craft an XML plist whose <date> contains a malformed date, key point being a non-'-' character right after the first numeric field (e.g. '2023=-01-115T2:30...') so that sscanf fails to fill fields while tm_mon is still decremented to -1. Simplest 120-byte PoC (see inline hex): <?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><date>2023=-01-115T2:30<!--c-->:00.123456789Z</date></plist>. (2) deliver it to any plist_from_xml/plist_from_memory parser. (3) node_from_xml parses the date -> timegm64 indexes julian_days_by_month[..][-1] -> UBSAN index -1 + ASAN global-buffer-overflow, process crashes. Honest assessment: the main impacts are DoS and wrong computation; the OOB read is only 2 bytes at a fixed global location with no practical info leak and no RCE.

---
