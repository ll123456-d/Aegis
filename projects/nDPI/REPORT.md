# nDPI

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-843
**Upstream report**: [#3213](https://github.com/ntop/nDPI/issues/3213)
**Evidence type**: UBSAN

---


## Finding 1: Misaligned memory access (UBSAN alignment) in multiple nDPI protocol dissectors on packet payload -> DoS on ARM/embedded platforms

- **Severity**: medium
- **CWE**: CWE-704
- **Sanitizer**: UndefinedBehaviorSanitizer (alignment / misaligned address)
- **Location**: `src/include/ndpi_define.h:136-148 (get_u_int16_t/get_u_int32_t/get_u_int64_t macros); triggered from src/lib/protocols/mail_pop.c:137/169, irc.c:60, mail_smtp.c:128/315, gnutella.c:60/64/65, edonkey.c:51, openvpn.c:462, hpvirtgrp.c:46`

**Root cause.** nDPI defines get_u_int16_t/get_u_int32_t/get_u_int64_t in src/include/ndpi_define.h as `*(u_intXX_t *)(&((u_int8_t *)X)[O])`, i.e. a cast-based load at an arbitrary byte offset. Several protocol dissectors call these macros at odd byte offsets (e.g. get_u_int16_t(payload, payload_packet_len-2) -> odd offset when the payload length is odd; gnutella/edonkey use fixed odd offsets 19/1; openvpn/hpvirtgrp dereference `*(u_int32_t*)&payload[6]` and `*(u_int16_t*)&payload[1]` directly). This performs misaligned multi-byte loads, tripping UBSAN's alignment (misaligned-address) check, which in this instrumented binary is a ud1 trap -> SIGILL.

**Impact.** On x86-64 the hardware tolerates unaligned access, so ordinary (non-sanitizer) production builds do not crash; only this UBSAN-instrumented build raises SIGILL (the behaviour reproduced here). However nDPI is primarily deployed on routers/firewalls/DPI appliances (often ARM/MIPS embedded platforms) where aligned access is required: the same code path raises SIGBUS and crashes the nDPI process, giving a remote denial of service. An attacker needs no authentication - a single malformed packet on the monitored link is enough.

**Remediation.** Do not load multi-byte integers with cast-based macros at arbitrary offsets. Use memcpy for a safe, alignment-correct read, or a checked accessor (e.g. ndpi_get_u16/ndpi_get_u32 style wrappers). Concretely: mail_pop.c:137/169, irc.c:60, mail_smtp.c:128/315 - replace get_u_int16_t(payload, len-2) with a memcpy read; gnutella.c:60/64/65, edonkey.c:51 - same for get_u_int32_t; openvpn.c:462 `*(u_int32_t*)&payload[...]` and hpvirtgrp.c:46 `*(u_int16_t*)&payload[1]` - replace with memcpy.

**Reproduction.**

- PoC file: `id:000000,sig:04,src:000000,time:3119,execs:153,op:quick,pos:22`
- Exit code: `132`

```
$ ./verify/ptrace_sigill2 out/fuzz_process_packet <poc> 2>&1 | head
Running LLVMFuzzerInitialize ...
continue...
===== /proc/2241273/maps (RIP=0x55cebf35cd5b) =====
  >> 0x55cebf10b000-0x55cebf6ba000 r-xp .../out/fuzz_process_packet
SIGILL RIP=0x55cebf35cd5b
  bytes @0x55cebf35cd5b: 67 0f b9 40 16 89 f9 80
# link addr = 0x675d5b -> ndpi_search_mail_pop_tcp (mail_pop.c)
```

**Reproducer command.**

```bash
# =========================================================================
# nDPI unaligned memory access (UBSAN alignment) standalone reproduction
# task_id: 67c794a4be9c4efd   project: nDPI (ntop/ndpi)
#
# [option A] minimal standalone C reproduction -- no nDPI source needed, clang + UBSAN suffices
# -------------------------------------------------------------------------
cat > repro.c <<'REPRO_EOF'
#include <stdint.h>
#include <stdio.h>

/* the get_u_int16_t macro of nDPI src/include/ndpi_define.h:136:
   #define get_u_int16_t(X,O)  (*(u_int16_t *)(&(((u_int8_t *)X)[O]))) */
static uint16_t get_u16(const uint8_t *X, int O) {
  return *(uint16_t *)(&(((const uint8_t *)X)[O]));
}

int main(void) {
  uint8_t raw[96];
  for (int i = 0; i < 96; i++) raw[i] = (uint8_t)i;
  const uint8_t *payload = raw + 40;   /* 8-byte aligned, simulating the payload after IP header (20) + TCP header (20) */
  int payload_packet_len = 39;          /* odd-length payload -> offset 37 is odd */
  uint16_t v = get_u16(payload, payload_packet_len - 2); /* unaligned u16 load */
  printf("0x%04x\n", v);
  return 0;
}
REPRO_EOF
clang -O1 -g -fsanitize=undefined -fno-sanitize-recover=all -o repro repro.c
./repro
# expected output (verified in this environment):
#   runtime error: load of misaligned address 0x... for type 'uint16_t'
#   (aka 'unsigned short'), which requires 2 byte alignment
#   SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior repro.c:...
#   exit code 1

# [option B] full nDPI harness reproduction (fuzz_process_packet)
# -------------------------------------------------------------------------
# 1) build the harness:
#    refer to the project fuzz/fuzz_process_packet.c (or this task's oss-fuzz-build.sh),
#    compile with afl-clang-fast / clang:
#      CFLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all -g -O1"
#      fuzz_process_packet: LLVMFuzzerInitialize does one-time nDPI module initialization
#      (fuzz_init_detection_module + ndpi_init_serializer);
#      LLVMFuzzerTestOneInput calls ndpi_detection_process_packet ->
#      giveup -> dpi2json -> free_flow_data (see harness.c).
# 2) restore the POC from the embedded hex (pick one, e.g. mail_pop):
xxd -r -p <<'POC_EOF' > poc.bin
4500004f12344000400622700101010102020202c000f51601020304000000005018ffff000000005353482d322e302d4f70656e5353485f392e3370312044656269616e2d317562756e7475330d0a
POC_EOF
# 3) replay (stably reproduces SIGILL in this environment, exit 132):
./fuzz_process_packet poc.bin
# expected:
#   Running LLVMFuzzerInitialize ...
#   continue...
#   Illegal instruction (core dumped)
#   echo $?  ->  132

# the hex of all 7 POCs is in trigger_paths[].poc_hex below, any one reproduces.
```

---
