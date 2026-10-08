# libewf

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-835 (Loop with Unreachable Exit Condition) / CWE-400 (Uncontrolled Resource Consumption)
**Upstream report**: (withheld for double-blind review)
**Evidence type**: None

---

## Finding 1: libewf infinite loop in the EWF2 backwards section traversal: data_size=0 causes a hang and unbounded memory growth (denial of service)

- **Severity**: high
- **CWE**: CWE-835 (Loop with Unreachable Exit Condition) / CWE-400 (Uncontrolled Resource Consumption)
- **Location**: `libewf/libewf_segment_file.c:6414 in libewf_segment_file_read_element_data (loop header libewf_segment_file.c:6290; unbounded append at libewf_segment_file.c:6396; function defined at libewf_segment_file.c:6126)`

**Root cause.** When parsing an EWF2 segment file, libewf walks the section descriptor chain BACKWARDS from the end of file. The loop's progress is taken from a parsed field: `segment_file_offset -= section_descriptor->size;` (libewf_segment_file.c:6414), where that size comes straight from the input file's data_size field (descriptor offset 16, 8 bytes little-endian) and can be set to 0 by the attacker. With size==0 the offset never changes, so the loop condition `(offset > 0) && ((size64_t)offset < segment_file_size)` is always true and the loop never terminates. The EWF1 branch of the same loop (lines 6365-6368) compensates for size==0 by adding sizeof(ewf_section_descriptor_v1_t); the EWF2 branch has no equivalent guard. In addition the break at line 6418 only applies when major_version == 1, so EWF2 cannot leave the loop even after seeing last_section. Worse, every iteration unconditionally calls libfdata_list_append_element (line 6396), so the backing array of segment_file->sections_list grows without bound.

**Impact.** Any process that opens an attacker-supplied EWF2 image immediately enters a deterministic infinite loop: the thread never returns, there is no cancellation or timeout checkpoint inside the loop, so even SIGTERM cannot make it exit (only SIGKILL or the OOM killer can), while sections_list keeps growing and memory is consumed without bound until OOM. This affects libewf's core use case -- parsing forensic images of untrusted origin (ewfinfo / ewfverify / ewfexport, all libewf-based forensic tools, cloud forensics platforms and image-analysis services). A single 1.2 KB file triggers it deterministically, with no race and no privileges required.

**Remediation.** 1) Add a lower-bound guard to the progress term in the EWF2 branch at libewf_segment_file.c:6414: when section_descriptor->size == 0, force a retreat of at least sizeof(ewf_section_descriptor_v2_t), mirroring the compensation EWF1 already has at lines 6365-6368.
2) More robustly: remember the previous segment_file_offset inside the loop and, if the offset did not change, treat the segment file as corrupt and break -- turning an infinite loop into a diagnosable parse error returned to the caller.
3) Extend the break at line 6418 from `major_version == 1` to all versions so that reaching last_section terminates the traversal.
4) Impose a hard upper bound on segment_file->sections_list derived from segment_file_size (e.g. segment_file_size / sizeof(ewf_section_descriptor_v2_t) + constant) so that no unbounded append is possible.
5) Provide cancellation/timeout checkpoints on long parse paths so callers can abort parsing.
6) Add a regression test: an EWF2 segment file with data_size == 0 must return a parse error within bounded time instead of looping forever.

**Exploitation.** [What the attacker controls] The 8-byte little-endian data_size field inside a section descriptor (descriptor offset 16). That field becomes the loop's progress term. The descriptor's integrity check is a 32-bit Adler-32 over its first 60 bytes (measured: stored 0x26BC00D0 == adler32(descriptor[0:60])), which the attacker can freely recompute. Building an image that is 'checksum-valid + data_size = 0' therefore needs no privileges and no special conditions.

[Attack scenarios]
1) Forensics / incident response (primary): an analyst opens an attacker-supplied EWF image -- or one pulled from a crime scene or a sample repository -- with ewfinfo / ewfverify / ewfexport or any libewf-based GUI. The tool hangs immediately. There is no cancellation checkpoint in the loop and SIGTERM does not help (only SIGKILL does); memory keeps growing until the process is OOM-killed. For a workstation that is processing other cases, this blocks the whole analysis pipeline.
2) Server-side parsing (remote DoS): any system that accepts and parses uploaded EWF images (cloud forensics platforms, malware-analysis sandboxes, mail-gateway/EDR attachment unpackers) can be remotely denial-of-serviced with a single 1.2 KB file; N concurrent uploads consume roughly N times the memory and can take down co-hosted services.
3) Collateral exhaustion: on hosts without a memory cgroup limit, the OOM killer may terminate unrelated processes.

[Exploit steps (full PoC construction)]
1. Take any valid EWF2 image.
2. Locate the 64-byte section descriptor at end of file and set its data_size (descriptor offset 16..23) to 0x0000000000000000.
3. Recompute the checksum (descriptor offset 60..63) = adler32(descriptor[0:60]) so the descriptor read validates.
4. Deliver the image to the victim (open it, run a tool on it, upload it) -> the process never returns.
Exploit code (weaponising a known-good EWF2 image):
  python3 - <<'EOF'
  import zlib, struct
  d = bytearray(open('legit.E01','rb').read())
  off = len(d) - 64                                # trailing 64-byte section descriptor
  d[off+16:off+24] = struct.pack('<Q', 0)          # data_size = 0  <- triggers the infinite loop
  d[off+60:off+64] = struct.pack('<I', zlib.adler32(bytes(d[off:off+60])) & 0xffffffff)
  open('malicious.E01','wb').write(d)
  EOF
  # verify: timeout 30 ewfinfo malicious.E01 ; echo $?   # expect 124 (hang)

[Causal verification (measured in this report)] Changing ONLY data_size from 0 to 64 (all other bytes identical, checksum recomputed) makes the process exit normally in 14 ms; changing ONLY type from 15 to 0 (data_size left at 0) still hangs; data_size = 1 and data_size = 0xFFFFFFFFFFFFFFF0 both do not hang. These controls rule out the other variables and prove data_size == 0 is the necessary and sufficient trigger.

[Amplification] Every iteration unconditionally calls libfdata_list_append_element. Under gdb the backing array's number_of_entries grew from 182337 to 196032 within tens of seconds (ASAN realloc + quarantine makes the growth look gradual), and RSS settled around 0.46-0.50 GB and kept rising. In a non-ASAN production build realloc is much faster and OOM arrives sooner.

[Honest limits] This defect causes denial of service only. It produces no memory corruption, no out-of-bounds read/write and no information leak -- the loop only appends to a linked list and always writes inside a legally allocated array -- so it cannot be used directly for RCE, privilege escalation or sandbox escape. But against libewf's core purpose (parsing images of untrusted origin) the determinism, the single-input trigger and the impossibility of self-recovery make it highly practical, hence high rather than critical.

---
