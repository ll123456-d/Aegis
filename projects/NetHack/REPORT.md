# NetHack

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-121
**Upstream report**: filed upstream (issue numbers are listed in Section 8 of the top-level README)
**Evidence type**: AddressSanitizer

---

## Finding 1: stack-buffer-overflow (WRITE) in get_plname_from_file: unchecked save-file plname-size overflows char plbuf[PL_NSIZ_PLUS]

- **Severity**: high
- **CWE**: CWE-121
- **Location**: `src/restore.c:1416 get_plname_from_file -> src/sfbase.c:268 sfi_char -> src/sfstruct.c:116 historical_sfi_char -> src/sfstruct.c:588 mread -> read()`

**Root cause.** get_plname_from_file() reads the 4-byte 'plname-size' field of a save file into pltmpsiz (src/restore.c:1414) and passes it unchecked to Sfi_char(nhfp, plbuf, "plname", pltmpsiz) (src/restore.c:1416), where plbuf is the fixed 49-byte stack array char plbuf[PL_NSIZ_PLUS]. For the historical/structlevel save format the count flows through sfi_char -> historical_sfi_char -> mread -> read(fd, plbuf, len); a negative or oversized value becomes a huge unsigned read length, so the kernel writes file-controlled bytes past plbuf. Reachable from dorecover() (restore.c:815), restgamestate() (restore.c:909) and plname_from_file() (files.c:1388); validate() never checks the plname size.

---

## Finding 2: stack-buffer-overflow (READ) in get_plname_from_file: eos() scans past plbuf[] when the save file omits the NUL terminator

- **Severity**: medium
- **CWE**: CWE-121
- **Location**: `src/restore.c:1423 get_plname_from_file -> src/hacklib.c:197 eos`

**Root cause.** When name_only is FALSE (the plname_from_file()/get_saved_info() call site, files.c:1388), get_plname_from_file() executes *eos(plbuf) = '-' at src/restore.c:1423, but plbuf only holds the pltmpsiz bytes read from the file and is not NUL-terminated when the save file supplies PL_NSIZ_PLUS (49) non-NUL bytes. eos()/strlen (src/hacklib.c:195-199) then scans past the 49-byte stack buffer, and the store after the scan would write one byte out of bounds as well.

---
