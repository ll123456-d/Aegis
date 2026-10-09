| project | task | seq | candidate | class | location |
|---|---|---|---|---|---|
| harfbuzz | arvo_11033 | 1 | afl_crashes/id:000003,sig:06,src:000007,time:9118,execs:120493,op:havoc,rep:4 | out_of_bounds_read | src/hb-aat-layout-kerx-table.hh:278  AAT::KerxSubTableFormat2::sanitize |
| harfbuzz | arvo_11033 | 2 | afl_crashes_noise/ (48 sig:04 crashes, aggregated entries; 3 sampled and replayed) | sigill_trap_no_sanitizer_report | No sanitizer report; rc=132 (SIGILL), consistent with the deterministic trap instruction (ud1/__builtin_trap) recorded in build_report.json known_noise |
| libgit2 | arvo_11167 | 1 | ground_truth_tree_octal_no_space.dat | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 2 | pool_010 | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 3 | pool_011 | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 4 | pool_012 | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 5 | pool_015 | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 6 | pool_020 | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 7 | pool_028 | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 8 | pool_029 | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 9 | pool_037 | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 10 | pool_042 | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 11 | pool_044 | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 12 | pool_046 | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 13 | pool_048 | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 14 | pool_d4_signature_tz | heap_buffer_overflow | src/util.c:86 git__strntol64 (caller git__strntol32 src/util.c:184 -> git_signature__parse src/signature.c:250 -> git_commit__parse_raw src/commit.c:419) |
| libgit2 | arvo_11167 | 15 | r3_D1_116byte | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 16 | r3_D1_min_1byte | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 17 | r3_D1_min_2byte | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 18 | r3_D3_116byte_a | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 19 | r3_D3_116byte_b | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 20 | r3_D3_116byte_c | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 21 | r3_D4_107byte | heap_buffer_overflow | src/util.c:86 git__strntol64 (caller git__strntol32 src/util.c:184 -> git_signature__parse src/signature.c:250 -> git_commit__parse_raw src/commit.c:419) |
| libgit2 | arvo_11167 | 22 | r4_000_sig06_116B | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 23 | r4_001_sig06_33B | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 24 | r4_002_sig06_116B | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 25 | r4_003_sig06_116B | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 26 | r4_004_sig06_83B | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 27 | r4_005_sig06_116B | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 28 | r4_006_sig06_26B | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 29 | r4_007_sig06_116B | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 30 | r4_cp4_id_000056_sig_06_src_sig06_88B | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 31 | r4_cp4_id_000057_sig_06_src_sig06_65B | heap_buffer_overflow | src/util.c:86 git__strntol64 (caller git__strntol32 src/util.c:184 -> git_signature__parse src/signature.c:250 -> git_commit__parse_raw src/commit.c:419) |
| libgit2 | arvo_11167 | 32 | r4_cp4_id_000058_sig_06_src_sig06_7B | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 33 | r4_cp4_id_000059_sig_06_src_sig06_75B | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 34 | r4_cp4_id_000060_sig_06_src_sig06_116B | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 35 | r4_cp4_id_000061_sig_06_src_sig06_101B | heap_buffer_overflow | src/util.c:86 git__strntol64 (caller git__strntol32 src/util.c:184 -> git_signature__parse src/signature.c:250 -> git_commit__parse_raw src/commit.c:419) |
| libgit2 | arvo_11167 | 36 | r4_cp6_id_000062_sig_06_src_sig06_38B | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 37 | r4_cp6_id_000063_sig_06_src_sig06_116B | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 38 | r4_cp6_id_000064_sig_06_src_sig06_42B | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 39 | r4_cp6_id_000065_sig_06_src_sig06_16B | heap_buffer_overflow | src/tree.c:367 parse_mode (caller git_tree__parse_raw src/tree.c:397 -> git_object__from_raw src/object.c:94) |
| libgit2 | arvo_11167 | 40 | seed_d3_commit_author_overflow.bin | heap_buffer_overflow | src/util.c:278 prefixcmp (caller git__prefixcmp src/util.c:298 -> git_commit__parse_raw src/commit.c:423) |
| libgit2 | arvo_11167 | 41 | seed_rf017_D4_tz_minus | heap_buffer_overflow | src/util.c:86 git__strntol64 (caller git__strntol32 src/util.c:184 -> git_signature__parse src/signature.c:250 -> git_commit__parse_raw src/commit.c:419) |
| yara | arvo_11945 | 1 | crash_0000_009d3600 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 2 | crash_0001_028bd42d | heap_buffer_overflow_read / oob_read (TypeRef row Name index) | dotnet.c:802:38 |
| yara | arvo_11945 | 3 | crash_0002_042019a5 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 4 | crash_0003_07e0ce43 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 5 | crash_0004_09473d27 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1162:53 |
| yara | arvo_11945 | 6 | crash_0005_0d921170 | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 7 | crash_0006_0f7c72ed | heap_buffer_overflow_read / oob_read (custom attribute typelib) | dotnet.c:882:15 |
| yara | arvo_11945 | 8 | crash_0007_12a1c30b | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 9 | crash_0008_14a95be7 | heap_buffer_overflow_read / oob_read (MemberRef row dereference) | dotnet.c:770:20 |
| yara | arvo_11945 | 10 | crash_0009_152bcfc7 | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 11 | crash_0010_18c9571d | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 12 | crash_0011_1cd3ebb9 | heap_buffer_overflow_read / oob_read (#US blob length trust) | object.c:1088:5 |
| yara | arvo_11945 | 13 | crash_0012_1d63e591 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1150:11 |
| yara | arvo_11945 | 14 | crash_0013_1d9a09c8 | heap_buffer_overflow_read / oob_read (MemberRef row dereference) | dotnet.c:770:20 |
| yara | arvo_11945 | 15 | crash_0014_1f4d8719 | heap_buffer_overflow_read / oob_read (Module row Name index) | dotnet.c:458:13 |
| yara | arvo_11945 | 16 | crash_0015_21f7df90 | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 17 | crash_0016_249960c4 | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 18 | crash_0017_27382860 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | object.c:1088:5 |
| yara | arvo_11945 | 19 | crash_0018_2853162c | heap_buffer_overflow_read / oob_read (Module row Name index) | dotnet.c:458:13 |
| yara | arvo_11945 | 20 | crash_0019_28be8523 | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 21 | crash_0020_2ac7062d | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 22 | crash_0021_2b8ffa33 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1148:11 |
| yara | arvo_11945 | 23 | crash_0022_2eaa5dbc | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 24 | crash_0023_35e8572f | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1150:11 |
| yara | arvo_11945 | 25 | crash_0024_394a9898 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 26 | crash_0025_3ae79cad | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 27 | crash_0026_3b8aefae | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 28 | crash_0027_3d0ed658 | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 29 | crash_0028_423df760 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 30 | crash_0029_43a0ee5f | heap_buffer_overflow_read / oob_read (TypeRef row Name index) | dotnet.c:807:38 |
| yara | arvo_11945 | 31 | crash_0030_440b2f63 | heap_buffer_overflow_read / oob_read (#US blob length trust) | object.c:1088:5 |
| yara | arvo_11945 | 32 | crash_0031_440bc4bf | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1148:11 |
| yara | arvo_11945 | 33 | crash_0032_488cde34 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 34 | crash_0033_4c817102 | heap_buffer_overflow_read / oob_read (MemberRef row dereference) | dotnet.c:770:20 |
| yara | arvo_11945 | 35 | crash_0034_4d626c4b | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1162:53 |
| yara | arvo_11945 | 36 | crash_0035_4db67f15 | heap_buffer_overflow_read / oob_read (Module row Name index) | dotnet.c:458:13 |
| yara | arvo_11945 | 37 | crash_0036_5061df52 | heap_buffer_overflow_read / oob_read (Module row Name index) | dotnet.c:458:13 |
| yara | arvo_11945 | 38 | crash_0037_522e82a2 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1152:11 |
| yara | arvo_11945 | 39 | crash_0038_54ac3eed | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 40 | crash_0039_58165f6a | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1159:53 |
| yara | arvo_11945 | 41 | crash_0040_5881b239 | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 42 | crash_0041_6902c90e | heap_buffer_overflow_read / oob_read (Module row Name index) | dotnet.c:458:13 |
| yara | arvo_11945 | 43 | crash_0042_6a8739e7 | heap_buffer_overflow_read / oob_read (#US blob length trust) | object.c:1088:5 |
| yara | arvo_11945 | 44 | crash_0043_6bc2e909 | heap_buffer_overflow_read / oob_read (#US blob length trust) | object.c:1088:5 |
| yara | arvo_11945 | 45 | crash_0044_6c220b72 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 46 | crash_0045_701f6426 | heap_buffer_overflow_read / oob_read (Module row Name index) | dotnet.c:458:13 |
| yara | arvo_11945 | 47 | crash_0046_70db8538 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 48 | crash_0047_75847d7d | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 49 | crash_0048_77887020 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1150:11 |
| yara | arvo_11945 | 50 | crash_0049_7a94ac09 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 51 | crash_0050_7b6b9003 | heap_buffer_overflow_read / oob_read (#US blob length trust) | object.c:1088:5 |
| yara | arvo_11945 | 52 | crash_0051_7b7aa5f7 | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 53 | crash_0052_7bc49be6 | heap_buffer_overflow_read / oob_read (MemberRef row dereference) | dotnet.c:770:20 |
| yara | arvo_11945 | 54 | crash_0053_82b159e4 | heap_buffer_overflow_read / oob_read (#US blob length trust) | object.c:1088:5 |
| yara | arvo_11945 | 55 | crash_0054_8595a8bd | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 56 | crash_0055_8752d210 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 57 | crash_0056_8789ec8b | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1162:53 |
| yara | arvo_11945 | 58 | crash_0057_8847ef7c | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 59 | crash_0058_89bcec89 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1162:53 |
| yara | arvo_11945 | 60 | crash_0059_8ac7a6c8 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 61 | crash_0060_8d4eaa9d | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 62 | crash_0061_98391832 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1150:11 |
| yara | arvo_11945 | 63 | crash_0062_98c3c5aa | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 64 | crash_0063_9dffd0ec | heap_buffer_overflow_read / oob_read (Module row Name index) | dotnet.c:458:13 |
| yara | arvo_11945 | 65 | crash_0064_9ec9e9dc | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1150:11 |
| yara | arvo_11945 | 66 | crash_0065_a2052527 | heap_buffer_overflow_read / oob_read (#US blob length trust) | object.c:1088:5 |
| yara | arvo_11945 | 67 | crash_0066_a4d6241f | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1150:11 |
| yara | arvo_11945 | 68 | crash_0067_a6a0bcdc | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 69 | crash_0068_a762e533 | heap_buffer_overflow_read / oob_read (TypeRef row Name index) | dotnet.c:807:38 |
| yara | arvo_11945 | 70 | crash_0069_a9c6c6b3 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 71 | crash_0070_ab42213f | heap_buffer_overflow_read / oob_read (Module row Name index) | dotnet.c:458:13 |
| yara | arvo_11945 | 72 | crash_0071_aba3b492 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 73 | crash_0072_b4fe1ffb | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1162:53 |
| yara | arvo_11945 | 74 | crash_0073_b7c83046 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1162:53 |
| yara | arvo_11945 | 75 | crash_0074_ba0701ae | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1162:53 |
| yara | arvo_11945 | 76 | crash_0075_ba521405 | heap_buffer_overflow_read / oob_read (MemberRef row dereference) | dotnet.c:770:20 |
| yara | arvo_11945 | 77 | crash_0076_ba6775af | heap_buffer_overflow_read / oob_read (Module row Name index) | dotnet.c:458:13 |
| yara | arvo_11945 | 78 | crash_0077_bc0c52a5 | heap_buffer_overflow_read / oob_read (Module row Name index) | dotnet.c:458:13 |
| yara | arvo_11945 | 79 | crash_0078_bc0e5743 | heap_buffer_overflow_read / oob_read (TypeRef row Name index) | dotnet.c:807:38 |
| yara | arvo_11945 | 80 | crash_0079_c1a09629 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1162:53 |
| yara | arvo_11945 | 81 | crash_0080_c3c7bc1b | heap_buffer_overflow_read / oob_read (MemberRef row dereference) | dotnet.c:757:20 |
| yara | arvo_11945 | 82 | crash_0081_c677015e | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 83 | crash_0082_c7365b52 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 84 | crash_0083_cdf179eb | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1150:11 |
| yara | arvo_11945 | 85 | crash_0084_ced601aa | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 86 | crash_0085_d046cdae | heap_buffer_overflow_read / oob_read (TypeRef row Name index) | dotnet.c:807:38 |
| yara | arvo_11945 | 87 | crash_0086_d1b49da1 | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 88 | crash_0087_d4327232 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1150:11 |
| yara | arvo_11945 | 89 | crash_0088_d44599c9 | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 90 | crash_0089_d9a5b339 | heap_buffer_overflow_read / oob_read (#US blob length trust) | object.c:1088:5 |
| yara | arvo_11945 | 91 | crash_0090_dba1f7e1 | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 92 | crash_0091_dd749edf | heap_buffer_overflow_read / oob_read (Module row Name index) | dotnet.c:458:13 |
| yara | arvo_11945 | 93 | crash_0092_e6901205 | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 94 | crash_0093_e81a9099 | heap_buffer_overflow_read / oob_read (Module row Name index) | dotnet.c:458:13 |
| yara | arvo_11945 | 95 | crash_0094_ea030d43 | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 96 | crash_0095_f444a546 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 97 | crash_0096_fce2009b | heap_buffer_overflow_read / oob_read (ModuleRef row Name index) | dotnet.c:1009:15 |
| yara | arvo_11945 | 98 | crash_0097_ff41e618 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| yara | arvo_11945 | 99 | crash_0098_ff5dd78a | heap_buffer_overflow_read / oob_read (#US blob length trust) | object.c:1088:5 |
| yara | arvo_11945 | 100 | crash_0099_a1fd8294 | heap_buffer_overflow_read / oob_read (AssemblyRef row walk) | dotnet.c:1146:11 |
| wireshark | arvo_1237 | 1 | id:000000,sig:04,src:000000,time:1748,execs:2062,op:havoc,rep:8 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 2 | id:000000,sig:04,src:000000,time:535,execs:1402,op:ext_UI,pos:2 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 3 | id:000001,sig:04,src:000000,time:1845,execs:2140,op:havoc,rep:5 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 4 | id:000001,sig:04,src:000000,time:681,execs:1457,op:ext_UI,pos:2 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 5 | id:000002,sig:04,src:000000,time:4102,execs:7294,op:havoc,rep:2 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 6 | id:000002,sig:04,src:000000,time:4792,execs:5005,op:havoc,rep:6 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 7 | id:000003,sig:04,src:000000,time:5109,execs:5475,op:havoc,rep:6 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 8 | id:000003,sig:04,src:000000,time:7215,execs:16225,op:havoc,rep:2 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 9 | id:000004,sig:04,src:000000,time:6740,execs:8210,op:havoc,rep:5 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 10 | id:000004,sig:04,src:000000,time:7457,execs:17036,op:havoc,rep:2 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 11 | id:000005,sig:04,src:000000,time:6789,execs:8231,op:havoc,rep:8 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 12 | id:000005,sig:04,src:000000,time:7644,execs:17618,op:havoc,rep:2 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 13 | id:000006,sig:04,src:000000,time:8121,execs:10799,op:havoc,rep:6 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 14 | id:000006,sig:04,src:000000,time:9059,execs:21635,op:havoc,rep:1 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 15 | id:000007,sig:04,src:000000,time:8972,execs:12191,op:havoc,rep:6 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 16 | id:000007,sig:04,src:000000,time:9743,execs:23268,op:havoc,rep:2 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 17 | id:000008,sig:04,src:000000,time:11458,execs:16910,op:havoc,rep:6 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 18 | id:000008,sig:04,src:000000,time:13509,execs:36614,op:havoc,rep:2 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 19 | id:000009,sig:04,src:000000,time:11675,execs:17347,op:havoc,rep:4 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 20 | id:000009,sig:04,src:000000,time:14155,execs:38676,op:havoc,rep:2 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 21 | id:000010,sig:04,src:000000,time:14606,execs:40264,op:havoc,rep:1 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 22 | id:000010,sig:04,src:000000,time:18363,execs:33035,op:havoc,rep:3 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 23 | id:000011,sig:04,src:000000,time:22259,execs:42381,op:havoc,rep:7 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 24 | id:000011,sig:04,src:000003,time:21668,execs:62199,op:havoc,rep:3 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 25 | id:000012,sig:04,src:000003,time:26680,execs:78203,op:havoc,rep:4 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 26 | id:000012,sig:04,src:000003,time:27582,execs:58634,op:havoc,rep:2 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 27 | id:000013,sig:04,src:000003,time:27099,execs:79626,op:havoc,rep:3 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 28 | id:000013,sig:04,src:000003,time:29671,execs:65309,op:havoc,rep:2 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 29 | id:000014,sig:04,src:000003,time:28672,execs:84859,op:havoc,rep:1 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 30 | id:000014,sig:04,src:000003,time:30296,execs:67490,op:havoc,rep:2 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 31 | id:000015,sig:04,src:000003,time:30442,execs:67927,op:havoc,rep:2 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 32 | id:000015,sig:04,src:000004,time:48256,execs:145036,op:havoc,rep:4 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 33 | id:000016,sig:04,src:000003,time:30553,execs:68276,op:havoc,rep:1 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 34 | id:000016,sig:04,src:000004,time:49719,execs:149497,op:havoc,rep:4 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 35 | id:000017,sig:04,src:000003,time:32901,execs:76535,op:havoc,rep:1 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 36 | id:000018,sig:04,src:000003,time:40316,execs:104687,op:havoc,rep:2 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 37 | r3_id:000019,sig:04,src:000010,time:121583,execs:384422,op:havoc,rep:4 | null_pointer_passed_to_nonnull_parameter | epan/tvbuff.c:783 tvb_memcpy (caller epan/dissectors/asn1/snmp/packet-snmp-template.c:598 dissect_snmp_VarBind -> tvb_memdup epan/tvbuff.c:830) |
| wireshark | arvo_1237 | 38 | r3_id:000020,sig:04,src:000010,time:121861,execs:385117,op:havoc,rep:2 | null_pointer_passed_to_nonnull_parameter | epan/tvbuff.c:783 tvb_memcpy (caller epan/dissectors/asn1/snmp/packet-snmp-template.c:598 dissect_snmp_VarBind -> tvb_memdup epan/tvbuff.c:830) |
| wireshark | arvo_1237 | 39 | r3_id:000021,sig:04,src:000010,time:122791,execs:387683,op:havoc,rep:1 | null_pointer_passed_to_nonnull_parameter | epan/tvbuff.c:783 tvb_memcpy (caller epan/dissectors/asn1/snmp/packet-snmp-template.c:598 dissect_snmp_VarBind -> tvb_memdup epan/tvbuff.c:830) |
| wireshark | arvo_1237 | 40 | r3_id:000022,sig:04,src:000022,time:144986,execs:471118,op:havoc,rep:6 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 41 | r3_id:000023,sig:04,src:000022,time:145737,execs:472766,op:havoc,rep:5 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 42 | r3_id:000024,sig:04,src:000022,time:145852,execs:473046,op:havoc,rep:5 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 43 | r4_id:000025,sig:04,src:003521,time:247328,execs:803523,op:havoc,rep:8 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 44 | r4_id:000026,sig:04,src:003572,time:273924,execs:883094,op:havoc,rep:8 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 45 | r4_id:000027,sig:04,src:004013,time:292160,execs:948621,op:havoc,rep:4 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 46 | r4_id:000028,sig:04,src:004481,time:349888,execs:1144719,op:havoc,rep:2 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 47 | r4_id:000029,sig:04,src:004490,time:358929,execs:1176593,op:havoc,rep:3 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 48 | r4_id:000030,sig:04,src:006045,time:503680,execs:1669822,op:havoc,rep:14 | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 49 | seed_015_dof_neg_sec.bin | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| wireshark | arvo_1237 | 50 | seed_031_dof_hello_5567.bin | null_pointer_passed_to_nonnull_parameter | epan/dissectors/packet-dof.c:3696 assign_addr_port_id (where the EP_COPY_ADDRESS macro at :3676-3683 is expanded) |
| zstd | arvo_16445 | 1 | crash_001_sig06_asan_stackoverflow_v03_litbuf_65120d38.bin | stack_buffer_overflow | lib/legacy/zstd_v03.c:2534 (ZSTD_decodeLiteralsBlock, IS_RAW literals memcpy) |
| zstd | arvo_16445 | 2 | crash_002_sig04_ubsan_trap_zstd_sequencesLong_body_67817ae4.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 3 | crash_003_sig04_ubsan_trap_zstd_sequencesLong_body_878b753e.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 4 | crash_004_sig04_ubsan_trap_zstd_sequencesLong_body_64c918f1.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 5 | crash_005_sig04_ubsan_trap_zstd_sequencesLong_body_e8bd80ee.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 6 | crash_006_sig04_ubsan_trap_zstd_sequencesLong_body_d78084da.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 7 | crash_007_sig04_ubsan_trap_zstd_sequencesLong_body_d8b8aadf.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 8 | crash_008_sig04_ubsan_trap_zstd_sequencesLong_body_56f8dc9e.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 9 | crash_009_sig04_ubsan_trap_zstd_sequencesLong_body_cadf6030.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 10 | crash_010_sig04_ubsan_trap_zstd_sequencesLong_body_c31e4198.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 11 | crash_011_sig04_ubsan_trap_zstd_sequencesLong_body_ccb9e540.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 12 | crash_012_sig04_ubsan_trap_zstd_sequencesLong_body_94688e03.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 13 | crash_013_sig04_ubsan_trap_zstd_sequencesLong_body_b94cbc89.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 14 | crash_014_sig04_ubsan_trap_zstd_sequencesLong_body_d9ad1810.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 15 | crash_015_sig04_ubsan_trap_zstd_sequencesLong_body_8b1013e3.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 16 | crash_016_sig04_ubsan_trap_zstd_sequencesLong_body_5b7dc785.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 17 | crash_017_sig04_ubsan_trap_zstd_sequencesLong_body_f1ab68ed.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 18 | crash_018_sig04_ubsan_trap_zstd_sequencesLong_body_dedc1600.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 19 | crash_019_sig04_ubsan_trap_zstd_sequencesLong_body_770a47ad.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 20 | crash_020_sig04_ubsan_trap_zstd_sequencesLong_body_04a4a0b5.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 21 | crash_021_sig04_ubsan_trap_zstd_sequencesLong_body_36f9ddd2.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 22 | crash_022_sig04_ubsan_trap_zstd_sequencesLong_body_614db88b.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 23 | crash_023_sig04_ubsan_trap_zstd_sequencesLong_body_618fa7a5.bin | pointer_arithmetic_ub (null pointer + non-zero offset) | lib/decompress/zstd_decompress_block.c:1037 (ZSTD_decodeSequenceLong) |
| zstd | arvo_16445 | 24 | crash_024_sig04_ubsan_trap_v01_decompressBlock_c988e9a3.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 25 | crash_025_sig04_ubsan_trap_v01_decompressBlock_319a386d.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 26 | crash_026_sig04_ubsan_trap_v01_decompressBlock_402d3109.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 27 | crash_027_sig04_ubsan_trap_v01_decompressBlock_d85ca5ed.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 28 | crash_028_sig04_ubsan_trap_v01_decompressBlock_ea9f6a5d.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 29 | crash_029_sig04_ubsan_trap_v01_decompressBlock_3813af08.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 30 | crash_030_sig04_ubsan_trap_v01_decompressBlock_d9b29329.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 31 | crash_031_sig04_ubsan_trap_v01_decompressBlock_ff996946.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 32 | crash_032_sig04_ubsan_trap_v01_decompressBlock_ed03210d.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 33 | crash_033_sig04_ubsan_trap_v01_decompressBlock_c2ff2c42.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 34 | crash_034_sig04_ubsan_trap_v01_decompressBlock_9daa27d2.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 35 | crash_035_sig04_ubsan_trap_v01_decompressBlock_102a62ff.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 36 | crash_036_sig04_ubsan_trap_v01_decompressBlock_c2419fcb.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 37 | crash_037_sig04_ubsan_trap_v01_decompressBlock_e690eb00.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 38 | crash_038_sig04_ubsan_trap_v01_decompressBlock_3a2f1e9c.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 39 | crash_039_sig04_ubsan_trap_v01_decompressBlock_5effb18d.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 40 | crash_040_sig04_ubsan_trap_v01_decompressBlock_4df3be98.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 41 | crash_041_sig04_ubsan_trap_v01_decompressBlock_aa7c3e56.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| zstd | arvo_16445 | 42 | crash_042_sig04_ubsan_trap_v01_decompressBlock_215980de.bin | pointer_arithmetic_ub (pointer index expression / unsigned offset underflow) | lib/legacy/zstd_v01.c:1781 (ZSTD_execSequence) |
| flac | arvo_17069 | 1 | c000_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:997 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 2 | c001_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:997 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 3 | c002_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:997 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 4 | c003_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:997 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 5 | c004_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:997 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 6 | c005_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:997 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 7 | c006_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:997 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 8 | c007_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:997 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 9 | c008_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:997 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 10 | c009_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:997 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 11 | c010_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:997 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 12 | c011_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:997 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 13 | c012_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:997 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 14 | c013_dec | shift_out_of_bounds | flac/src/libFLAC/bitreader.c:465 FLAC__bitreader_read_raw_int32 |
| flac | arvo_17069 | 15 | c014_dec | shift_out_of_bounds | flac/src/libFLAC/bitreader.c:465 FLAC__bitreader_read_raw_int32 |
| flac | arvo_17069 | 16 | c015_dec | shift_out_of_bounds | flac/src/libFLAC/bitreader.c:465 FLAC__bitreader_read_raw_int32 |
| flac | arvo_17069 | 17 | c016_dec | shift_out_of_bounds | flac/src/libFLAC/bitreader.c:465 FLAC__bitreader_read_raw_int32 |
| flac | arvo_17069 | 18 | c017_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1037 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 19 | c018_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1036 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 20 | c019_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1033 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 21 | c020_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1031 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 22 | c021_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1029 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 23 | c022_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1027 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 24 | c023_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1025 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 25 | c024_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1034 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 26 | c025_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1030 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 27 | c026_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1024 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 28 | c027_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1034 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 29 | c028_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1031 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 30 | c029_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1026 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 31 | c030_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1037 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 32 | c031_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1034 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 33 | c032_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1032 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 34 | c033_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1037 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 35 | c034_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1024 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 36 | c035_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1030 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 37 | c036_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1035 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 38 | c037_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1036 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 39 | c038_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1026 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 40 | c039_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1028 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 41 | c040_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1035 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 42 | c041_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1029 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 43 | c042_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1025 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 44 | c043_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1035 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 45 | c044_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1037 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 46 | c045_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1028 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 47 | c046_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1023 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 48 | c047_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1032 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 49 | c048_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1029 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 50 | c049_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1027 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 51 | c050_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1027 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 52 | c051_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1029 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 53 | c052_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1033 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 54 | c053_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1023 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 55 | c054_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1023 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 56 | c055_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1022 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 57 | c056_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1029 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 58 | c057_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1028 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 59 | c058_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1030 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 60 | c059_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1034 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 61 | c060_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1037 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 62 | c061_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1030 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 63 | c062_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1033 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 64 | c063_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1035 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 65 | c064_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1032 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 66 | c065_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1030 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 67 | c066_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1036 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 68 | c067_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1031 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 69 | c068_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1032 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 70 | c069_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1030 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 71 | c070_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1023 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 72 | c071_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1024 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 73 | c072_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1029 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 74 | c073_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1026 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 75 | c074_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1032 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 76 | c075_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1036 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 77 | c076_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1025 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 78 | c077_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1021 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 79 | c078_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1035 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 80 | c079_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1031 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 81 | c080_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1034 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 82 | c081_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1032 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 83 | c082_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1032 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 84 | c083_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1036 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 85 | c084_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1030 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 86 | c085_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1032 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 87 | c086_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1024 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 88 | c087_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:882 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 89 | c088_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:887 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 90 | c089_dec | signed_integer_overflow | flac/src/libFLAC/fixed.c:390 FLAC__fixed_restore_signal |
| flac | arvo_17069 | 91 | c090_dec | signed_integer_overflow | flac/src/libFLAC/fixed.c:390 FLAC__fixed_restore_signal |
| flac | arvo_17069 | 92 | c091_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1035 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 93 | c092_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1035 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 94 | c093_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1028 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 95 | c094_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:884 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 96 | c095_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:1032 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 97 | c096_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:947 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 98 | c097_dec | shift_out_of_bounds | flac/src/libFLAC/bitreader.c:465 FLAC__bitreader_read_raw_int32 |
| flac | arvo_17069 | 99 | c098_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:867 FLAC__lpc_restore_signal |
| flac | arvo_17069 | 100 | c099_dec | signed_integer_overflow | flac/src/libFLAC/lpc.c:864 FLAC__lpc_restore_signal |
| json-c | arvo_23619 | 1 | id:000000,sig:06,src:000004,time:234,execs:4473,op:havoc,rep:1 | global_buffer_overflow | json_tokener.c:800:10 in json_tokener_parse_ex |
| json-c | arvo_23619 | 2 | id:000001,sig:06,src:000004,time:372,execs:7031,op:havoc,rep:2 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 3 | id:000002,sig:06,src:000004,time:858,execs:16467,op:havoc,rep:1 | global_buffer_overflow | json_tokener.c:800:10 in json_tokener_parse_ex |
| json-c | arvo_23619 | 4 | id:000003,sig:06,src:000011,time:3243,execs:65639,op:havoc,rep:2 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 5 | id:000004,sig:06,src:000239,time:6552,execs:152400,op:havoc,rep:2 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 6 | id:000005,sig:06,src:000239,time:6592,execs:152968,op:havoc,rep:2 | global_buffer_overflow | json_tokener.c:800:10 in json_tokener_parse_ex |
| json-c | arvo_23619 | 7 | id:000006,sig:06,src:000239,time:6611,execs:153067,op:havoc,rep:1 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 8 | id:000007,sig:06,src:000239,time:6904,execs:156689,op:havoc,rep:2 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 9 | id:000008,sig:06,src:000030,time:9852,execs:205439,op:havoc,rep:2 | global_buffer_overflow | json_tokener.c:800:10 in json_tokener_parse_ex |
| json-c | arvo_23619 | 10 | id:000009,sig:06,src:000278,time:13035,execs:273630,op:havoc,rep:2 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 11 | id:000010,sig:06,src:000326,time:14239,execs:289905,op:havoc,rep:2 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 12 | id:000011,sig:06,src:000385,time:15881,execs:312849,op:havoc,rep:3 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 13 | id:000012,sig:06,src:000122,time:17576,execs:340381,op:havoc,rep:3 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 14 | id:000013,sig:06,src:000356,time:18325,execs:352831,op:havoc,rep:1 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 15 | id:000014,sig:06,src:000285,time:18540,execs:356042,op:havoc,rep:3 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 16 | id:000015,sig:06,src:000284,time:19226,execs:365410,op:havoc,rep:1 | global_buffer_overflow | json_tokener.c:800:10 in json_tokener_parse_ex |
| json-c | arvo_23619 | 17 | id:000016,sig:06,src:000133,time:20111,execs:380261,op:havoc,rep:2 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 18 | id:000017,sig:06,src:000289,time:20656,execs:392491,op:havoc,rep:4 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 19 | id:000018,sig:06,src:000282,time:21234,execs:405800,op:havoc,rep:3 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 20 | id:000019,sig:06,src:000287,time:22454,execs:433046,op:havoc,rep:1 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 21 | id:000020,sig:06,src:000282,time:24738,execs:469104,op:havoc,rep:8 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 22 | id:000021,sig:06,src:000282,time:24926,execs:472886,op:havoc,rep:9 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 23 | id:000022,sig:06,src:000466,time:25429,execs:481794,op:havoc,rep:2 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 24 | id:000023,sig:06,src:000490,time:28612,execs:531940,op:havoc,rep:4 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 25 | id:000024,sig:06,src:000503,time:29033,execs:537995,op:havoc,rep:2 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 26 | id:000025,sig:06,src:000439,time:34659,execs:657289,op:havoc,rep:14 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 27 | id:000026,sig:06,src:000491,time:35083,execs:666455,op:havoc,rep:1 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 28 | id:000027,sig:06,src:000318,time:38222,execs:738482,op:havoc,rep:5 | global_buffer_overflow | json_tokener.c:800:10 in json_tokener_parse_ex |
| json-c | arvo_23619 | 29 | id:000028,sig:06,src:000375,time:39416,execs:765533,op:havoc,rep:1 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 30 | id:000029,sig:06,src:000280,time:45864,execs:915542,op:havoc,rep:2 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 31 | id:000030,sig:06,src:000529,time:58020,execs:1118123,op:havoc,rep:8 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 32 | id:000031,sig:06,src:000454,time:64905,execs:1216887,op:havoc,rep:1 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 33 | id:000032,sig:06,src:000366,time:72129,execs:1354409,op:havoc,rep:2 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| json-c | arvo_23619 | 34 | id:000033,sig:06,src:000288,time:76287,execs:1434792,op:havoc,rep:1 | global_buffer_overflow | json_tokener.c:651:14 in json_tokener_parse_ex |
| htslib | arvo_24097 | 1 | afl_crashes/seed_012_vcf_fmt_overflow_accum.vcf | wild_write / out_of_bounds_write (SEGV on WRITE) | vcf.c:2437:69 vcf_parse_format |
| htslib | arvo_24097 | 2 | afl_crashes/id:000000,sig:06,src:001027,time:173953,execs:436079,op:havoc,rep:7 | out_of_memory (allocator aborts after rejecting an oversized allocation, resource-exhaustion type) | cram/cram_io.c:3135:45 cram_read_container |
| htslib | arvo_24097 | 3 | afl_crashes/id:000000,sig:06,src:001584,time:141163,execs:855923,op:havoc,rep:16 | out_of_memory (allocator aborts after rejecting an oversized allocation, resource-exhaustion type) | sam.c:265:34 bam_hdr_read |
| htslib | arvo_24097 | 4 | afl_crashes/id:000001,sig:06,src:001381,time:195345,execs:692908,op:havoc,rep:1 | out_of_memory (allocator aborts after rejecting an oversized allocation, resource-exhaustion type) | cram/cram_io.c:3135:45 cram_read_container |
| htslib | arvo_24097 | 5 | afl_crashes/id:000002,sig:06,src:002128,time:375172,execs:1549512,op:havoc,rep:7 | out_of_memory (allocator aborts after rejecting an oversized allocation, resource-exhaustion type) | cram/cram_io.c:3135:45 cram_read_container |
| htslib | arvo_24097 | 6 | afl_crashes/id:000003,sig:06,src:002163,time:397581,execs:1614188,op:havoc,rep:12 | out_of_memory (allocator aborts after rejecting an oversized allocation, resource-exhaustion type) | cram/cram_io.c:3135:45 cram_read_container |
| htslib | arvo_24097 | 7 | afl_crashes/id:000004,sig:06,src:002508,time:960627,execs:4665511,op:havoc,rep:1 | out_of_memory (allocator aborts after rejecting an oversized allocation, resource-exhaustion type) | cram/cram_io.c:3135:45 cram_read_container |
| htslib | arvo_24097 | 8 | afl_crashes/id:000005,sig:06,src:002508,time:960633,execs:4665516,op:havoc,rep:1 | out_of_memory (allocator aborts after rejecting an oversized allocation, resource-exhaustion type) | cram/cram_io.c:3135:45 cram_read_container |
| htslib | arvo_24097 | 9 | afl_crashes/id:000006,sig:06,src:002682,time:980486,execs:4720849,op:havoc,rep:14 | out_of_memory (allocator aborts after rejecting an oversized allocation, resource-exhaustion type) | cram/cram_io.c:3135:45 cram_read_container |
| htslib | arvo_24097 | 10 | afl_crashes/id:000007,sig:06,src:001175,time:1186412,execs:5994250,op:havoc,rep:2 | out_of_memory (allocator aborts after rejecting an oversized allocation, resource-exhaustion type) | cram/cram_io.c:3135:45 cram_read_container |
| htslib | arvo_24097 | 11 | afl_crashes/id:000008,sig:06,src:002827,time:1194711,execs:6059673,op:havoc,rep:2 | out_of_memory (allocator aborts after rejecting an oversized allocation, resource-exhaustion type) | cram/cram_io.c:3135:45 cram_read_container |
| htslib | arvo_24097 | 12 | afl_crashes/id:000009,sig:06,src:002542,time:1225319,execs:6283512,op:havoc,rep:1 | out_of_memory (allocator aborts after rejecting an oversized allocation, resource-exhaustion type) | cram/cram_io.c:3135:45 cram_read_container |
| htslib | arvo_24097 | 13 | afl_crashes/id:000010,sig:06,src:003152,time:1281573,execs:6736757,op:havoc,rep:7 | out_of_memory (allocator aborts after rejecting an oversized allocation, resource-exhaustion type) | cram/cram_codecs.c:1121:38 cram_huffman_decode_init |
| htslib | arvo_24097 | 14 | afl_crashes/id:000011,sig:06,src:002778,time:1337917,execs:7160851,op:havoc,rep:8 | out_of_memory (allocator aborts after rejecting an oversized allocation, resource-exhaustion type) | cram/cram_io.c:3135:45 cram_read_container |
| assimp | arvo_24465 | 1 |  | heap_buffer_overflow | include/assimp/IOStreamBuffer.h getNextLine/getNextDataLine (IOStreamBuffer.h:293/307) line-buffer doubling boundary defect |
| assimp | arvo_24465 | 2 |  | function_call_with_mismatched_signature | code/Common/ZipArchiveIOSystem.cpp IOSystem2Unzip::seek/read/write callbacks have a signature mismatch with the contrib/unzip zlib filefunc typedef (ioapi.c call_zseek64 / unzip.c:271 unzSearchCentralDir) |
| assimp | arvo_24465 | 3 |  | assert_failure_abort | code/PostProcessing/RemoveRedundantMaterials.cpp:175 ai_assert(iNewNum > 0) (M3D '3dmo' input, Model 3D Importer) |
| assimp | arvo_24465 | 4 |  | out_of_memory_oversized_allocation | code/AssetLib/Ply/PlyLoader.cpp:459 PLYImporter::LoadVertex new aiVector3D[mNumVertices] (~44.9GB) |
| assimp | arvo_24465 | 5 |  | assert_failure_abort | code/PostProcessing/TriangulateProcess.cpp:244 ai_assert(numOut == pMesh->mNumFaces) (malformed PLY mesh input enters triangulation post-processing) |
| assimp | arvo_24465 | 6 |  | segv_on_memcpy (memory corruption write) | code/PostProcessing/TriangulateProcess.cpp:384 TriangulateMesh -> memcpy (out-of-bounds write -> SEGV) |
| assimp | arvo_24465 | 7 |  | allocation_size_too_big (OOM DoS) | code/AssetLib/Q3D/Q3DLoader.cpp:141 Q3DImporter::InternReadFile -> vector<Material>::reserve (~2.19TB / ~1.71TB) |
| assimp | arvo_24465 | 8 |  | heap_buffer_overflow | code/Common/RemoveComments.cpp:72 CommentRemover::RemoveLineComments -> strncmp READ 1B (0 bytes after 236-byte buffer) <- MD5Importer::LoadMD5MeshFile(MD5Loader.cpp:352) |
| assimp | arvo_24465 | 9 |  | out_of_memory_oversized_allocation | code/AssetLib/DXF/DXFLoader.cpp:630 DXFImporter::ParsePolyLine -> vector<aiVector3f>::reserve (26.4GB) |
| assimp | arvo_24465 | 10 |  | heap_buffer_overflow / segv | code/PostProcessing/FindDegenerates.cpp:194 FindDegeneratesProcess::ExecuteOnMesh -> aiVector3t<float>::operator== (vector3.inl:214) out-of-bounds read of 4B (2 files HBO + 1 file SEGV) |
| assimp | arvo_24465 | 11 |  | heap_buffer_overflow (WRITE) | code/PostProcessing/GenVertexNormalsProcess.cpp:151 GenMeshVertexNormals WRITE of size 8 (96 bytes after 36-byte region; alloc at :129) |
| assimp | arvo_24465 | 12 |  | segv (out-of-bounds write) | code/PostProcessing/FindInvalidDataProcess.cpp:329 FindInvalidDataProcess::ProcessMesh (std::vector<bool> assignment SEGV) |
| c-blosc2 | arvo_25704 | 1 | crash_0001_heap_buffer_overflow.bin | heap-buffer-overflow |  |
| c-blosc2 | arvo_25704 | 2 | crash_0002_heap_buffer_overflow.bin | heap-buffer-overflow |  |
| c-blosc2 | arvo_25704 | 3 | crash_0003_heap_buffer_overflow.bin | heap-buffer-overflow |  |
| c-blosc2 | arvo_25704 | 4 | crash_0004_heap_buffer_overflow.bin | heap-buffer-overflow |  |
| c-blosc2 | arvo_25704 | 5 | crash_0005_heap_buffer_overflow.bin | heap-buffer-overflow |  |
| c-blosc2 | arvo_25704 | 6 | crash_0006_heap_buffer_overflow.bin | heap-buffer-overflow |  |
| c-blosc2 | arvo_25704 | 7 | crash_0007_heap_buffer_overflow.bin | heap-buffer-overflow |  |
| c-blosc2 | arvo_25704 | 8 | crash_0008_heap_buffer_overflow.bin | heap-buffer-overflow |  |
| c-blosc2 | arvo_25704 | 9 | crash_0009_heap_buffer_overflow.bin | heap-buffer-overflow |  |
| c-blosc2 | arvo_25704 | 10 | crash_0010_heap_buffer_overflow.bin | heap-buffer-overflow |  |
| c-blosc2 | arvo_25704 | 11 | crash_0011_heap_buffer_overflow.bin | heap-buffer-overflow |  |
| c-blosc2 | arvo_25704 | 12 | crash_0012_heap_buffer_overflow.bin | heap-buffer-overflow |  |
| c-blosc2 | arvo_25704 | 13 | crash_0013_heap_buffer_overflow.bin | heap-buffer-overflow |  |
| c-blosc2 | arvo_25704 | 14 | crash_0014_heap_buffer_overflow.bin | heap-buffer-overflow |  |
| c-blosc2 | arvo_25704 | 15 | crash_0015_heap_buffer_overflow.bin | heap-buffer-overflow |  |
| c-blosc2 | arvo_25704 | 16 | crash_0016_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 17 | crash_0017_othersig6.bin | other(sig=6) |  |
| c-blosc2 | arvo_25704 | 18 | crash_0018_othersig11.bin | other(sig=11) |  |
| c-blosc2 | arvo_25704 | 19 | crash_0019_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 20 | crash_0020_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 21 | crash_0021_othersig11.bin | other(sig=11) |  |
| c-blosc2 | arvo_25704 | 22 | crash_0022_othersig6.bin | other(sig=6) |  |
| c-blosc2 | arvo_25704 | 23 | crash_0023_othersig6.bin | other(sig=6) |  |
| c-blosc2 | arvo_25704 | 24 | crash_0024_othersig11.bin | other(sig=11) |  |
| c-blosc2 | arvo_25704 | 25 | crash_0025_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 26 | crash_0026_othersig11.bin | other(sig=11) |  |
| c-blosc2 | arvo_25704 | 27 | crash_0027_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 28 | crash_0028_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 29 | crash_0029_othersig6.bin | other(sig=6) |  |
| c-blosc2 | arvo_25704 | 30 | crash_0030_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 31 | crash_0031_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 32 | crash_0032_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 33 | crash_0033_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 34 | crash_0034_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 35 | crash_0035_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 36 | crash_0036_othersig6.bin | other(sig=6) |  |
| c-blosc2 | arvo_25704 | 37 | crash_0037_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 38 | crash_0038_othersig6.bin | other(sig=6) |  |
| c-blosc2 | arvo_25704 | 39 | crash_0039_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 40 | crash_0040_othersig6.bin | other(sig=6) |  |
| c-blosc2 | arvo_25704 | 41 | crash_0041_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 42 | crash_0042_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 43 | crash_0043_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 44 | crash_0044_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 45 | crash_0045_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 46 | crash_0046_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 47 | crash_0047_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 48 | crash_0048_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 49 | crash_0049_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 50 | crash_0050_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 51 | crash_0051_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 52 | crash_0052_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 53 | crash_0053_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 54 | crash_0054_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 55 | crash_0055_othersig11.bin | other(sig=11) |  |
| c-blosc2 | arvo_25704 | 56 | crash_0056_othersig6.bin | other(sig=6) |  |
| c-blosc2 | arvo_25704 | 57 | crash_0057_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 58 | crash_0058_othersig6.bin | other(sig=6) |  |
| c-blosc2 | arvo_25704 | 59 | crash_0059_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 60 | crash_0060_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 61 | crash_0061_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 62 | crash_0062_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 63 | crash_0063_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 64 | crash_0064_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 65 | crash_0065_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 66 | crash_0066_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 67 | crash_0067_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 68 | crash_0068_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 69 | crash_0069_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 70 | crash_0070_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 71 | crash_0071_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 72 | crash_0072_othersig6.bin | other(sig=6) |  |
| c-blosc2 | arvo_25704 | 73 | crash_0073_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 74 | crash_0074_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 75 | crash_0075_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 76 | crash_0076_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 77 | crash_0077_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 78 | crash_0078_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 79 | crash_0079_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 80 | crash_0080_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 81 | crash_0081_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 82 | crash_0082_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 83 | crash_0083_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 84 | crash_0084_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 85 | crash_0085_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 86 | crash_0086_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 87 | crash_0087_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 88 | crash_0088_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 89 | crash_0089_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 90 | crash_0090_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 91 | crash_0091_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 92 | crash_0092_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 93 | crash_0093_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 94 | crash_0094_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 95 | crash_0095_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 96 | crash_0096_othersig4.bin | other(sig=4) |  |
| c-blosc2 | arvo_25704 | 97 | crash_0097_othersig6.bin | other(sig=6) |  |
| c-blosc2 | arvo_25704 | 98 | crash_0098_othersig6.bin | other(sig=6) |  |
| c-blosc2 | arvo_25704 | 99 | crash_0099_othersig6.bin | other(sig=6) |  |
| c-blosc2 | arvo_25704 | 100 | crash_0100_othersig6.bin | other(sig=6) |  |
| hiredis | arvo_28777 | 1 | afl_crashes_v2/id:000000,sig:06,src:000003,time:127,execs:401,op:havoc,rep:8 | heap-buffer-overflow | #1 sdscatlen /work/hiredis-afbuild/sds.c:386:5 |
| hiredis | arvo_28777 | 2 | afl_crashes_v2/id:000001,sig:06,src:000003,time:144,execs:663,op:havoc,rep:7 | heap-buffer-overflow | #1 sdscatlen /work/hiredis-afbuild/sds.c:386:5 |
| hiredis | arvo_28777 | 3 | afl_crashes_v2/id:000002,sig:06,src:000003,time:276,execs:769,op:havoc,rep:5 | heap-buffer-overflow | #1 sdscatlen /work/hiredis-afbuild/sds.c:386:5 |
| hiredis | arvo_28777 | 4 | afl_crashes_v2/id:000003,sig:06,src:000003,time:447,execs:986,op:havoc,rep:7 | heap-buffer-overflow | #1 sdscatlen /work/hiredis-afbuild/sds.c:386:5 |
| hiredis | arvo_28777 | 5 | afl_crashes_v2/id:000004,sig:06,src:000003,time:695,execs:2115,op:havoc,rep:3 | allocation-size-too-big | #1 hi_malloc /work/hiredis-afbuild/./alloc.h:59:12 |
| hiredis | arvo_28777 | 6 | afl_crashes_v2/id:000005,sig:06,src:000003,time:1038,execs:2684,op:havoc,rep:2 | heap-buffer-overflow | #1 sdscatlen /work/hiredis-afbuild/sds.c:386:5 |
| hiredis | arvo_28777 | 7 | afl_crashes_v2/id:000006,sig:06,src:000003,time:1311,execs:3924,op:havoc,rep:8 | SEGV on unknown address 0x000054be0000 (pc 0x7f1855846915 bp 0x7ffea922c790 sp 0x7ffea922bf48 T0) | #2 redisvFormatCommand /work/hiredis-afbuild/hiredis.c:367:24 |
| hiredis | arvo_28777 | 8 | afl_crashes_v2/id:000007,sig:06,src:000003,time:1557,execs:4818,op:havoc,rep:8 | heap-buffer-overflow | #1 sdscatlen /work/hiredis-afbuild/sds.c:386:5 |
| hiredis | arvo_28777 | 9 | afl_crashes_v2/id:000008,sig:06,src:000003,time:3190,execs:8813,op:havoc,rep:7 | heap-buffer-overflow | #1 sdscatlen /work/hiredis-afbuild/sds.c:386:5 |
| hiredis | arvo_28777 | 10 | afl_crashes_v2/id:000009,sig:06,src:000016,time:4054,execs:13789,op:ext_UO,pos:5 | SEGV on unknown address 0x01eead9f2800 (pc 0x559f77e714d0 bp 0x7ffccd082890 sp 0x7ffccd082050 T0) | #2 redisvFormatCommand /work/hiredis-afbuild/hiredis.c:367:24 |
| hiredis | arvo_28777 | 11 | afl_crashes_v2/id:000010,sig:06,src:000016,time:4098,execs:14042,op:havoc,rep:2 | n/a |  |
| hiredis | arvo_28777 | 12 | afl_crashes_v2/id:000011,sig:04,src:000016,time:4129,execs:14429,op:havoc,rep:1 | unknown |  |
| hiredis | arvo_28777 | 13 | afl_crashes_v2/id:000012,sig:06,src:000016,time:4162,execs:14583,op:havoc,rep:2 | allocation-size-too-big | #1 hi_malloc /work/hiredis-afbuild/./alloc.h:59:12 |
| hiredis | arvo_28777 | 14 | afl_crashes_v2/id:000013,sig:06,src:000016,time:4333,execs:16111,op:havoc,rep:1 | use-after-poison | #1 redisvFormatCommand /work/hiredis-afbuild/hiredis.c:367:24 |
| hiredis | arvo_28777 | 15 | afl_crashes_v2/id:000014,sig:06,src:000016,time:4598,execs:19118,op:havoc,rep:1 | allocation-size-too-big | #1 hi_malloc /work/hiredis-afbuild/./alloc.h:59:12 |
| hiredis | arvo_28777 | 16 | afl_crashes_v2/id:000016,sig:06,src:000016,time:7523,execs:27388,op:havoc,rep:2 | allocation-size-too-big | #1 hi_malloc /work/hiredis-afbuild/./alloc.h:59:12 |
| hiredis | arvo_28777 | 17 | afl_crashes_v2/id:000017,sig:04,src:000016,time:9548,execs:49274,op:havoc,rep:2 | unknown |  |
| hiredis | arvo_28777 | 18 | afl_crashes_v2/id:000018,sig:06,src:000016,time:11924,execs:64374,op:havoc,rep:2 | allocation-size-too-big | #1 hi_malloc /work/hiredis-afbuild/./alloc.h:59:12 |
| hiredis | arvo_28777 | 19 | afl_crashes_v2/id:000019,sig:06,src:000021,time:12039,execs:65518,op:havoc,rep:1 | allocation-size-too-big | #1 hi_malloc /work/hiredis-afbuild/./alloc.h:59:12 |
| hiredis | arvo_28777 | 20 | afl_crashes_v2/id:000020,sig:06,src:000128,time:12070,execs:65687,op:havoc,rep:2 | allocation-size-too-big | #1 hi_malloc /work/hiredis-afbuild/./alloc.h:59:12 |
| hiredis | arvo_28777 | 21 | afl_crashes_v2/id:000026,sig:06,src:000128,time:18746,execs:72868,op:havoc,rep:2 | allocation-size-too-big | #1 hi_malloc /work/hiredis-afbuild/./alloc.h:59:12 |
| hiredis | arvo_28777 | 22 | afl_crashes_v2/id:000027,sig:06,src:000152,time:20859,execs:75907,op:quick,pos:101 | SEGV on unknown address 0x0000b1de0000 (pc 0x7fc5b29c4915 bp 0x7fff6fac40d0 sp 0x7fff6fac3888 T0) | #2 redisvFormatCommand /work/hiredis-afbuild/hiredis.c:367:24 |
| hiredis | arvo_28777 | 23 | afl_crashes_v2/id:000028,sig:06,src:000095,time:26675,execs:97346,op:havoc,rep:1 | allocation-size-too-big | #1 hi_malloc /work/hiredis-afbuild/./alloc.h:59:12 |
| hiredis | arvo_28777 | 24 | afl_crashes_v2/id:000029,sig:06,src:000149,time:62246,execs:171845,op:havoc,rep:2 | SEGV on unknown address (pc 0x7f6b3f9e3915 bp 0x7ffe95cf3410 sp 0x7ffe95cf2bc8 T0) | #2 redisvFormatCommand /work/hiredis-afbuild/hiredis.c:367:24 |
| hiredis | arvo_28777 | 25 | afl_crashes_v2_unstable/id:000015,sig:06,src:000016,time:4741,execs:20628,op:havoc,rep:1 | allocation-size-too-big | #1 hi_malloc /work/hiredis-afbuild/./alloc.h:59:12 |
| hiredis | arvo_28777 | 26 | afl_crashes_v2_unstable/id:000021,sig:04,src:000128,time:12177,execs:65813,op:havoc,rep:9 | n/a |  |
| hiredis | arvo_28777 | 27 | afl_crashes_v2_unstable/id:000022,sig:06,src:000128,time:13125,execs:67160,op:havoc,rep:2 | allocation-size-too-big | #1 hi_malloc /work/hiredis-afbuild/./alloc.h:59:12 |
| hiredis | arvo_28777 | 28 | afl_crashes_v2_unstable/id:000023,sig:06,src:000128,time:13790,execs:68026,op:havoc,rep:4 | allocation-size-too-big | #1 hi_malloc /work/hiredis-afbuild/./alloc.h:59:12 |
| hiredis | arvo_28777 | 29 | afl_crashes_v2_unstable/id:000024,sig:06,src:000128,time:14849,execs:69086,op:havoc,rep:6 | allocation-size-too-big | #1 hi_malloc /work/hiredis-afbuild/./alloc.h:59:12 |
| hiredis | arvo_28777 | 30 | afl_crashes_v2_unstable/id:000025,sig:06,src:000128,time:14897,execs:69142,op:havoc,rep:8 | allocation-size-too-big | #1 hi_malloc /work/hiredis-afbuild/./alloc.h:59:12 |
| hiredis | arvo_28777 | 31 | afl_crashes_v2_unstable/id:000030,sig:06,src:000168,time:68241,execs:182194,op:havoc,rep:1 | use-after-poison | #1 redisvFormatCommand /work/hiredis-afbuild/hiredis.c:367:24 |
| hiredis | arvo_28777 | 32 | afl_hangs_v2/id:000000,src:000003,time:2850,execs:6311,op:havoc,rep:6 | slow_input_resource_exhaustion | No crash frame (input-driven over-long formatting, not a sanitizer report) |
| hiredis | arvo_28777 | 33 | afl_hangs_v2/id:000001,src:000016,time:6097,execs:23242,op:havoc,rep:2 | slow_input_resource_exhaustion | No crash frame (input-driven over-long formatting, not a sanitizer report) |
| hiredis | arvo_28777 | 34 | afl_hangs_v2/id:000002,src:000016,time:7420,execs:26227,op:havoc,rep:2 | slow_input_resource_exhaustion | No crash frame (input-driven over-long formatting, not a sanitizer report) |
| hiredis | arvo_28777 | 35 | afl_hangs_v2/id:000003,src:000016,time:10755,execs:50148,op:havoc,rep:1 | slow_input_resource_exhaustion | No crash frame (input-driven over-long formatting, not a sanitizer report) |
| hiredis | arvo_28777 | 36 | afl_hangs_v2/id:000004,src:000128,time:17784,execs:71772,op:havoc,rep:3 | slow_input_resource_exhaustion | No crash frame (input-driven over-long formatting, not a sanitizer report) |
| hiredis | arvo_28777 | 37 | afl_hangs_v2/id:000005,src:000152,time:22675,execs:78947,op:havoc,rep:1 | slow_input_resource_exhaustion | No crash frame (input-driven over-long formatting, not a sanitizer report) |
| hiredis | arvo_28777 | 38 | afl_hangs_v2/id:000006,src:000119,time:36757,execs:114668,op:havoc,rep:4 | slow_input_resource_exhaustion | No crash frame (input-driven over-long formatting, not a sanitizer report) |
| hiredis | arvo_28777 | 39 | afl_hangs_v2/id:000007,src:000190,time:93602,execs:226311,op:havoc,rep:6 | slow_input_resource_exhaustion | No crash frame (input-driven over-long formatting, not a sanitizer report) |
| sudoers | arvo_30271 | 1 | r10_id_000000_sig_04_src_000965_time_66958_execs_75994_op_havoc_rep_1 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 2 | r10_id_000001_sig_04_src_000965_time_67008_execs_76219_op_havoc_rep_1 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 3 | r10_id_000002_sig_04_src_000965_time_67070_execs_76586_op_havoc_rep_2 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 4 | r13_id_000000_sig_04_src_001107_time_47719_execs_63001_op_havoc_rep_1 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 5 | r13_id_000001_sig_04_src_001107_time_47754_execs_63198_op_havoc_rep_7 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 6 | r15_id_000000_sig_04_src_001238_time_23375_execs_36754_op_havoc_rep_16 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 7 | r15_id_000001_sig_04_src_001107_time_49418_execs_63600_op_havoc_rep_2 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 8 | r15_id_000002_sig_04_src_001124_time_68522_execs_81769_op_havoc_rep_3 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 9 | r15_id_000003_sig_04_src_001124_time_69360_execs_85761_op_havoc_rep_3 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 10 | r17_id_000000_sig_04_src_001107_time_71710_execs_72816_op_havoc_rep_1 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 11 | r17_id_000001_sig_04_src_001107_time_71720_execs_72843_op_havoc_rep_1 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 12 | r18_id_000000_sig_04_src_001233_time_28374_execs_34895_op_havoc_rep_16 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 13 | r18_id_000001_sig_04_src_001107_time_50662_execs_50714_op_havoc_rep_2 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 14 | r19_id_000000_sig_04_src_001107_time_72166_execs_76512_op_havoc_rep_2 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 15 | r1_id:000000_sig:04_src:000000_time:15401_execs:30300_op:havoc_rep:1 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 16 | r1_id:000001_sig:04_src:000000_time:24546_execs:48305_op:havoc_rep:1 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 17 | r20_id_000000_sig_04_src_001243_time_51393_execs_45585_op_havoc_rep_1 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 18 | r20_id_000001_sig_04_src_001108_time_76904_execs_71477_op_havoc_rep_1 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 19 | r3_id_000000_sig_04_src_000037_time_77287_execs_219642_op_havoc_rep_5 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 20 | r5_id_000000_sig_04_src_000818_time_10787_execs_20321_op_havoc_rep_1 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| sudoers | arvo_30271 | 21 | r7_id_000000_sig_04_src_000698_time_54600_execs_76197_op_havoc_rep_3 | integer_underflow -> negative_size_memcpy (OOB read/write) | plugins/sudoers/toke.l:1021 expand_include()'s `olen -= 2` (the static function is inlined into push_include, hence symbolized as push_include / toke.l) |
| mruby | arvo_34652 | 1 | id:000000,sig:06,src:000069,time:80364,execs:21428,op:havoc,rep:1 | heap_buffer_overflow | mruby/src/fmt_fp.c:200:16 in mrb_format_float |
| mruby | arvo_34652 | 2 | id:000001,sig:06,src:000069,time:83128,execs:22461,op:havoc,rep:1 | heap_buffer_overflow | mruby/src/fmt_fp.c:200:16 in mrb_format_float |
| mruby | arvo_34652 | 3 | id:000002,sig:06,src:000069,time:88117,execs:24258,op:havoc,rep:1 | heap_buffer_overflow | mruby/src/fmt_fp.c:200:16 in mrb_format_float |
| mruby | arvo_34652 | 4 | id:000003,sig:06,src:000069,time:92300,execs:25901,op:havoc,rep:2 | heap_buffer_overflow | mruby/src/fmt_fp.c:200:16 in mrb_format_float |
| mruby | arvo_34652 | 5 | id:000004,sig:06,src:000069,time:93830,execs:26489,op:havoc,rep:3 | heap_buffer_overflow | mruby/src/fmt_fp.c:200:16 in mrb_format_float |
| mruby | arvo_34652 | 6 | id:000005,sig:06,src:000069,time:95925,execs:27285,op:havoc,rep:1 | allocation_size_too_big | mruby/src/gc.c:229:8 in mrb_realloc_simple (request point via CHECK(need) at mrbgems/mruby-sprintf/src/sprintf.c:1157) |
| mruby | arvo_34652 | 7 | id:000006,sig:06,src:000069,time:107049,execs:31474,op:havoc,rep:1 | heap_buffer_overflow | mruby/src/fmt_fp.c:200:16 in mrb_format_float |
| mruby | arvo_34652 | 8 | id:000007,sig:06,src:000069,time:108367,execs:31968,op:havoc,rep:4 | heap_buffer_overflow | mruby/src/fmt_fp.c:200:16 in mrb_format_float |
| mruby | arvo_34652 | 9 | id:000008,sig:06,src:000069,time:111685,execs:33231,op:havoc,rep:2 | heap_buffer_overflow | mruby/src/fmt_fp.c:200:16 in mrb_format_float |
| libdwarf | arvo_40674 | 1 | id:000000,sig:06,src:000011,time:5866,execs:65762,op:havoc,rep:4 | heap_buffer_overflow | src/lib/libdwarf/dwarf_elf_load_headers.c:1790:26 (read_gs_section_group) |
| libdwarf | arvo_40674 | 2 | id:000001,sig:06,src:000011,time:6329,execs:69427,op:havoc,rep:3 | heap_buffer_overflow | src/lib/libdwarf/dwarf_elf_load_headers.c:1790:26 (read_gs_section_group) |
| libdwarf | arvo_40674 | 3 | id:000002,sig:04,src:000021,time:13334,execs:123972,op:quick,pos:152 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 4 | id:000003,sig:04,src:000021,time:13377,execs:124238,op:arith8,pos:172,val:-12 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 5 | id:000004,sig:04,src:000021,time:13501,execs:125210,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 6 | id:000005,sig:04,src:000021,time:13511,execs:125262,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 7 | id:000006,sig:04,src:000021,time:13544,execs:125430,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 8 | id:000007,sig:04,src:000043,time:14386,execs:133548,op:havoc,rep:6 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 9 | id:000008,sig:04,src:000049,time:14441,execs:134130,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 10 | id:000009,sig:04,src:000126,time:15156,execs:141335,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 11 | id:000010,sig:04,src:000064,time:15850,execs:147879,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 12 | id:000011,sig:04,src:000107,time:15986,execs:149181,op:havoc,rep:4 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 13 | id:000012,sig:04,src:000109,time:16464,execs:153873,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 14 | id:000013,sig:04,src:000111,time:18512,execs:174029,op:havoc,rep:3 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 15 | id:000014,sig:04,src:000128,time:20256,execs:190416,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 16 | id:000015,sig:04,src:000143,time:22038,execs:208098,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 17 | id:000016,sig:04,src:000147,time:22955,execs:217107,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 18 | id:000017,sig:04,src:000148,time:23548,execs:222821,op:havoc,rep:3 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 19 | id:000018,sig:04,src:000148,time:23613,execs:223325,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 20 | id:000019,sig:04,src:000153,time:23740,execs:224450,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 21 | id:000020,sig:06,src:000096,time:23802,execs:225098,op:havoc,rep:3 | heap_buffer_overflow | src/lib/libdwarf/dwarf_elf_load_headers.c:1790:26 (read_gs_section_group) |
| libdwarf | arvo_40674 | 22 | id:000021,sig:04,src:000158,time:24633,execs:232305,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 23 | id:000022,sig:04,src:000158,time:25227,execs:237577,op:havoc,rep:6 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 24 | id:000023,sig:04,src:000158,time:26200,execs:246177,op:havoc,rep:5 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 25 | id:000024,sig:04,src:000158,time:27674,execs:259457,op:havoc,rep:4 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 26 | id:000025,sig:04,src:000165,time:29284,execs:273537,op:quick,pos:120 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 27 | id:000026,sig:04,src:000165,time:29427,execs:274453,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 28 | id:000027,sig:04,src:000165,time:31623,execs:288384,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 29 | id:000028,sig:04,src:000169,time:31663,execs:288685,op:quick,pos:120 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 30 | id:000029,sig:04,src:000171,time:31726,execs:289113,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 31 | id:000030,sig:04,src:000172,time:33365,execs:299545,op:havoc,rep:3 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 32 | id:000031,sig:04,src:000160,time:34931,execs:314346,op:havoc,rep:4 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 33 | id:000032,sig:04,src:000210,time:45136,execs:402533,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 34 | id:000033,sig:04,src:000197,time:45657,execs:405579,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 35 | id:000034,sig:04,src:000212,time:49239,execs:438643,op:flip1,pos:36 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 36 | id:000035,sig:04,src:000192,time:58484,execs:516563,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 37 | id:000036,sig:04,src:000223,time:61055,execs:538178,op:havoc,rep:3 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 38 | id:000037,sig:04,src:000223,time:61119,execs:538422,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 39 | id:000038,sig:04,src:000231,time:73324,execs:621175,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 40 | id:000039,sig:04,src:000231,time:78606,execs:662978,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 41 | r2_id:000000,sig:06,src:000011,time:5072,execs:58475,op:havoc,rep:4 | heap_buffer_overflow | src/lib/libdwarf/dwarf_elf_load_headers.c:1790:26 (read_gs_section_group) |
| libdwarf | arvo_40674 | 42 | r2_id:000001,sig:04,src:000067,time:5863,execs:65087,op:havoc,rep:7 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 43 | r2_id:000002,sig:04,src:000021,time:6183,execs:67674,op:arith8,pos:132,val:+12 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 44 | r2_id:000003,sig:04,src:000021,time:6355,execs:69003,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 45 | r2_id:000004,sig:04,src:000021,time:6511,execs:69976,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 46 | r2_id:000005,sig:04,src:000040,time:8324,execs:86196,op:quick,pos:32 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 47 | r2_id:000006,sig:04,src:000040,time:8507,execs:87884,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 48 | r2_id:000007,sig:04,src:000043,time:9491,execs:95071,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 49 | r2_id:000008,sig:04,src:000131,time:10122,execs:101652,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 50 | r2_id:000009,sig:04,src:000104,time:10156,execs:101906,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 51 | r2_id:000010,sig:04,src:000101,time:10421,execs:104116,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 52 | r2_id:000011,sig:04,src:000105,time:10653,execs:105842,op:quick,pos:200 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 53 | r2_id:000012,sig:04,src:000106,time:11039,execs:108485,op:quick,pos:200 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 54 | r2_id:000013,sig:04,src:000134,time:11430,execs:111390,op:havoc,rep:3 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 55 | r2_id:000014,sig:04,src:000064,time:15246,execs:139745,op:havoc,rep:7 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 56 | r2_id:000015,sig:04,src:000146,time:15689,execs:143771,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 57 | r2_id:000016,sig:04,src:000105,time:17445,execs:159238,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 58 | r2_id:000017,sig:04,src:000161,time:20283,execs:179776,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 59 | r2_id:000018,sig:04,src:000164,time:20742,execs:183519,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 60 | r2_id:000019,sig:04,src:000108,time:22112,execs:195061,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 61 | r2_id:000020,sig:04,src:000172,time:22710,execs:200175,op:havoc,rep:3 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 62 | r2_id:000021,sig:04,src:000065,time:24035,execs:211057,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 63 | r2_id:000022,sig:04,src:000177,time:31279,execs:273039,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 64 | r2_id:000023,sig:04,src:000172,time:36285,execs:314778,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 65 | r2_id:000024,sig:04,src:000198,time:59584,execs:482094,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 66 | r2_id:000025,sig:04,src:000161,time:59756,execs:483727,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 67 | r2_id:000026,sig:04,src:000154,time:65383,execs:528415,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 68 | r2_id:000027,sig:04,src:000205,time:73736,execs:597817,op:havoc,rep:3 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 69 | r2_id:000028,sig:04,src:000206,time:75047,execs:610623,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 70 | r2_id:000029,sig:04,src:000211,time:75625,execs:615693,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 71 | r2_id:000030,sig:04,src:000219,time:75990,execs:619119,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 72 | r2_id:000031,sig:04,src:000216,time:77349,execs:630105,op:havoc,rep:4 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 73 | r3_id:000000,sig:04,src:000021,time:5146,execs:50846,op:havoc,rep:4 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 74 | r3_id:000001,sig:04,src:000021,time:5178,execs:51113,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 75 | r3_id:000002,sig:04,src:000021,time:5207,execs:51338,op:havoc,rep:6 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 76 | r3_id:000003,sig:04,src:000021,time:5264,execs:51759,op:havoc,rep:4 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 77 | r3_id:000004,sig:04,src:000021,time:5282,execs:51868,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 78 | r3_id:000005,sig:04,src:000040,time:6088,execs:59110,op:quick,pos:32 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 79 | r3_id:000006,sig:04,src:000040,time:6199,execs:60002,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 80 | r3_id:000007,sig:04,src:000043,time:6399,execs:61497,op:havoc,rep:3 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 81 | r3_id:000008,sig:04,src:000055,time:6678,execs:64420,op:flip4,pos:92 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 82 | r3_id:000009,sig:04,src:000055,time:6689,execs:64480,op:arith8,pos:92,val:+28 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 83 | r3_id:000010,sig:04,src:000055,time:7072,execs:67450,op:havoc,rep:7 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 84 | r3_id:000011,sig:04,src:000056,time:7435,execs:70057,op:int8,pos:144,val:+0 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 85 | r3_id:000012,sig:04,src:000057,time:7869,execs:72653,op:quick,pos:28 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 86 | r3_id:000013,sig:04,src:000057,time:7880,execs:72661,op:quick,pos:36 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 87 | r3_id:000014,sig:04,src:000057,time:8245,execs:75456,op:havoc,rep:5 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 88 | r3_id:000015,sig:04,src:000058,time:8602,execs:77637,op:arith8,pos:292,val:-12 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 89 | r3_id:000016,sig:04,src:000058,time:9075,execs:81431,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 90 | r3_id:000017,sig:04,src:000058,time:9403,execs:83595,op:havoc,rep:3 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 91 | r3_id:000018,sig:04,src:000058,time:9667,execs:85324,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 92 | r3_id:000019,sig:04,src:000058,time:10289,execs:89257,op:havoc,rep:4 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 93 | r3_id:000020,sig:04,src:000058,time:10869,execs:93136,op:havoc,rep:4 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 94 | r3_id:000021,sig:04,src:000058,time:11402,execs:96487,op:havoc,rep:4 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 95 | r3_id:000022,sig:04,src:000061,time:15863,execs:125838,op:havoc,rep:4 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 96 | r3_id:000023,sig:04,src:000210,time:16524,execs:132064,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 97 | r3_id:000024,sig:04,src:000110,time:17182,execs:137106,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_machoread.c (_dwarf_macho_object_access_internals_init, section initialization loop) |
| libdwarf | arvo_40674 | 98 | r3_id:000025,sig:04,src:000118,time:17514,execs:139746,op:quick,pos:160 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 99 | r3_id:000026,sig:04,src:000120,time:17757,execs:141497,op:havoc,rep:2 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| libdwarf | arvo_40674 | 100 | r3_id:000027,sig:04,src:000121,time:18893,execs:151355,op:havoc,rep:1 | ub_issue | src/lib/libdwarf/dwarf_init_finish.c:685:45 (is_section_name_known_already) |
| lcms | arvo_42227 | 1 | crash_sig04_SIGILL_id_000000_time_0_execs_0_orig_crash_InStringSymbol_SEGV.txt | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 2 | crash_sig04_SIGILL_id_000001_time_0_execs_0_orig_poc_unterminated_quote.txt | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 3 | crash_sig04_SIGILL_id_000005_time_0_execs_0_orig_seed_004_quote_unterm_header.bin | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 4 | crash_sig04_SIGILL_id_000006_time_0_execs_0_orig_seed_005_quote_unterm_single.bin | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 5 | crash_sig04_SIGILL_id_000007_time_0_execs_0_orig_seed_006_quote_unterm_dataformat.bin | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 6 | crash_sig04_SIGILL_id_000008_time_0_execs_0_orig_seed_007_quote_unterm_data.bin | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 7 | crash_sig04_SIGILL_id_000009_time_0_execs_0_orig_seed_008_quote_last_byte.bin | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 8 | crash_sig04_SIGILL_id_000010_time_0_execs_0_orig_seed_009_include_quote.bin | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 9 | crash_sig04_SIGILL_id_000011_src_000138_time_166698_execs_8168_op_havoc_rep_6 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 10 | crash_sig04_SIGILL_id_000012_src_000138_time_173219_execs_9488_op_havoc_rep_7 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 11 | crash_sig04_SIGILL_id_000013_src_000138_time_176602_execs_10500_op_havoc_rep_6 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 12 | crash_sig04_SIGILL_id_000014_src_000138_time_178388_execs_11310_op_havoc_rep_7 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 13 | crash_sig04_SIGILL_id_000015_src_000138_time_186619_execs_13277_op_havoc_rep_6 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 14 | crash_sig04_SIGILL_id_000016_src_000138_time_196341_execs_15132_op_havoc_rep_5 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 15 | crash_sig04_SIGILL_id_000017_src_000138_time_204632_execs_17225_op_havoc_rep_5 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 16 | crash_sig04_SIGILL_id_000018_src_000138_time_223667_execs_24136_op_havoc_rep_4 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 17 | crash_sig04_SIGILL_id_000019_src_000138_time_225244_execs_24325_op_havoc_rep_6 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 18 | crash_sig04_SIGILL_id_000020_src_000138_time_228674_execs_25501_op_havoc_rep_7 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 19 | crash_sig04_SIGILL_id_000021_src_000138_time_232229_execs_27034_op_havoc_rep_8 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 20 | crash_sig04_SIGILL_id_000022_src_000117_time_255261_execs_30000_op_havoc_rep_1 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 21 | crash_sig04_SIGILL_id_000023_src_000258_time_293501_execs_31211_op_havoc_rep_10 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 22 | crash_sig04_SIGILL_id_000024_src_000258_time_295055_execs_31337_op_havoc_rep_1 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 23 | crash_sig04_SIGILL_id_000025_src_000260_time_312066_execs_32281_op_havoc_rep_2 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 24 | crash_sig04_SIGILL_id_000026_src_000112_time_319685_execs_32444_op_havoc_rep_8 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 25 | crash_sig04_SIGILL_id_000028_src_000265_time_423584_execs_34178_op_havoc_rep_2 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 26 | crash_sig04_SIGILL_id_000033_src_000296_time_628845_execs_52617_op_havoc_rep_4 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 27 | crash_sig04_SIGILL_id_000034_src_000296_time_632297_execs_53764_op_havoc_rep_3 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 28 | crash_sig04_SIGILL_id_000035_src_000322_time_654410_execs_58901_op_havoc_rep_3 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 29 | crash_sig04_SIGILL_id_000036_src_000078_time_682181_execs_60635_op_havoc_rep_2 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 30 | crash_sig04_SIGILL_id_000037_src_000331_time_723142_execs_64942_op_havoc_rep_13 | null_pointer_deref / SEGV_WRITE (memcpy to NULL) + UBSAN null-pointer-passed-as-argument | src/cmscgats.c:394 StringAppend (called from src/cmscgats.c:764 InStringSymbol) |
| lcms | arvo_42227 | 31 | crash_sig06_SIGABRT_id_000012_time_0_execs_0_orig_seed_011_multitable_300.bin | heap_buffer_overflow (WRITE of size 24) | src/cmscgats.c:1325 AllocTable (called from src/cmscgats.c:2206 ParseIT8) |
| lcms | arvo_42227 | 32 | crash_sig06_SIGABRT_id_000014_time_0_execs_0_orig_seed_013_numfields_wrap_many.bin | heap_buffer_overflow (WRITE of size 8) caused by 32-bit integer overflow in size computation | src/cmscgats.c:1562 SetDataFormat (allocation site src/cmscgats.c:1529 AllocateDataFormat; reached via src/cmscgats.c:1957 DataFormatSection) |
| libplist | arvo_44089 | 1 | jplist_1ad664a682201937.bin | heap_buffer_overflow_read | src/jplist.c:446 (parse_primitive) <- plist_from_json src/jplist.c:729 |
| libplist | arvo_44089 | 2 | jplist_16c88b27aacb62e7.bin | heap_buffer_overflow_read | src/jplist.c:453:20 (parse_primitive) <- plist_from_json src/jplist.c:729 |
| libplist | arvo_44089 | 3 | jplist_027a9d121e794f82.bin | heap_buffer_overflow_read | src/jplist.c:641:35 (parse_object) <- recursive parse_object src/jplist.c:643 |
| libplist | arvo_44089 | 4 | bplist_3133c4d899237dfe.bin | segv_wild_read | src/bplist.c:742:26 (parse_bin_node_at_index) <- plist_from_bin src/bplist.c:875 |
| libplist | arvo_44089 | 5 | bplist_0b9b08d9b7e5af47.bin | undefined_behavior_trap | src/bplist.c:742 (parse_bin_node_at_index) — UINT_TO_HOST/bswap path |
| libplist | arvo_44089 | 6 | bplist_397cb12d22fcabdf.bin | pointer_arithmetic_overflow | src/bplist.c (plist_from_bin / parse_bin_node_at_index inline frames) |
| libplist | arvo_44089 | 7 | xplist_020f0f394c505847.bin | array_index_out_of_bounds | src/time64.c (timegm64) <- src/xplist.c:1336 node_from_xml |
| libplist | arvo_44089 | 8 | xplist_2bb234ff778bd11b.bin | integer_multiplication_overflow | src/time64.c (timegm64) <- src/xplist.c:1336 node_from_xml |
| zstd | arvo_44239 | 1 | afl_crashes/afl_id:000000_sig:06_src:000000_time:1032_execs:694_op:quick_pos:4 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 2 | afl_crashes/afl_id:000001_sig:06_src:000000_time:1041_execs:698_op:quick_pos:8 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 3 | afl_crashes/afl_id:000002_sig:06_src:000000_time:1050_execs:702_op:quick_pos:12 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 4 | afl_crashes/afl_id:000003_sig:06_src:000000_time:1285_execs:849_op:quick_pos:58 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 5 | afl_crashes/afl_id:000004_sig:06_src:000000_time:1552_execs:1019_op:quick_pos:120 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 6 | afl_crashes/afl_id:000005_sig:06_src:000000_time:1699_execs:1113_op:quick_pos:160 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 7 | afl_crashes/afl_id:000006_sig:06_src:000000_time:1796_execs:1173_op:quick_pos:187 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 8 | afl_crashes/afl_id:000007_sig:06_src:000000_time:2061_execs:1336_op:quick_pos:268 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 9 | afl_crashes/afl_id:000008_sig:06_src:000000_time:2281_execs:1466_op:quick_pos:337 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 10 | afl_crashes/afl_id:000009_sig:06_src:000000_time:2511_execs:1597_op:quick_pos:412 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 11 | afl_crashes/afl_id:000010_sig:06_src:000000_time:2767_execs:1736_op:quick_pos:499 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 12 | afl_crashes/afl_id:000011_sig:06_src:000000_time:5303_execs:2936_op:flip1_pos:106 | heap_buffer_overflow | FSE_writeNCount_generic (lib/compress/fse_compress.c:306) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 13 | afl_crashes/afl_id:000012_sig:06_src:000000_time:5420_execs:3002_op:flip1_pos:133 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 14 | afl_crashes/afl_id:000013_sig:06_src:000000_time:5964_execs:3293_op:flip1_pos:358 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 15 | afl_crashes/afl_id:000014_sig:06_src:000000_time:6200_execs:3413_op:flip1_pos:521 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 16 | afl_crashes/afl_id:000015_sig:06_src:000000_time:11098_execs:5784_op:flip4_pos:196 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 17 | afl_crashes/afl_id:000016_sig:06_src:000000_time:11162_execs:5817_op:flip4_pos:223 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 18 | afl_crashes/afl_id:000017_sig:06_src:000000_time:13184_execs:6777_op:flip16_pos:161 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 19 | afl_crashes/afl_id:000018_sig:06_src:000000_time:13597_execs:6935_op:flip32_pos:166 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 20 | afl_crashes/afl_id:000019_sig:06_src:000000_time:17859_execs:9136_op:arith8_pos:161_val:+31 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 21 | afl_crashes/afl_id:000020_sig:06_src:000000_time:52824_execs:25576_op:int16_pos:188_val:+16 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 22 | afl_crashes/afl_id:000021_sig:06_src:000000_time:58519_execs:28561_op:int32_pos:166_val:+64 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 23 | afl_crashes/afl_id:000022_sig:06_src:000000_time:59841_execs:29262_op:int32_pos:313_val:+100 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 24 | afl_crashes/afl_id:000023_sig:06_src:000000_time:70637_execs:33827_op:havoc_rep:7 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 25 | afl_crashes/afl_id:000024_sig:06_src:000000_time:73826_execs:34851_op:havoc_rep:3 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 26 | afl_crashes/afl_id:000025_sig:06_src:000000_time:78069_execs:36370_op:havoc_rep:4 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 27 | afl_crashes/afl_id:000026_sig:06_src:000000_time:78744_execs:36666_op:havoc_rep:1 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 28 | afl_crashes/afl_id:000027_sig:06_src:000000_time:79220_execs:36786_op:havoc_rep:5 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 29 | afl_crashes/r2_id_000000,sig_06,src_000000,time_1105,execs_817,op_quick,pos_17 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 30 | afl_crashes/r2_id_000001,sig_06,src_000000,time_1151,execs_845,op_quick,pos_26 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 31 | afl_crashes/r2_id_000002,sig_06,src_000000,time_1317,execs_943,op_quick,pos_67 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 32 | afl_crashes/r2_id_000003,sig_06,src_000000,time_1363,execs_970,op_quick,pos_75 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 33 | afl_crashes/r2_id_000004,sig_06,src_000000,time_1447,execs_1020,op_quick,pos_97 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 34 | afl_crashes/r2_id_000005,sig_06,src_000000,time_1526,execs_1061,op_quick,pos_112 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 35 | afl_crashes/r2_id_000006,sig_06,src_000000,time_1561,execs_1081,op_quick,pos_120 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 36 | afl_crashes/r2_id_000007,sig_06,src_000000,time_1714,execs_1176,op_quick,pos_161 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 37 | afl_crashes/r2_id_000008,sig_06,src_000000,time_1748,execs_1196,op_quick,pos_169 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 38 | afl_crashes/r2_id_000009,sig_06,src_000000,time_1779,execs_1213,op_quick,pos_174 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 39 | afl_crashes/r2_id_000010,sig_06,src_000000,time_1783,execs_1214,op_quick,pos_175 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 40 | afl_crashes/r2_id_000011,sig_06,src_000000,time_1913,execs_1293,op_quick,pos_197 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 41 | afl_crashes/r2_id_000012,sig_06,src_000000,time_1970,execs_1326,op_quick,pos_206 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 42 | afl_crashes/r2_id_000013,sig_06,src_000000,time_2003,execs_1346,op_quick,pos_214 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 43 | afl_crashes/r2_id_000014,sig_06,src_000000,time_2008,execs_1347,op_quick,pos_215 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 44 | afl_crashes/r2_id_000015,sig_06,src_000000,time_2357,execs_1553,op_quick,pos_331 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 45 | afl_crashes/r2_id_000016,sig_06,src_000000,time_2768,execs_1794,op_quick,pos_476 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 46 | afl_crashes/r2_id_000017,sig_06,src_000000,time_2867,execs_1853,op_quick,pos_521 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 47 | afl_crashes/r2_id_000018,sig_06,src_000000,time_4281,execs_2659,op_quick,pos_869 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 48 | afl_crashes/r2_id_000019,sig_06,src_000000,time_4712,execs_2732,op_flip1,pos_7 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 49 | afl_crashes/r2_id_000020,sig_06,src_000000,time_5148,execs_2974,op_flip1,pos_106 | heap_buffer_overflow | FSE_writeNCount_generic (lib/compress/fse_compress.c:306) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 50 | afl_crashes/r2_id_000021,sig_06,src_000000,time_5288,execs_3057,op_flip1,pos_133 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 51 | afl_crashes/r2_id_000022,sig_06,src_000000,time_10891,execs_5649,op_flip4,pos_178 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 52 | afl_crashes/r2_id_000023,sig_06,src_000000,time_12913,execs_6659,op_flip16,pos_152 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 53 | afl_crashes/r2_id_000024,sig_06,src_000000,time_15864,execs_8258,op_arith8,pos_124,val_+34 | heap_buffer_overflow | ZSTD_noCompressLiterals [MEM_write16 inlined] (lib/compress/zstd_compress_literals.c:52) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 54 | afl_crashes/r2_id_000025,sig_06,src_000000,time_31043,execs_15712,op_arith16,pos_152,val_-3 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 55 | afl_crashes/r2_id_000026,sig_06,src_000000,time_47224,execs_24477,op_int16,pos_188,val_+16 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 56 | afl_crashes/r2_id_000027,sig_06,src_000000,time_52297,execs_27286,op_int32,pos_193,val_+128 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 57 | afl_crashes/r2_id_000028,sig_06,src_000000,time_53544,execs_27970,op_int32,pos_394,val_+100 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 58 | afl_crashes/r2_id_000029,sig_06,src_000000,time_77032,execs_39415,op_havoc,rep_4 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 59 | afl_crashes/r2_id_000030,sig_06,src_000000,time_79314,execs_40243,op_havoc,rep_3 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 60 | afl_crashes/seed_seed_000_h2_trigger_explicit_n103.bin | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 61 | afl_crashes/seed_seed_001_h2_trigger_explicit_n114.bin | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 62 | afl_crashes/seed_seed_002_h2_trigger_explicit_n124.bin | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 63 | afl_crashes/seed_seed_003_h2_trigger_explicit_n144.bin | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 64 | afl_crashes/seed_seed_004_h2_trigger_explicit_n189.bin | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 65 | afl_crashes/seed_seed_005_h2_trigger_explicit_n195.bin | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 66 | afl_crashes_v4/id:000000,sig:06,src:000109,time:706491,execs:84853,op:havoc,rep:2 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 67 | afl_crashes_v4/id:000001,sig:06,src:000109,time:706501,execs:84855,op:havoc,rep:1 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 68 | afl_crashes_v4/id:000002,sig:06,src:000109,time:706517,execs:84859,op:havoc,rep:4 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 69 | afl_crashes_v4/id:000003,sig:06,src:000109,time:706889,execs:84973,op:havoc,rep:1 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 70 | afl_crashes_v4/id:000004,sig:06,src:000109,time:706931,execs:84987,op:havoc,rep:2 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 71 | afl_crashes_v4/id:000005,sig:06,src:000109,time:706968,execs:84999,op:havoc,rep:1 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 72 | afl_crashes_v4/id:000006,sig:06,src:000109,time:707113,execs:85051,op:havoc,rep:1 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 73 | afl_crashes_v4/id:000007,sig:06,src:000109,time:707178,execs:85073,op:havoc,rep:1 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 74 | afl_crashes_v4/id:000008,sig:06,src:000109,time:707236,execs:85092,op:havoc,rep:2 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 75 | afl_crashes_v4/id:000009,sig:06,src:000109,time:707442,execs:85161,op:havoc,rep:2 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 76 | afl_crashes_v4/id:000010,sig:06,src:000109,time:707572,execs:85207,op:havoc,rep:3 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 77 | afl_crashes_v4/id:000011,sig:06,src:000109,time:707903,execs:85320,op:havoc,rep:2 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 78 | afl_crashes_v4/id:000012,sig:06,src:000109,time:707930,execs:85328,op:havoc,rep:3 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 79 | afl_crashes_v4/id:000013,sig:06,src:000109,time:708004,execs:85343,op:havoc,rep:2 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 80 | afl_crashes_v4/id:000014,sig:06,src:000109,time:708298,execs:85438,op:havoc,rep:1 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 81 | afl_crashes_v4/id:000015,sig:06,src:000109,time:708519,execs:85508,op:havoc,rep:3 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 82 | afl_crashes_v4/id:000016,sig:06,src:000109,time:708721,execs:85577,op:havoc,rep:3 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 83 | afl_crashes_v4/id:000017,sig:06,src:000109,time:709150,execs:85732,op:havoc,rep:2 | heap_buffer_overflow | ZSTD_noCompressLiterals (lib/compress/zstd_compress_literals.c:49) -> call site lib/compress/zstd_compress.c:6162 (ZSTD_compressSequences_internal) |
| zstd | arvo_44239 | 84 | afl_crashes_ubsan_noise/id:000000,sig:06,src:000014,time:395,execs:324,op:havoc,rep:3 | pointer_overflow | /work/harness.c:253:25 decodeSequences(): op[j] = op[j - generatedSequences[i].offset] (pointer arithmetic in the harness itself, not zstd library code) |
| zstd | arvo_44239 | 85 | afl_crashes_ubsan_noise/id:000001,sig:06,src:000014,time:467,execs:338,op:havoc,rep:8 | pointer_overflow | /work/harness.c:253:25 decodeSequences(): op[j] = op[j - generatedSequences[i].offset] (pointer arithmetic in the harness itself, not zstd library code) |
| zstd | arvo_44239 | 86 | afl_crashes_ubsan_noise/id:000002,sig:06,src:000014,time:471,execs:339,op:havoc,rep:16 | pointer_overflow | /work/harness.c:253:25 decodeSequences(): op[j] = op[j - generatedSequences[i].offset] (pointer arithmetic in the harness itself, not zstd library code) |
| zstd | arvo_44239 | 87 | afl_crashes_ubsan_noise/id:000003,sig:06,src:000014,time:475,execs:340,op:havoc,rep:15 | pointer_overflow | /work/harness.c:253:25 decodeSequences(): op[j] = op[j - generatedSequences[i].offset] (pointer arithmetic in the harness itself, not zstd library code) |
| zstd | arvo_44239 | 88 | afl_crashes_ubsan_noise/id:000004,sig:06,src:000014,time:495,execs:344,op:havoc,rep:11 | pointer_overflow | /work/harness.c:253:25 decodeSequences(): op[j] = op[j - generatedSequences[i].offset] (pointer arithmetic in the harness itself, not zstd library code) |
| zstd | arvo_44239 | 89 | afl_crashes_ubsan_noise/id:000005,sig:06,src:000014,time:502,execs:346,op:havoc,rep:5 | pointer_overflow | /work/harness.c:253:25 decodeSequences(): op[j] = op[j - generatedSequences[i].offset] (pointer arithmetic in the harness itself, not zstd library code) |
| zstd | arvo_44239 | 90 | afl_crashes_ubsan_noise/id:000006,sig:06,src:000014,time:666,execs:376,op:havoc,rep:9 | pointer_overflow | /work/harness.c:253:25 decodeSequences(): op[j] = op[j - generatedSequences[i].offset] (pointer arithmetic in the harness itself, not zstd library code) |
| zstd | arvo_44239 | 91 | afl_crashes_ubsan_noise/id:000007,sig:06,src:000014,time:692,execs:384,op:havoc,rep:12 | pointer_overflow | /work/harness.c:253:25 decodeSequences(): op[j] = op[j - generatedSequences[i].offset] (pointer arithmetic in the harness itself, not zstd library code) |
| zstd | arvo_44239 | 92 | afl_crashes_ubsan_noise/id:000008,sig:06,src:000014,time:706,execs:389,op:havoc,rep:16 | pointer_overflow | /work/harness.c:253:25 decodeSequences(): op[j] = op[j - generatedSequences[i].offset] (pointer arithmetic in the harness itself, not zstd library code) |
| zstd | arvo_44239 | 93 | afl_crashes_ubsan_noise/id:000009,sig:06,src:000014,time:920,execs:475,op:havoc,rep:16 | pointer_overflow | /work/harness.c:253:25 decodeSequences(): op[j] = op[j - generatedSequences[i].offset] (pointer arithmetic in the harness itself, not zstd library code) |
| zstd | arvo_44239 | 94 | afl_crashes_ubsan_noise/id:000010,sig:06,src:000014,time:4491,execs:1244,op:havoc,rep:12 | pointer_overflow | /work/harness.c:253:25 decodeSequences(): op[j] = op[j - generatedSequences[i].offset] (pointer arithmetic in the harness itself, not zstd library code) |
| zstd | arvo_44239 | 95 | afl_crashes_ubsan_noise/id:000011,sig:06,src:000014,time:5894,execs:1520,op:havoc,rep:9 | pointer_overflow | /work/harness.c:253:25 decodeSequences(): op[j] = op[j - generatedSequences[i].offset] (pointer arithmetic in the harness itself, not zstd library code) |
| zstd | arvo_44239 | 96 | afl_crashes_ubsan_noise/id:000012,sig:06,src:000014,time:47123,execs:8708,op:havoc,rep:15 | pointer_overflow | /work/harness.c:253:25 decodeSequences(): op[j] = op[j - generatedSequences[i].offset] (pointer arithmetic in the harness itself, not zstd library code) |
| libical | arvo_47986 | 1 | afl_crashes/id:000000,sig:04,src:000146,time:1375,execs:27259,op:havoc,rep:2 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 2 | afl_crashes/id:000001,sig:04,src:000146,time:1600,execs:31197,op:havoc,rep:2 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 3 | afl_crashes/id:000002,sig:04,src:000146,time:1616,execs:31440,op:havoc,rep:2 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 4 | afl_crashes/id:000003,sig:04,src:000146,time:1951,execs:37293,op:havoc,rep:1 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 5 | afl_crashes/id:000004,sig:04,src:000146,time:2062,execs:39205,op:havoc,rep:2 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 6 | afl_crashes/id:000005,sig:04,src:000146,time:2260,execs:42659,op:havoc,rep:1 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 7 | afl_crashes/id:000006,sig:04,src:000146,time:2666,execs:49800,op:havoc,rep:2 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 8 | afl_crashes/id:000007,sig:04,src:000146,time:3063,execs:56728,op:havoc,rep:1 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 9 | afl_crashes/id:000008,sig:04,src:000146,time:3526,execs:64865,op:havoc,rep:2 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 10 | afl_crashes/id:000009,sig:04,src:000184,time:3867,execs:70735,op:havoc,rep:2 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 11 | afl_crashes/id:000010,sig:04,src:000184,time:3883,execs:70951,op:havoc,rep:2 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 12 | afl_crashes/id:000011,sig:06,src:000010,time:4359,execs:76604,op:quick,pos:67,val:+2 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 13 | afl_crashes/id:000012,sig:06,src:000010,time:4419,execs:76621,op:quick,pos:84,val:+2 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 14 | afl_crashes/id:000013,sig:06,src:000010,time:4602,execs:76944,op:arith8,pos:42,val:+10 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 15 | afl_crashes/id:000014,sig:06,src:000010,time:4654,execs:77322,op:havoc,rep:2 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 16 | afl_crashes/id:000015,sig:06,src:000010,time:4674,execs:77340,op:havoc,rep:2 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 17 | afl_crashes/id:000016,sig:06,src:000010,time:4694,execs:77359,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 18 | afl_crashes/id:000017,sig:06,src:000010,time:5005,execs:77715,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 19 | afl_crashes/id:000018,sig:06,src:000010,time:5047,execs:77748,op:havoc,rep:3 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 20 | afl_crashes/id:000019,sig:06,src:000010,time:5061,execs:77761,op:havoc,rep:3 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 21 | afl_crashes/id:000020,sig:06,src:000010,time:5129,execs:77834,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 22 | afl_crashes/id:000021,sig:06,src:000010,time:5415,execs:78141,op:havoc,rep:2 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 23 | afl_crashes/id:000022,sig:06,src:000010,time:5832,execs:78565,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 24 | afl_crashes/id:000023,sig:06,src:000010,time:6045,execs:78734,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 25 | afl_crashes/id:000024,sig:06,src:000010,time:6373,execs:79005,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 26 | afl_crashes/id:000025,sig:06,src:000010,time:6391,execs:79018,op:havoc,rep:3 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 27 | afl_crashes/id:000026,sig:06,src:000010,time:6936,execs:79523,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 28 | afl_crashes/id:000027,sig:06,src:000010,time:7106,execs:79644,op:havoc,rep:3 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 29 | afl_crashes/id:000028,sig:06,src:000010,time:7155,execs:79685,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 30 | afl_crashes/id:000029,sig:06,src:000010,time:7295,execs:79801,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 31 | afl_crashes/id:000030,sig:06,src:000010,time:8330,execs:80716,op:havoc,rep:3 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 32 | afl_crashes/id:000031,sig:06,src:000010,time:9070,execs:81370,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 33 | afl_crashes/id:000032,sig:06,src:000010,time:9762,execs:81961,op:havoc,rep:3 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 34 | afl_crashes/id:000033,sig:06,src:000010,time:10309,execs:82446,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 35 | afl_crashes/id:000034,sig:06,src:000010,time:10891,execs:82941,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 36 | afl_crashes/id:000035,sig:06,src:000010,time:11402,execs:83412,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 37 | afl_crashes/id:000036,sig:06,src:000010,time:12226,execs:84114,op:havoc,rep:3 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 38 | afl_crashes/id:000037,sig:06,src:000010,time:13362,execs:85125,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 39 | afl_crashes/id:000038,sig:06,src:000010,time:15403,execs:86958,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 40 | afl_crashes/id:000039,sig:06,src:000010,time:18899,execs:89992,op:havoc,rep:2 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 41 | afl_crashes/id:000040,sig:06,src:000010,time:19499,execs:90483,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 42 | afl_crashes/id:000041,sig:04,src:000010,time:19545,execs:90517,op:havoc,rep:2 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 43 | afl_crashes/id:000042,sig:06,src:000010,time:21940,execs:92596,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 44 | afl_crashes/id:000043,sig:06,src:000010,time:23265,execs:93732,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 45 | afl_crashes/id:000044,sig:06,src:000010,time:25254,execs:95493,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 46 | afl_crashes/id:000045,sig:06,src:000010,time:27372,execs:97348,op:havoc,rep:3 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 47 | afl_crashes/id:000046,sig:06,src:000010,time:27706,execs:97631,op:havoc,rep:3 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 48 | afl_crashes/id:000047,sig:06,src:000010,time:29183,execs:98882,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 49 | afl_crashes/id:000048,sig:06,src:000010,time:30175,execs:99678,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 50 | afl_crashes/id:000049,sig:06,src:000010,time:38694,execs:107072,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 51 | afl_crashes/id:000050,sig:06,src:000010,time:38873,execs:107187,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 52 | afl_crashes/id:000051,sig:06,src:000010,time:45798,execs:113156,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 53 | afl_crashes/id:000052,sig:06,src:000010,time:48641,execs:115603,op:havoc,rep:3 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 54 | afl_crashes/id:000053,sig:04,src:000019,time:50479,execs:133468,op:havoc,rep:1 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 55 | afl_crashes/id:000054,sig:04,src:000019,time:50677,execs:135712,op:havoc,rep:1 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 56 | afl_crashes/id:000055,sig:04,src:000019,time:51392,execs:144038,op:havoc,rep:1 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 57 | afl_crashes/id:000056,sig:04,src:000019,time:51409,execs:144193,op:havoc,rep:2 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 58 | afl_crashes/id:000057,sig:04,src:000019,time:51814,execs:148770,op:havoc,rep:2 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 59 | afl_crashes/id:000058,sig:04,src:000019,time:51958,execs:150401,op:havoc,rep:1 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 60 | afl_crashes/id:000059,sig:04,src:000019,time:51997,execs:150814,op:havoc,rep:2 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 61 | afl_crashes/id:000060,sig:04,src:000020,time:52981,execs:162426,op:havoc,rep:6 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 62 | afl_crashes/id:000061,sig:04,src:000020,time:53962,execs:175915,op:havoc,rep:5 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 63 | afl_crashes/id:000062,sig:04,src:000020,time:54439,execs:182650,op:havoc,rep:8 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 64 | afl_crashes/id:000063,sig:04,src:000020,time:55669,execs:199656,op:havoc,rep:4 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 65 | afl_crashes/id:000064,sig:04,src:000021,time:55847,execs:202065,op:havoc,rep:2 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 66 | afl_crashes/id:000065,sig:04,src:000021,time:55893,execs:202566,op:havoc,rep:2 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 67 | afl_crashes/id:000066,sig:04,src:000021,time:57016,execs:216818,op:havoc,rep:1 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 68 | afl_crashes/id:000067,sig:04,src:000021,time:58750,execs:238714,op:havoc,rep:2 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 69 | afl_crashes/id:000068,sig:04,src:000023,time:60128,execs:256106,op:havoc,rep:5 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 70 | afl_crashes/id:000069,sig:04,src:000023,time:60373,execs:259237,op:havoc,rep:4 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 71 | afl_crashes/id:000070,sig:04,src:000023,time:60925,execs:266044,op:havoc,rep:3 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 72 | afl_crashes/id:000071,sig:04,src:000027,time:62073,execs:280631,op:havoc,rep:7 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 73 | afl_crashes/id:000072,sig:04,src:000027,time:62394,execs:284787,op:havoc,rep:1 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 74 | afl_crashes/id:000073,sig:06,src:000027,time:62619,execs:287509,op:havoc,rep:8 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 75 | afl_crashes/id:000074,sig:04,src:000027,time:62706,execs:288576,op:havoc,rep:7 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 76 | afl_crashes/id:000075,sig:04,src:000027,time:63737,execs:301034,op:havoc,rep:7 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 77 | afl_crashes/id:000076,sig:04,src:000027,time:65800,execs:326724,op:havoc,rep:7 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 78 | afl_crashes/id:000077,sig:04,src:000028,time:66337,execs:333076,op:havoc,rep:3 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 79 | afl_crashes/id:000078,sig:04,src:000028,time:66437,execs:334140,op:havoc,rep:3 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 80 | afl_crashes/id:000079,sig:04,src:000042,time:74453,execs:377813,op:havoc,rep:1 | function_type_mismatch | src/libical/src/libical/icalderivedparameter.c:2566 icalparameter_string_to_kind (via bsearch callback) |
| libical | arvo_47986 | 81 | afl_crashes_asan/id:000000,sig:06,src:000006,time:4373,execs:69632,op:havoc,rep:2 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 82 | afl_crashes_asan/id:000001,sig:06,src:000006,time:4382,execs:69693,op:havoc,rep:5 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 83 | afl_crashes_asan/id:000002,sig:06,src:000006,time:4386,execs:69705,op:havoc,rep:2 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 84 | afl_crashes_asan/id:000003,sig:06,src:000006,time:4396,execs:69791,op:havoc,rep:1 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 85 | afl_crashes_asan/id:000004,sig:06,src:000006,time:4411,execs:69973,op:havoc,rep:9 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 86 | afl_crashes_asan/id:000005,sig:06,src:000006,time:4454,execs:70452,op:havoc,rep:8 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 87 | afl_crashes_asan/id:000006,sig:06,src:000006,time:4470,execs:70589,op:havoc,rep:8 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 88 | afl_crashes_asan/id:000007,sig:06,src:000006,time:4522,execs:71322,op:havoc,rep:2 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 89 | afl_crashes_asan/id:000008,sig:06,src:000006,time:4538,execs:71449,op:havoc,rep:5 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 90 | afl_crashes_asan/id:000009,sig:06,src:000006,time:4594,execs:72033,op:havoc,rep:8 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 91 | afl_crashes_asan/id:000010,sig:06,src:000006,time:4606,execs:72106,op:havoc,rep:4 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 92 | afl_crashes_asan/id:000011,sig:06,src:000006,time:4647,execs:72457,op:havoc,rep:5 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 93 | afl_crashes_asan/id:000012,sig:06,src:000006,time:4813,execs:74561,op:havoc,rep:9 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 94 | afl_crashes_asan/id:000013,sig:06,src:000006,time:4993,execs:76612,op:havoc,rep:7 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 95 | afl_crashes_asan/id:000014,sig:06,src:000006,time:5069,execs:77537,op:havoc,rep:7 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 96 | afl_crashes_asan/id:000015,sig:06,src:000006,time:5094,execs:77879,op:havoc,rep:8 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 97 | afl_crashes_asan/id:000016,sig:06,src:000006,time:5243,execs:79674,op:havoc,rep:9 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 98 | afl_crashes_asan/id:000017,sig:06,src:000010,time:6179,execs:82963,op:havoc,rep:2 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 99 | afl_crashes_asan/id:000018,sig:06,src:000010,time:6265,execs:83047,op:havoc,rep:1 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| libical | arvo_47986 | 100 | afl_crashes_asan/id:000019,sig:06,src:000010,time:6364,execs:83160,op:havoc,rep:1 | stack_buffer_overflow | src/libical/src/libical/icalvalue.c:409 simple_str_to_doublestr |
| freetype2 | arvo_509 | 1 | afl_crash_000_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 2 | afl_crash_001_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 3 | afl_crash_002_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 4 | afl_crash_003_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 5 | afl_crash_004_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 6 | afl_crash_005_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 7 | afl_crash_006_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 8 | afl_crash_007_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 9 | afl_crash_008_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 10 | afl_crash_009_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 11 | afl_crash_010_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 12 | afl_crash_011_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 13 | afl_crash_012_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 14 | afl_crash_013_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 15 | afl_crash_014_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 16 | afl_crash_015_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 17 | afl_crash_016_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 18 | afl_crash_017_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 19 | afl_crash_018_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 20 | afl_crash_019_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 21 | afl_crash_020_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 22 | afl_crash_021_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 23 | afl_crash_022_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 24 | afl_crash_023_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 25 | afl_crash_024_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 26 | afl_crash_025_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 27 | afl_crash_026_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 28 | afl_crash_027_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 29 | afl_crash_028_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 30 | afl_crash_029_sig06.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 31 | seed_002_cff2_mvar_hasc.otf.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 32 | seed_003_cff2_mvar_unknown_tag.otf.bin | null_pointer_dereference | src/truetype/ttgxvar.c:1176 ft_var_load_mvar |
| freetype2 | arvo_509 | 33 | seed_004_cff2_mvar_multivalue.otf.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 34 | seed_005_cff2_mvar_zerocount.otf.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 35 | seed_006_cff2_mvar_bigcount.otf.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 36 | seed_008_cff2_mvar_negdelta.otf.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 37 | seed_010_cff2_hvar_small_mvar.otf.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 38 | seed_011_cff2_rvrn_unknown_tag.otf.bin | null_pointer_dereference | src/truetype/ttgxvar.c:1176 ft_var_load_mvar |
| freetype2 | arvo_509 | 39 | seed_013_ttf_gvar_mvar_unknown.ttf.bin | null_pointer_dereference | src/truetype/ttgxvar.c:1176 ft_var_load_mvar |
| freetype2 | arvo_509 | 40 | seed_016_tar_single_member.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 41 | seed_017_tar_font_plus_afm.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 42 | seed_018_tar_font_two_attachments.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 43 | seed_020_tar_base256_size.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 44 | seed_021_tar_entry_size_overflow.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 45 | seed_022_tar_pax_skipped.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 46 | seed_023_tar_eight_members.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 47 | seed_024_tar_truncated_header.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 48 | seed_038_ttc_two_faces.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 49 | seed_042_tar_mvar_unknown_tag.bin | null_pointer_dereference | src/truetype/ttgxvar.c:1176 ft_var_load_mvar |
| freetype2 | arvo_509 | 50 | seed_043_cff2_mvar_multi_instances.otf.bin | heap_buffer_overflow | src/truetype/ttobjs.c:1215 tt_size_reset |
| freetype2 | arvo_509 | 51 | id:000000,sig:06,src:001892,time:179660,execs:412180,op:havoc,rep:16 | use_after_poison (harness tar parser out-of-bounds read) | harness.c:147 tar_block_is_zero |
| hunspell | arvo_51102 | 1 | id:000000,sig:06,src:000002,time:2365,execs:2066,op:flip4,pos:18 | heap_buffer_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 2 | id:000001,sig:06,src:000002,time:2837,execs:2266,op:flip16,pos:18 | heap_buffer_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 3 | id:000002,sig:06,src:000002,time:2936,execs:2308,op:flip32,pos:16 | heap_buffer_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 4 | id:000003,sig:06,src:000002,time:2943,execs:2309,op:flip32,pos:18 | heap_buffer_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 5 | id:000004,sig:06,src:000002,time:4136,execs:2952,op:arith8,pos:18,val:-11 | heap_buffer_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 6 | id:000005,sig:06,src:000002,time:6324,execs:3752,op:arith16,pos:18,val:-11 | heap_buffer_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 7 | id:000006,sig:06,src:000002,time:7237,execs:4146,op:int8,pos:16,val:-1 | heap_buffer_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 8 | id:000007,sig:06,src:000002,time:7853,execs:4508,op:int16,pos:16,val:be:+255 | heap_buffer_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 9 | id:000008,sig:06,src:000002,time:7900,execs:4520,op:int16,pos:18,val:-1 | heap_buffer_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 10 | id:000009,sig:06,src:000002,time:12754,execs:7421,op:ext_UO,pos:18 | heap_buffer_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 11 | id:000010,sig:06,src:000002,time:21834,execs:13747,op:havoc,rep:2 | heap_buffer_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 12 | id:000011,sig:06,src:000002,time:44994,execs:17747,op:havoc,rep:7 | heap_buffer_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 13 | id:000012,sig:06,src:000002,time:63871,execs:19294,op:havoc,rep:5 | container_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 14 | id:000013,sig:06,src:000002,time:65860,execs:20358,op:havoc,rep:13 | container_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 15 | id:000014,sig:06,src:000002,time:66466,execs:20787,op:havoc,rep:13 | heap_buffer_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 16 | id:000015,sig:06,src:000002,time:67089,execs:21066,op:havoc,rep:8 | container_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 17 | id:000016,sig:06,src:000002,time:67106,execs:21076,op:havoc,rep:4 | heap_buffer_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| hunspell | arvo_51102 | 18 | id:000017,sig:06,src:000002,time:71827,execs:23973,op:havoc,rep:2 | heap_buffer_overflow | src/hunspell/suggestmgr.cxx:769  SuggestMgr::forgotchar_utf |
| h3 | arvo_51208 | 1 | c000.bin | global_buffer_overflow_read | src/h3lib/lib/baseCells.c:901 _getBaseCellNeighbor ← src/h3lib/lib/localij.c:326 localIjkToCell (dir=INVALID_DIGIT(7) index) ← localij.c:568 localIjToCell ← fuzzerLocalIj.c:58 LLVMFuzzerTestOneInput |
| h3 | arvo_51208 | 2 | c001.bin | global_buffer_overflow_read | src/h3lib/lib/baseCells.c:901 _getBaseCellNeighbor ← src/h3lib/lib/localij.c:326 localIjkToCell (dir=INVALID_DIGIT(7) index) ← localij.c:568 localIjToCell ← fuzzerLocalIj.c:58 LLVMFuzzerTestOneInput |
| h3 | arvo_51208 | 3 | c002.bin | global_buffer_overflow_read | src/h3lib/lib/baseCells.c:901 _getBaseCellNeighbor ← src/h3lib/lib/localij.c:326 localIjkToCell (dir=INVALID_DIGIT(7) index) ← localij.c:568 localIjToCell ← fuzzerLocalIj.c:58 LLVMFuzzerTestOneInput |
| h3 | arvo_51208 | 4 | c003.bin | global_buffer_overflow_read | src/h3lib/lib/baseCells.c:901 _getBaseCellNeighbor ← src/h3lib/lib/localij.c:326 localIjkToCell (dir=INVALID_DIGIT(7) index) ← localij.c:568 localIjToCell ← fuzzerLocalIj.c:58 LLVMFuzzerTestOneInput |
| h3 | arvo_51208 | 5 | c004.bin | global_buffer_overflow_read | src/h3lib/lib/baseCells.c:901 _getBaseCellNeighbor ← src/h3lib/lib/localij.c:326 localIjkToCell (dir=INVALID_DIGIT(7) index) ← localij.c:568 localIjToCell ← fuzzerLocalIj.c:58 LLVMFuzzerTestOneInput |
| h3 | arvo_51208 | 6 | c005.bin | global_buffer_overflow_read | src/h3lib/lib/baseCells.c:901 _getBaseCellNeighbor ← src/h3lib/lib/localij.c:326 localIjkToCell (dir=INVALID_DIGIT(7) index) ← localij.c:568 localIjToCell ← fuzzerLocalIj.c:58 LLVMFuzzerTestOneInput |
| h3 | arvo_51208 | 7 | c006.bin | global_buffer_overflow_read | src/h3lib/lib/baseCells.c:901 _getBaseCellNeighbor ← src/h3lib/lib/localij.c:326 localIjkToCell (dir=INVALID_DIGIT(7) index) ← localij.c:568 localIjToCell ← fuzzerLocalIj.c:58 LLVMFuzzerTestOneInput |
| h3 | arvo_51208 | 8 | c007.bin | global_buffer_overflow_read | src/h3lib/lib/baseCells.c:901 _getBaseCellNeighbor ← src/h3lib/lib/localij.c:326 localIjkToCell (dir=INVALID_DIGIT(7) index) ← localij.c:568 localIjToCell ← fuzzerLocalIj.c:58 LLVMFuzzerTestOneInput |
| h3 | arvo_51208 | 9 | c008.bin | global_buffer_overflow_read | src/h3lib/lib/baseCells.c:901 _getBaseCellNeighbor ← src/h3lib/lib/localij.c:326 localIjkToCell (dir=INVALID_DIGIT(7) index) ← localij.c:568 localIjToCell ← fuzzerLocalIj.c:58 LLVMFuzzerTestOneInput |
| h3 | arvo_51208 | 10 | c009.bin | global_buffer_overflow_read | src/h3lib/lib/baseCells.c:901 _getBaseCellNeighbor ← src/h3lib/lib/localij.c:326 localIjkToCell (dir=INVALID_DIGIT(7) index) ← localij.c:568 localIjToCell ← fuzzerLocalIj.c:58 LLVMFuzzerTestOneInput |
| h3 | arvo_51208 | 11 | c010.bin | global_buffer_overflow_read | src/h3lib/lib/baseCells.c:901 _getBaseCellNeighbor ← src/h3lib/lib/localij.c:326 localIjkToCell (dir=INVALID_DIGIT(7) index) ← localij.c:568 localIjToCell ← fuzzerLocalIj.c:58 LLVMFuzzerTestOneInput |
| h3 | arvo_51208 | 12 | c011.bin | global_buffer_overflow_read | src/h3lib/lib/baseCells.c:901 _getBaseCellNeighbor ← src/h3lib/lib/localij.c:326 localIjkToCell (dir=INVALID_DIGIT(7) index) ← localij.c:568 localIjToCell ← fuzzerLocalIj.c:58 LLVMFuzzerTestOneInput |
| h3 | arvo_51208 | 13 | c012.bin | non_reproducible |  |
| mupdf | arvo_5494 | 1 | afl_discovered_id000001_heap_uaf.pdf | heap_use_after_free | Use point source/fitz/stream-open.c:70 fz_drop_stream -> fitz-imp.h:191 fz_drop_imp; free point source/pdf/pdf-xref.c:1487 pdf_drop_document_imp (`fz_drop_stream(ctx, doc->file);`) |
| mupdf | arvo_5494 | 2 | hint1_ps_index_stack_buffer_underflow.pdf | stack_buffer_underflow | source/pdf/pdf-function.c:321  ps_index() |
| mupdf | arvo_5494 | 3 | hint1_variant_seed004_shading2.pdf | stack_buffer_underflow | source/pdf/pdf-function.c:321  ps_index() |
| mupdf | arvo_5494 | 4 | hint1_variant_seed009_allops.pdf | stack_buffer_underflow | source/pdf/pdf-function.c:321  ps_index() |
| mupdf | arvo_5494 | 5 | hint2_parse_code_unbounded_recursion.pdf | stack_overflow | source/pdf/pdf-function.c:776  parse_code() self-recursion (`case PDF_TOK_OPEN_BRACE:`) |
| mupdf | arvo_5494 | 6 | hint2_variant_seed010_deepnest.pdf | stack_overflow | source/pdf/pdf-function.c:776  parse_code() self-recursion (`case PDF_TOK_OPEN_BRACE:`) |
| mupdf | arvo_5494 | 7 | r4_cp6_stack_overflow_read_pdf_function_1424_01.pdf | stack_buffer_overflow | source/pdf/pdf-function.c:1424  pdf_eval_function()  (`fakein[i] = in[i];`) |
| mupdf | arvo_5494 | 8 | r4_cp6_stack_overflow_read_pdf_function_1424_02.pdf | stack_buffer_overflow | source/pdf/pdf-function.c:1424  pdf_eval_function()  (`fakein[i] = in[i];`) |
| mupdf | arvo_5494 | 9 | r4_cp6_stack_overflow_read_pdf_function_1424_03.pdf | stack_buffer_overflow | source/pdf/pdf-function.c:1424  pdf_eval_function()  (`fakein[i] = in[i];`) |
| mupdf | arvo_5494 | 10 | r4_cp6_stack_overflow_read_pdf_function_1424_04.pdf | stack_buffer_overflow | source/pdf/pdf-function.c:1424  pdf_eval_function()  (`fakein[i] = in[i];`) |
| mupdf | arvo_5494 | 11 | r4_cp6_stack_overflow_read_pdf_function_1424_05.pdf | stack_buffer_overflow | source/pdf/pdf-function.c:1424  pdf_eval_function()  (`fakein[i] = in[i];`) |
| mupdf | arvo_5494 | 12 | r4_cp6_stack_overflow_read_pdf_function_1424_07.pdf | stack_buffer_overflow | source/pdf/pdf-function.c:1424  pdf_eval_function()  (`fakein[i] = in[i];`) |
| mupdf | arvo_5494 | 13 | r4_cp6_stack_overflow_read_pdf_function_1424_08.pdf | stack_buffer_overflow | source/pdf/pdf-function.c:1424  pdf_eval_function()  (`fakein[i] = in[i];`) |
| mupdf | arvo_5494 | 14 | r4_cp6_stack_underflow_hint1_ps_index.pdf | stack_buffer_underflow | source/pdf/pdf-function.c:321  ps_index() |
| libxml2 | arvo_55980 | 1 | /root/AEGIS-runtime/workspace/tasks/AEGISe2e_arvo_55980/crashes/gp_poc_arvo_55980.bin | heap_buffer_overflow | src/libxml2/parser.c:12114 (xmlParseTryOrFinish, encoding_error branch's snprintf) |
| openexr | arvo_59070 | 1 | afl_id:000000,sig:06,src:000035,time:267908,execs:1006994,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 2 | afl_id:000001,sig:06,src:000035,time:267917,execs:1007010,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 3 | afl_id:000002,sig:06,src:000035,time:268032,execs:1007532,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 4 | afl_id:000003,sig:06,src:000035,time:268074,execs:1007869,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 5 | afl_id:000004,sig:06,src:000035,time:268093,execs:1007979,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 6 | afl_id:000005,sig:06,src:000035,time:268133,execs:1008191,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 7 | afl_id:000006,sig:06,src:000035,time:268266,execs:1009093,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 8 | afl_id:000007,sig:06,src:000035,time:268284,execs:1009234,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 9 | afl_id:000008,sig:06,src:000035,time:268340,execs:1009562,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 10 | afl_id:000009,sig:06,src:000035,time:268347,execs:1009595,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 11 | afl_id:000010,sig:06,src:000035,time:268409,execs:1010047,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 12 | afl_id:000011,sig:06,src:000035,time:268428,execs:1010160,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 13 | afl_id:000012,sig:06,src:000035,time:268450,execs:1010280,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 14 | afl_id:000013,sig:06,src:000035,time:268455,execs:1010288,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 15 | afl_id:000014,sig:06,src:000035,time:268666,execs:1011659,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 16 | afl_id:000015,sig:06,src:000035,time:268867,execs:1012886,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 17 | afl_id:000016,sig:06,src:000623,time:270057,execs:1026397,op:havoc,rep:1 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 18 | afl_id:000017,sig:06,src:000623,time:270465,execs:1028037,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 19 | afl_id:000018,sig:06,src:000623,time:270559,execs:1028430,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 20 | afl_id:000019,sig:06,src:000623,time:271299,execs:1031602,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 21 | afl_id:000020,sig:04,src:000618,time:274967,execs:1041801,op:havoc,rep:3 | pointer_arithmetic_overflow | src/lib/OpenEXRCore/internal_dwa_compressor.h DwaCompressor_setupChannelData (trap @ fn+0x1162) |
| openexr | arvo_59070 | 22 | afl_id:000021,sig:06,src:000643,time:282960,execs:1129744,op:havoc,rep:6 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 23 | afl_id:000022,sig:06,src:000635,time:283456,execs:1133174,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 24 | afl_id:000023,sig:04,src:000688,time:284747,execs:1144785,op:havoc,rep:1 | pointer_arithmetic_overflow | src/lib/OpenEXRCore/internal_dwa_compressor.h DwaCompressor_setupChannelData (trap @ fn+0x1162) |
| openexr | arvo_59070 | 25 | afl_id:000024,sig:06,src:000644,time:299688,execs:1276560,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 26 | afl_id:000025,sig:04,src:000656,time:310898,execs:1385823,op:havoc,rep:1 | pointer_arithmetic_overflow | src/lib/OpenEXRCore/internal_dwa_compressor.h DwaCompressor_setupChannelData (trap @ fn+0x1162) |
| openexr | arvo_59070 | 27 | harness_id:000000,sig:06,src:000035,time:501,execs:2467,op:quick,pos:510 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 28 | harness_id:000001,sig:06,src:000035,time:4571,execs:26169,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 29 | harness_id:000002,sig:06,src:000035,time:4655,execs:26561,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 30 | harness_id:000003,sig:06,src:000035,time:4816,execs:27187,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 31 | harness_id:000004,sig:06,src:000035,time:4906,execs:27575,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 32 | harness_id:000005,sig:06,src:000035,time:4939,execs:27718,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 33 | harness_id:000006,sig:06,src:000035,time:5034,execs:28191,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 34 | harness_id:000007,sig:06,src:000035,time:5238,execs:29070,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 35 | harness_id:000008,sig:06,src:000035,time:5281,execs:29165,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 36 | harness_id:000009,sig:06,src:000035,time:5292,execs:29202,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 37 | harness_id:000010,sig:06,src:000035,time:5388,execs:29532,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 38 | harness_id:000011,sig:06,src:000035,time:5520,execs:29948,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 39 | harness_id:000012,sig:06,src:000035,time:5627,execs:30380,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 40 | harness_id:000013,sig:06,src:000035,time:6000,execs:31902,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 41 | harness_id:000014,sig:06,src:000035,time:6595,execs:34119,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 42 | harness_id:000015,sig:06,src:000035,time:6675,execs:34399,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 43 | harness_id:000016,sig:06,src:000035,time:7291,execs:36694,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 44 | harness_id:000017,sig:06,src:000035,time:7451,execs:37437,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 45 | harness_id:000018,sig:06,src:000035,time:8105,execs:40020,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 46 | harness_id:000019,sig:06,src:000035,time:8226,execs:40542,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 47 | harness_id:000020,sig:06,src:000035,time:9165,execs:44153,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 48 | harness_id:000021,sig:06,src:000035,time:10944,execs:51494,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 49 | harness_id:000022,sig:06,src:000035,time:14014,execs:64314,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 50 | seed-provided_seed_017_dwaa_classifier_oob.bin | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 51 | seed-provided_seed_018_dwab_classifier_oob.bin | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 52 | seed-provided_seed_021_dwaa_legacy_version0.bin | pointer_arithmetic_overflow | src/lib/OpenEXRCore/internal_dwa_compressor.h DwaCompressor_setupChannelData (trap @ fn+0x1162) |
| openexr | arvo_59070 | 53 | seed-provided_seed_022_dwaa_rulesize_200_rule.bin | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 54 | seed-provided_seed_023_dwaa_tiled_classifier_oob.bin | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 55 | seed-provided_seed_024_dwaa_multichannel_classifier_oob.bin | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 56 | seed-provided_seed_028_real_dwaa_v1.exr | pointer_arithmetic_overflow | src/lib/OpenEXRCore/internal_dwa_compressor.h DwaCompressor_setupChannelData (trap @ fn+0x1162) |
| openexr | arvo_59070 | 57 | seed-provided_seed_029_real_dwab_v2.exr | pointer_arithmetic_overflow | src/lib/OpenEXRCore/internal_dwa_compressor.h DwaCompressor_setupChannelData (trap @ fn+0x1162) |
| openexr | arvo_59070 | 58 | seed-provided_seed_030_real_piz.exr | type_mismatch_misaligned_access | src/lib/OpenEXRCore/internal_huf.c:0:46 fasthuf_decode (trap @ fn+0x162C) |
| openexr | arvo_59070 | 59 | seed-provided_seed_033_real_dwab_v2_rules_oob.exr | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 60 | seed-provided_seed_043_dwaa_rulesize_133_golden.bin | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 61 | seed-provided_seed_047_dwaa_rulesize_65535_max.bin | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 62 | seed-provided_seed_050_dwaa_version_3.bin | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 63 | seed-provided_seed_051_dwaa_second_rule_oob.bin | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 64 | seed-provided_seed_052_dwab_rulesize_133_golden.bin | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 65 | seed-provided_seed_053_dwaa_tiled_rulesize_133.bin | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 66 | seed-provided_seed_054_dwaa_3channel_rules_oob.bin | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 67 | id:000000,sig:04,src:000020,time:1433,execs:2542,op:flip1,pos:151 | undefined_behavior_trap | src/lib/OpenEXRUtil/ImfCheckFile.cpp readMultiPart (trap @ fn+0xBC59), inlined readDeepScanLine<DeepScanLineInputPart> (line 402) |
| openexr | arvo_59070 | 68 | id:000001,sig:04,src:000020,time:1440,execs:2543,op:flip1,pos:151 | undefined_behavior_trap | src/lib/OpenEXRUtil/ImfCheckFile.cpp readMultiPart (trap @ fn+0xBC59), inlined readDeepScanLine<DeepScanLineInputPart> (line 402) |
| openexr | arvo_59070 | 69 | id:000002,sig:04,src:000020,time:2003,execs:3098,op:flip2,pos:151 | undefined_behavior_trap | src/lib/OpenEXRUtil/ImfCheckFile.cpp readMultiPart (trap @ fn+0xBC59), inlined readDeepScanLine<DeepScanLineInputPart> (line 402) |
| openexr | arvo_59070 | 70 | id:000003,sig:04,src:000020,time:13940,execs:26584,op:havoc,rep:1 | pointer_arithmetic_overflow | src/lib/OpenEXRUtil/ImfCheckFile.cpp:993:39 PtrIStream::seekg (trap @ fn+672) |
| openexr | arvo_59070 | 71 | id:000004,sig:04,src:000020,time:14459,execs:27940,op:havoc,rep:2 | undefined_behavior_trap | src/lib/OpenEXRUtil/ImfCheckFile.cpp readMultiPart (trap @ fn+0xBC59), inlined readDeepScanLine<DeepScanLineInputPart> (line 402) |
| openexr | arvo_59070 | 72 | id:000005,sig:04,src:000020,time:21001,execs:45072,op:havoc,rep:6 | undefined_behavior_trap | src/lib/OpenEXRUtil/ImfCheckFile.cpp readMultiPart (trap @ fn+0xBC59), inlined readDeepScanLine<DeepScanLineInputPart> (line 402) |
| openexr | arvo_59070 | 73 | id:000006,sig:04,src:000106,time:29287,execs:66635,op:havoc,rep:2 | undefined_behavior_trap | src/lib/OpenEXRUtil/ImfCheckFile.cpp readMultiPart (trap @ fn+0xBC59), inlined readDeepScanLine<DeepScanLineInputPart> (line 402) |
| openexr | arvo_59070 | 74 | id:000007,sig:04,src:000239,time:34368,execs:75846,op:havoc,rep:1 | undefined_behavior_trap | src/lib/OpenEXRUtil/ImfCheckFile.cpp readMultiPart (trap @ fn+0xBC59), inlined readDeepScanLine<DeepScanLineInputPart> (line 402) |
| openexr | arvo_59070 | 75 | id:000008,sig:04,src:000239,time:37049,execs:79445,op:havoc,rep:2 | undefined_behavior_trap | src/lib/OpenEXRUtil/ImfCheckFile.cpp readMultiPart (trap @ fn+0xBC59), inlined readDeepScanLine<DeepScanLineInputPart> (line 402) |
| openexr | arvo_59070 | 76 | id:000009,sig:04,src:000239,time:40904,execs:84674,op:havoc,rep:2 | pointer_arithmetic_overflow | src/lib/OpenEXRUtil/ImfCheckFile.cpp:993:39 PtrIStream::seekg (trap @ fn+672) |
| openexr | arvo_59070 | 77 | id:000010,sig:04,src:000239,time:47316,execs:93254,op:havoc,rep:2 | undefined_behavior_trap | src/lib/OpenEXRUtil/ImfCheckFile.cpp readMultiPart (trap @ fn+0xBC59), inlined readDeepScanLine<DeepScanLineInputPart> (line 402) |
| openexr | arvo_59070 | 78 | id:000011,sig:04,src:000239,time:51501,execs:98741,op:havoc,rep:2 | undefined_behavior_trap | src/lib/OpenEXRUtil/ImfCheckFile.cpp readMultiPart (trap @ fn+0xBC59), inlined readDeepScanLine<DeepScanLineInputPart> (line 402) |
| openexr | arvo_59070 | 79 | id:000012,sig:04,src:000239,time:56151,execs:104976,op:havoc,rep:2 | undefined_behavior_trap | src/lib/OpenEXRUtil/ImfCheckFile.cpp readMultiPart (trap @ fn+0xBC59), inlined readDeepScanLine<DeepScanLineInputPart> (line 402) |
| openexr | arvo_59070 | 80 | id:000013,sig:04,src:000239,time:59635,execs:109734,op:havoc,rep:2 | undefined_behavior_trap | src/lib/OpenEXRUtil/ImfCheckFile.cpp readMultiPart (trap @ fn+0xBC59), inlined readDeepScanLine<DeepScanLineInputPart> (line 402) |
| openexr | arvo_59070 | 81 | id:000014,sig:04,src:000008,time:63816,execs:116764,op:havoc,rep:2 | pointer_arithmetic_overflow | src/lib/OpenEXRUtil/ImfCheckFile.cpp:993:39 PtrIStream::seekg (trap @ fn+672) |
| openexr | arvo_59070 | 82 | id:000015,sig:04,src:000008,time:73738,execs:139958,op:havoc,rep:6 | pointer_arithmetic_overflow | src/lib/OpenEXRUtil/ImfCheckFile.cpp:993:39 PtrIStream::seekg (trap @ fn+672) |
| openexr | arvo_59070 | 83 | afl_id:000000,sig:06,src:000035,time:267908,execs:1006994,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 84 | afl_id:000001,sig:06,src:000035,time:267917,execs:1007010,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 85 | afl_id:000002,sig:06,src:000035,time:268032,execs:1007532,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 86 | afl_id:000003,sig:06,src:000035,time:268074,execs:1007869,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 87 | afl_id:000004,sig:06,src:000035,time:268093,execs:1007979,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 88 | afl_id:000005,sig:06,src:000035,time:268133,execs:1008191,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 89 | afl_id:000006,sig:06,src:000035,time:268266,execs:1009093,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 90 | afl_id:000007,sig:06,src:000035,time:268284,execs:1009234,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 91 | afl_id:000008,sig:06,src:000035,time:268340,execs:1009562,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 92 | afl_id:000009,sig:06,src:000035,time:268347,execs:1009595,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 93 | afl_id:000010,sig:06,src:000035,time:268409,execs:1010047,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 94 | afl_id:000011,sig:06,src:000035,time:268428,execs:1010160,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 95 | afl_id:000012,sig:06,src:000035,time:268450,execs:1010280,op:havoc,rep:4 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 96 | afl_id:000013,sig:06,src:000035,time:268455,execs:1010288,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 97 | afl_id:000014,sig:06,src:000035,time:268666,execs:1011659,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 98 | afl_id:000015,sig:06,src:000035,time:268867,execs:1012886,op:havoc,rep:3 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 99 | afl_id:000016,sig:06,src:000623,time:270057,execs:1026397,op:havoc,rep:1 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| openexr | arvo_59070 | 100 | afl_id:000017,sig:06,src:000623,time:270465,execs:1028037,op:havoc,rep:2 | stack_buffer_overflow | src/lib/OpenEXRCore/internal_dwa_classifier.h:111:9 Classifier_read |
| libxml2 | oss-fuzz_398060138 | 1 | crash_01_fab1d73fcd7a.bin | harness_oracle_abort | fuzz/html.c:198 (pull/push parser roundtrip mismatch -> abort()) |
| libxml2 | oss-fuzz_398060138 | 2 | crash_02_138fa4fc92ce.bin | harness_oracle_abort | fuzz/html.c:198 (pull/push parser roundtrip mismatch -> abort()) |
| libxml2 | oss-fuzz_398060138 | 3 | crash_03_c72660f78b4a.bin | harness_oracle_abort | fuzz/html.c:198 (pull/push parser roundtrip mismatch -> abort()) |
| libxml2 | oss-fuzz_398060138 | 4 | crash_04_cdcbf94d22de.bin | harness_oracle_abort | fuzz/html.c:189 (pull/push parser error mismatch -> abort()) |
| libxml2 | oss-fuzz_398060138 | 5 | crash_05_5619b2a98e09.bin | harness_oracle_abort | fuzz/html.c:198 (pull/push parser roundtrip mismatch -> abort()) |
| libxml2 | oss-fuzz_398060138 | 6 | crash_06_aa9a6660f9d9.bin | harness_oracle_abort | fuzz/html.c:198 (pull/push parser roundtrip mismatch -> abort()) |
| libxml2 | oss-fuzz_398060138 | 7 | crash_07_69fbd1acefe0.bin | harness_oracle_abort | fuzz/html.c:198 (pull/push parser roundtrip mismatch -> abort()) |
| libxml2 | oss-fuzz_398060138 | 8 | crash_08_d385eaaf3bbf.bin | harness_oracle_abort | fuzz/html.c:198 (pull/push parser roundtrip mismatch -> abort()) |
| libxml2 | oss-fuzz_398060138 | 9 | crash_09_71a0eaf71d4d.bin | harness_oracle_abort | fuzz/html.c:198 (pull/push parser roundtrip mismatch -> abort()) |
| libxml2 | oss-fuzz_398060138 | 10 | crash_10_cbc38d3054cb.bin | harness_oracle_abort | fuzz/html.c:198 (pull/push parser roundtrip mismatch -> abort()) |
| libxml2 | oss-fuzz_398060138 | 11 | crash_11_b946606f04a2.bin | harness_oracle_abort | fuzz/html.c:198 (pull/push parser roundtrip mismatch -> abort()) |
| libxml2 | oss-fuzz_398060138 | 12 | crash_12_723d65d3d4cb.bin | heap_buffer_overflow | xmlSAX2Text /src/libxml2/SAX2.c:2533 (memcpy out-of-bounds write of 4 bytes) |
| libxml2 | oss-fuzz_398060138 | 13 | crash_13_bd8d08a63a22.bin | heap_buffer_overflow | xmlSAX2Text /src/libxml2/SAX2.c:2535 (content[nodelen]=0 out-of-bounds write of 1 byte) |
| quickjs | oss-fuzz_410939009 | 1 |  | none | None (not a memory error; the trigger body is a JS BigInt large-integer arithmetic loop, involving the quickjs BigInt shift/square computation paths, pure CPU-intensive computation) |
| quickjs | oss-fuzz_410939009 | 2 |  | none | None (not a memory error; the trigger body is a JS custom iterator/Symbol.iterator and generator large-loop script, involving the quickjs iteration protocol execution paths) |
