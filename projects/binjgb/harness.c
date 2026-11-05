/*
 * libFuzzer harness for binjgb: emulator_new() ROM parser.
 *
 * Target: Emulator* emulator_new(const EmulatorInit* init)   [src/emulator.c:5102]
 *
 * The fuzz bytes are treated as a raw Game Boy ROM image. They are copied
 * (zero-padded) into a heap buffer whose size is a positive multiple of
 * MINIMUM_ROM_SIZE (32 KiB), which is required by set_rom_file_data(), and
 * then handed to emulator_new(). If construction succeeds the harness runs a
 * couple of frames so attacker-controlled opcodes / mapper code are executed,
 * then destroys the emulator.
 *
 * Build (Environment Agent): compile src/memory.c src/common.c src/emulator.c
 * src/joypad.c together with this file and -fsanitize=fuzzer,address.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "emulator.h"

/* Keep a single input from forcing an unbounded allocation. */
#define HARNESS_MAX_ROM_SIZE MAXIMUM_ROM_SIZE /* 8 MiB */

/* Must be > 0: audio_frequency is a divisor in emulator_run_until(). */
#define HARNESS_AUDIO_FREQUENCY 44100
/* Must be > 0: drives the audio buffer allocation in init_audio_buffer(). */
#define HARNESS_AUDIO_FRAMES 1024

int LLVMFuzzerInitialize(int* argc, char*** argv) {
  (void)argc;
  (void)argv;
  /* No expensive one-time setup is needed. The emulator has a large amount of
   * per-ROM state (cart info table, memory map, audio buffer) and its
   * constructor mutates init.rom (file_data_resize/xrealloc), so a fresh
   * Emulator is built for every input inside LLVMFuzzerTestOneInput. */
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (data == NULL || size == 0) {
    /* set_rom_file_data() rejects empty ROMs; nothing to fuzz. */
    return 0;
  }

  /* set_rom_file_data() requires: size > 0 and size % 32 KiB == 0.
   * Truncate oversized inputs to MAXIMUM_ROM_SIZE, then round up to the next
   * 32 KiB boundary. */
  size_t copy_size = size > HARNESS_MAX_ROM_SIZE ? HARNESS_MAX_ROM_SIZE : size;
  size_t rom_size = ALIGN_UP(copy_size, MINIMUM_ROM_SIZE);
  if (rom_size > HARNESS_MAX_ROM_SIZE) {
    rom_size = HARNESS_MAX_ROM_SIZE;
  }

  /* Do NOT point init.rom at the libFuzzer buffer: get_cart_infos() may call
   * file_data_resize() (xrealloc) and the emulator takes ownership of the
   * pointer, freeing it in emulator_delete(). Use a heap buffer instead. */
  u8* rom = (u8*)malloc(rom_size);
  if (rom == NULL) {
    return 0;
  }
  memset(rom, 0, rom_size);
  memcpy(rom, data, copy_size);

  EmulatorInit init;
  ZERO_MEMORY(init);
  init.rom.data = rom;
  init.rom.size = rom_size;
  init.audio_frequency = HARNESS_AUDIO_FREQUENCY;
  init.audio_frames = HARNESS_AUDIO_FRAMES;
  init.random_seed = 0;
  init.builtin_palette = 0;
  init.force_dmg = FALSE;
  init.cgb_color_curve = CGB_COLOR_CURVE_NONE;

  Emulator* e = emulator_new(&init);

  /* Ownership: rom_size is always a positive multiple of 32 KiB, so
   * set_rom_file_data() always succeeds and assigns e->file_data = init.rom
   * before any later failure. emulator_new()'s error path calls
   * emulator_delete(), which frees that buffer (possibly reallocated by
   * file_data_resize()). Therefore `rom` must never be freed here: doing so
   * would be a double free. */
  if (e != NULL) {
    /* Execute a bounded amount of attacker-controlled ROM code / mapper
     * logic. emulator_run_until() also stops early when the audio buffer
     * fills, so this is a small, bounded number of instructions. */
    Ticks until_ticks = emulator_get_ticks(e) + 2 * PPU_FRAME_TICKS;
    emulator_run_until(e, until_ticks);
    emulator_delete(e);
  }

  return 0;
}
