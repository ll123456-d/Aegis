/*
 * nDPI fuzz harness for the core packet-processing entry point:
 *
 *   ndpi_protocol ndpi_detection_process_packet(
 *       struct ndpi_detection_module_struct *ndpi_str,
 *       struct ndpi_flow_struct *flow,
 *       const unsigned char *packet_data,
 *       const unsigned short packetlen,
 *       const u_int64_t current_time_ms,
 *       struct ndpi_flow_input_info *input_info)
 *
 * Flow of each input:
 *   1. clamp fuzz size to unsigned short (packetlen <= UINT16_MAX)
 *   2. run ndpi_detection_process_packet() -> drives all 263 protocol dissectors
 *   3. run ndpi_detection_giveup() -> finalize classification
 *   4. serialize the result with ndpi_dpi2json() (covers serialization sink)
 *   5. ndpi_free_flow_data() to release per-flow allocations
 *
 * Global module / serializer state is set up once in LLVMFuzzerInitialize.
 * The pattern mirrors the upstream fuzz/fuzz_process_packet.c harness.
 */

#include "ndpi_api.h"
#include "fuzz_common_code.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

/* Global nDPI detection module, initialized once (expensive setup:
 * loading public_suffix_list.dat, lists/, protocols, fingerprints...). */
static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_flow_struct ndpi_flow;
static ndpi_serializer json_serializer = {};
static ndpi_serializer csv_serializer = {};

/* Directory that contains the nDPI config files (public_suffix_list.dat,
 * lists/, *.txt, *.csv). Derived from argv[0] like the upstream harness. */
static char *path = NULL;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;

  if (path == NULL) {
    if (argv != NULL && *argv != NULL && (*argv)[0] != NULL) {
      path = dirname(strdup((*argv)[0])); /* No errors; no free! */
    } else {
      path = strdup(".");
    }
  }

  if (ndpi_info_mod == NULL) {
    fuzz_init_detection_module(&ndpi_info_mod, NULL, path);
    ndpi_init_serializer(&json_serializer, ndpi_serialization_format_json);
    ndpi_init_serializer(&csv_serializer, ndpi_serialization_format_csv);
  }

  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Data == NULL || Size == 0) {
    return 0;
  }

  /* Defensive re-init in case LLVMFuzzerInitialize was skipped. */
  if (ndpi_info_mod == NULL) {
    fuzz_init_detection_module(&ndpi_info_mod, NULL, path);
    ndpi_init_serializer(&json_serializer, ndpi_serialization_format_json);
    ndpi_init_serializer(&csv_serializer, ndpi_serialization_format_csv);
  }

  /* packetlen is an unsigned short: clamp the fuzz input size. */
  unsigned short packetlen = (Size > UINT16_MAX) ? UINT16_MAX : (unsigned short)Size;

  memset(&ndpi_flow, 0, SIZEOF_FLOW_STRUCT);

  ndpi_protocol detected_protocol =
      ndpi_detection_process_packet(ndpi_info_mod, &ndpi_flow, Data, packetlen, 0, NULL);
  detected_protocol = ndpi_detection_giveup(ndpi_info_mod, &ndpi_flow);

  ndpi_reset_serializer(&json_serializer);
  ndpi_reset_serializer(&csv_serializer);
  ndpi_dpi2json(ndpi_info_mod, &ndpi_flow, detected_protocol, &json_serializer);
  ndpi_dpi2json(ndpi_info_mod, &ndpi_flow, detected_protocol, &csv_serializer);

  ndpi_free_flow_data(&ndpi_flow);

  return 0;
}
