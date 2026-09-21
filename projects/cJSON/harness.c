/*
 * <system> fuzz harness for cJSON 1.7.19
 *
 * Targets (from target_functions.json):
 *   rank 1: cJSON_ParseWithLengthOpts   -- core JSON parser, direct buffer
 *   rank 2: cJSON_Minify                -- in-place minifier (writable buffer)
 *   rank 3: cJSONUtils_GetPointer       -- RFC6901 JSON Pointer lookup
 *   rank 4: cJSONUtils_ApplyPatches     -- RFC6902 JSON Patch apply
 *   rank 5: cJSONUtils_MergePatch       -- RFC7396 JSON Merge Patch
 *
 * Input layout:
 *   data[0]      = flags byte
 *                    bit0 (0x01): also run cJSON_PrintUnformatted after parse
 *                    bit1 (0x02): also run cJSON_Minify on a writable copy
 *                    bit2 (0x04): also run the cJSON_Utils family
 *   data[1..]    = data region, split at the first 0x00 byte into:
 *                    obj_json  : data[1 .. first_nul)
 *                    util_json : data[first_nul+1 .. size)
 *
 * The core parse (rank 1) is ALWAYS executed; flags only gate extra paths.
 */

#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#include "cJSON.h"
#include "cJSON_Utils.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

/* Optional one-time setup. cJSON uses a global_hooks default of
 * malloc/free/realloc; reset it explicitly so a prior test binary or
 * external hook override cannot change allocation behaviour. */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    cJSON_InitHooks(NULL);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    size_t i;
    size_t obj_len;
    size_t util_off;
    size_t util_len;
    unsigned char flags;
    cJSON *object;
    cJSON *object2;
    cJSON *parsed_util;
    cJSON *merged;

    if (size < 2)
    {
        return 0;
    }

    flags = data[0];

    /* Split the data region at the first NUL byte. */
    obj_len = size - 1;
    util_off = 0;
    util_len = 0;
    for (i = 1; i < size; i++)
    {
        if (data[i] == 0)
        {
            obj_len = i - 1;
            util_off = i + 1;
            util_len = size - i - 1;
            break;
        }
    }

    if (obj_len == 0)
    {
        return 0;
    }

    /* ---- rank 1: cJSON_ParseWithLengthOpts (always executed) ---- */
    object = cJSON_ParseWithLengthOpts((const char*)data + 1, obj_len, NULL, 0);
    if (object != NULL)
    {
        if (flags & 0x01)
        {
            char *printed = cJSON_PrintUnformatted(object);
            if (printed != NULL)
            {
                free(printed);
            }
        }

        /* ---- rank 3/4/5: cJSON_Utils family ---- */
        if ((flags & 0x04) && (util_len > 0))
        {
            char *util_str = (char*)malloc(util_len + 1);
            if (util_str != NULL)
            {
                memcpy(util_str, data + util_off, util_len);
                util_str[util_len] = '\0';

                /* rank 3: GetPointer -- read-only traversal */
                (void)cJSONUtils_GetPointer(object, util_str);

                /* rank 4/5: parse the second segment as a patch document */
                parsed_util = cJSON_ParseWithLengthOpts(util_str, util_len, NULL, 0);
                if (parsed_util != NULL)
                {
                    /* rank 4: ApplyPatches -- mutates, so use a fresh copy */
                    object2 = cJSON_Duplicate(object, 1);
                    if (object2 != NULL)
                    {
                        (void)cJSONUtils_ApplyPatches(object2, parsed_util);
                        cJSON_Delete(object2);
                    }

                    /* rank 5: MergePatch -- returns new root; may consume target */
                    object2 = cJSON_Duplicate(object, 1);
                    if (object2 != NULL)
                    {
                        merged = cJSONUtils_MergePatch(object2, parsed_util);
                        if (merged != NULL)
                        {
                            cJSON_Delete(merged);
                        }
                        /* if merged == NULL, merge_patch already freed object2 */
                    }
                }
                cJSON_Delete(parsed_util);

                free(util_str);
            }
        }

        cJSON_Delete(object);
    }

    /* ---- rank 2: cJSON_Minify (writable, NUL-terminated copy) ---- */
    if (flags & 0x02)
    {
        unsigned char *copied = (unsigned char*)malloc(obj_len + 1);
        if (copied != NULL)
        {
            memcpy(copied, data + 1, obj_len);
            copied[obj_len] = '\0';
            cJSON_Minify((char*)copied);
            free(copied);
        }
    }

    return 0;
}

#ifdef __cplusplus
}
#endif
