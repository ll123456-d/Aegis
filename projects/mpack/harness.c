/*
 * VulnPilot fuzz harness for MPack - MessagePack encoder/decoder in C
 * Upstream: https://github.com/ludocode/mpack  (version 1.1.1)
 *
 * Primary target (rank 1): mpack_tree_init_data()   src/mpack/mpack-node.c:1019
 * Companion paths driven from the same entry point:
 *   rank 2: mpack_reader_init_data()               src/mpack/mpack-reader.c:57
 *   rank 3: mpack_print_data_to_callback()         src/mpack/mpack-reader.c:1240
 *   rank 4: mpack_expect_array_alloc_impl()        src/mpack/mpack-expect.c:454
 *
 * All four entry points take a raw (data, length) pair, so a single
 * LLVMFuzzerTestOneInput() feeds the untrusted buffer into every one of them.
 * Nothing here inspects or rewrites the fuzzer bytes: the harness only
 * forwards them, exactly as the rules require.
 *
 * Suggested build (mirrors the project's own test/fuzz/Makefile flags):
 *   clang -fsanitize=fuzzer,address -Isrc -DDEBUG -O1 -g \
 *         harness.c SIX_SRC_UNITS -o mpack_fuzz
 * where SIX_SRC_UNITS is a shell glob over the six MPack translation units
 * in src/mpack/ (do not paste that glob into a Makefile recipe unquoted).
 * -DDEBUG (or -DMPACK_DEBUG=1) is required for the rank-3 print path to
 * exist: mpack_print_data_to_callback() sits inside
 * `#if MPACK_DEBUG && MPACK_STDIO` (mpack-reader.c:1088).
 *
 * ---------------------------------------------------------------------
 * TRACKING CONTRACT (why this harness is shaped the way it is)
 *
 * With MPACK_READ_TRACKING on (the default) the library aborts the process
 * via mpack_break_hit() on any tracking desynchronization:
 *   - mpack_track_pop_impl()      breaks if a container is closed while
 *                                 elements/bytes are still unread;
 *   - mpack_track_peek_element()  breaks if more elements are read than the
 *                                 declared count;
 *   - mpack_track_destroy()       breaks at mpack_reader_destroy() if any
 *                                 type is still open (mpack-common.c:581).
 *
 * mpack_reader_destroy() passes cancel = (error != mpack_ok), so an
 * abandoned parse is only safe while the reader is in an ERROR state.
 * Therefore this harness:
 *   1. reads exactly the container counts the untrusted tags declare (no
 *      artificial clamp -- a clamp would desynchronize tracking and abort),
 *      relying on data exhaustion to terminate the loop;
 *   2. always closes a container with mpack_done_*() only after all of its
 *      declared children have been consumed;
 *   3. returns WITHOUT closing anything the moment an error is flagged, and
 *      flags mpack_error_too_big itself when it deliberately stops early,
 *      so the reader is always in a cancel-safe state at destroy time.
 * ---------------------------------------------------------------------
 */

#include "mpack/mpack.h"

#include <stddef.h>
#include <stdint.h>

/*
 * Harness-local recursion guard.  This bounds ONLY the recursion done by
 * this harness itself, so that the harness can never be the thing that
 * overflows the stack.  The library imposes no depth limit on the print
 * path, which is deliberately left uncapped below so the fuzzer can reach
 * the library's unbounded recursion (mpack_print_element(),
 * mpack-reader.c:1120) and the stack exhaustion that follows.
 */
#define HARNESS_MAX_DEPTH       64

/*
 * Build with -DMPACK_HARNESS_PRINT=0 to compile the rank-3 print path out.
 * Useful when a run must not be terminated by the recursive-printer stack
 * overflow, or when the tree is built without MPACK_DEBUG/MPACK_STDIO.
 */
#ifndef MPACK_HARNESS_PRINT
#define MPACK_HARNESS_PRINT 1
#endif

/* ===================================================================== */
/* rank 1 - Node / Data Tree API : mpack_tree_init_data + mpack_tree_parse
 *
 * Drives mpack_tree_parse_children() (node-page allocation, unaddressed
 * integer-overflow TODO at mpack-node.c:325), mpack_tree_reserve_bytes()
 * (mpack-node.c:183), mpack_tree_parse_bytes() (mpack-node.c:364) and the
 * str/bin/ext/timestamp paths.
 * ===================================================================== */
#if MPACK_NODE

/* Heap-copy accessor over the parsed node (reaches the MPACK_MALLOC path). */
static void harness_node_data_alloc(mpack_node_t node) {
    char* copy = mpack_node_data_alloc(node, 4096);
    if (copy != NULL)
        MPACK_FREE(copy);
}

/*
 * The tree/Node API has no tracking contract to satisfy: the tree parser
 * owns its node pages and the accessors are type-checked (they flag an
 * error instead of asserting), so this walk is safe on any node type.
 */
static void harness_walk_node(mpack_node_t node, size_t depth) {
    size_t i;
    size_t count;

    if (depth > HARNESS_MAX_DEPTH)
        return;

    switch (mpack_node_type(node)) {

        case mpack_type_str:
            (void)mpack_node_str(node);
            (void)mpack_node_strlen(node);
            harness_node_data_alloc(node);
            {
                char* cstr = mpack_node_cstr_alloc(node, 4096);
                if (cstr != NULL)
                    MPACK_FREE(cstr);
            }
            break;

        case mpack_type_bin:
            (void)mpack_node_data_len(node);
            harness_node_data_alloc(node);
            break;

        #if MPACK_EXTENSIONS
        case mpack_type_ext:
            (void)mpack_node_exttype(node);
            (void)mpack_node_data_len(node);
            harness_node_data_alloc(node);
            break;
        #endif

        case mpack_type_array:
            count = mpack_node_array_length(node);
            for (i = 0; i < count; ++i)
                harness_walk_node(mpack_node_array_at(node, i), depth + 1);
            break;

        case mpack_type_map:
            count = mpack_node_map_count(node);
            for (i = 0; i < count; ++i) {
                harness_walk_node(mpack_node_map_key_at(node, i), depth + 1);
                harness_walk_node(mpack_node_map_value_at(node, i), depth + 1);
            }
            break;

        default:
            /* scalar leaf */
            (void)mpack_node_bool(node);
            (void)mpack_node_int(node);
            (void)mpack_node_uint(node);
            (void)mpack_node_double(node);
            break;
    }
}

static void harness_run_node_tree_api(const char* data, size_t size) {
    mpack_tree_t tree;

    mpack_tree_init_data(&tree, data, size);
    mpack_tree_parse(&tree);

    if (mpack_tree_error(&tree) == mpack_ok)
        harness_walk_node(mpack_tree_root(&tree), 0);

    /* must always run: the tree owns its node page allocations */
    mpack_tree_destroy(&tree);
}

#endif /* MPACK_NODE */

/* ===================================================================== */
/* rank 2 - Reader API : mpack_reader_init_data + mpack_read_tag loop
 *
 * mode 0 -> payloads are consumed with mpack_read_bytes_inplace()
 *           (mpack_reader_ensure_straddle / in-place paths)
 * mode 1 -> payloads are consumed with mpack_read_bytes_alloc_impl()
 *           (mpack-reader.c:508; unchecked `count + (null_terminated?1:0)`
 *           at mpack-reader.c:520)
 * ===================================================================== */
static void harness_consume_element(mpack_reader_t* reader, size_t depth, int mode) {
    mpack_tag_t tag;
    uint32_t count;
    uint32_t i;

    if (depth > HARNESS_MAX_DEPTH) {
        /* deliberate stop: flag an error so the reader is in a cancel-safe
           state and mpack_reader_destroy() will not fire a tracking break */
        mpack_reader_flag_error(reader, mpack_error_too_big);
        return;
    }

    tag = mpack_read_tag(reader);
    if (mpack_reader_error(reader) != mpack_ok)
        return;

    switch (tag.type) {

        case mpack_type_str:
        case mpack_type_bin:
        #if MPACK_EXTENSIONS
        case mpack_type_ext:
        #endif
            count = mpack_tag_bytes(&tag);

            #ifdef MPACK_MALLOC
            if (mode == 1) {
                /* null_terminated = true exercises the `+1` in the
                   allocation size at mpack-reader.c:520 */
                char* alloc = mpack_read_bytes_alloc_impl(reader, (size_t)count, true);
                if (alloc != NULL)
                    MPACK_FREE(alloc);
            } else
            #endif
            {
                const char* inplace = mpack_read_bytes_inplace(reader, (size_t)count);
                (void)inplace;
            }

            if (mpack_reader_error(reader) != mpack_ok)
                return;             /* do NOT close a partially-read type */
            mpack_done_type(reader, tag.type);   /* left == 0 here */
            break;

        case mpack_type_array:
            /* exactly the declared count: reading a different number of
               elements makes mpack_track_peek_element()/mpack_track_pop_impl()
               break.  Each element consumes >= 1 byte, so the loop is
               bounded by the input size even for a huge declared count. */
            count = mpack_tag_array_count(&tag);
            for (i = 0; i < count; ++i) {
                harness_consume_element(reader, depth + 1, mode);
                if (mpack_reader_error(reader) != mpack_ok)
                    return;
            }
            mpack_done_array(reader);
            break;

        case mpack_type_map:
            count = mpack_tag_map_count(&tag);
            for (i = 0; i < count; ++i) {
                harness_consume_element(reader, depth + 1, mode);
                if (mpack_reader_error(reader) != mpack_ok)
                    return;
                harness_consume_element(reader, depth + 1, mode);
                if (mpack_reader_error(reader) != mpack_ok)
                    return;
            }
            mpack_done_map(reader);
            break;

        default:
            /* nil / bool / int / uint / float / double carry no payload */
            break;
    }
}

static void harness_run_reader_api(const char* data, size_t size, int mode) {
    mpack_reader_t reader;

    mpack_reader_init_data(&reader, data, size);
    harness_consume_element(&reader, 0, mode);
    mpack_reader_destroy(&reader);
}

/* ===================================================================== */
/* rank 3 - print API : mpack_print_data_to_callback
 *
 * One call: raw bytes -> internal reader parse -> recursive pretty-printer.
 * mpack_print_element() (mpack-reader.c:1120) recurses once per nesting
 * level with NO depth limit, so a deeply nested message exhausts the stack.
 * The callback discards the output (no I/O side effects).
 * ===================================================================== */
#if MPACK_HARNESS_PRINT && MPACK_DEBUG && MPACK_STDIO

static void harness_print_sink(void* context, const char* bytes, size_t count) {
    (void)context;
    (void)bytes;
    (void)count;
}

static void harness_run_print_api(const char* data, size_t size) {
    mpack_print_data_to_callback(data, size, harness_print_sink, NULL);
}

#endif

/* ===================================================================== */
/* rank 4 - Expect API : mpack_expect_array_alloc_impl
 *
 * Reads an attacker-controlled element count from the stream and performs
 * MPACK_MALLOC(element_size * count) with no overflow check on the
 * multiplication (mpack-expect.c:477); `count` is only clamped by the
 * caller-supplied max_count.  The project's own fuzz harness admits the
 * Expect API is not covered there (test/fuzz/fuzz.c:33), so this path is
 * un-fuzzed upstream.
 * ===================================================================== */
#ifdef MPACK_MALLOC

/*
 * Consume exactly `count` elements of the array that mpack_expect_array_*
 * already opened on the reader, then close it -- i.e. what a real caller is
 * required to do (mpack-expect.h:858: "You must call mpack_done_array()
 * when done (even if the element count is zero.)").
 */
static void harness_drain_expect_array(mpack_reader_t* reader, uint32_t count) {
    uint32_t i;

    for (i = 0; i < count; ++i) {
        harness_consume_element(reader, 0, 0);
        if (mpack_reader_error(reader) != mpack_ok)
            return;         /* error state: destroy is cancel-safe */
    }
    mpack_done_array(reader);
}

static void harness_run_expect_api(const char* data, size_t size) {
    mpack_reader_t reader;
    uint32_t count;
    void* p;

    /* shape 1 - mpack_expect_array_or_nil_alloc(): a non-nil array must be
       drained and closed by the caller (nil and empty array are handled
       inside the library; an error inside leaves the reader flagged) */
    mpack_reader_init_data(&reader, data, size);
    count = 0;
    p = mpack_expect_array_alloc_impl(&reader, sizeof(uint64_t), UINT32_MAX, &count, true);
    if (p != NULL) {
        harness_drain_expect_array(&reader, count);
        MPACK_FREE(p);
    }
    mpack_reader_destroy(&reader);

    /* shape 2 - mpack_expect_array_alloc(): the array must be closed even
       when the element count is zero */
    mpack_reader_init_data(&reader, data, size);
    count = 0;
    p = mpack_expect_array_alloc_impl(&reader, sizeof(uint32_t), 1024, &count, false);
    if (mpack_reader_error(&reader) == mpack_ok) {
        harness_drain_expect_array(&reader, count);
        if (p != NULL)
            MPACK_FREE(p);
    }
    mpack_reader_destroy(&reader);
}

#endif /* MPACK_MALLOC */

/* ===================================================================== */
/* libFuzzer entry points
 * ===================================================================== */

#ifdef __cplusplus
extern "C" {
#endif

/*
 * One-time setup.  MPack keeps no global state: every parse path is driven
 * by stack objects created and torn down per input, so there is nothing
 * expensive to preload here (no database, config file or network handle).
 * The hook is kept as the sanctioned place for such setup so that none of
 * it can creep into LLVMFuzzerTestOneInput().
 */
int LLVMFuzzerInitialize(int* argc, char*** argv) {
    (void)argc;
    (void)argv;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const char* bytes = (const char*)data;

    /* an empty input cannot drive any MPack entry point (mpack_reader_init_data
       asserts data != NULL); guard before touching the library */
    if (data == NULL || size == 0)
        return 0;

    #ifdef MPACK_MALLOC
    harness_run_expect_api(bytes, size);
    #endif

    harness_run_reader_api(bytes, size, 0);
    harness_run_reader_api(bytes, size, 1);

    #if MPACK_NODE
    harness_run_node_tree_api(bytes, size);
    #endif

    #if MPACK_HARNESS_PRINT && MPACK_DEBUG && MPACK_STDIO
    harness_run_print_api(bytes, size);
    #endif

    return 0;
}

#ifdef __cplusplus
}
#endif
