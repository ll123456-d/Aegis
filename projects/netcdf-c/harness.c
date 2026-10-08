/*
 * VulnPilot fuzz harness —— netCDF-C (Unidata/netcdf-c)
 *
 * Target functions (rank 1 + rank 2 from target_functions.json merged into a single harness):
 *
 *   int nc_open_mem(const char *path, int mode, size_t size, void *memory, int *ncidp)
 *       libdispatch/dfile.c:806
 *        Parse an attacker-controlled byte stream directly as a netCDF dataset, internally via
 *       NC_open → NC_infermodel → check_file_type → NC_interpret_magic_number
 *       do format sniffing; the classic branch goes directly to the CDF header parsing chain.
 *       v1h_get_NC / v1h_get_NC_string / v1h_get_size_t / NC_computeshapes。
 *
 *   int nc_get_vara(int ncid, int varid, const size_t *startp,
 *                   const size_t *countp, void *ip)
 *       libdispatch/dvarget.c:746
 *       Read data area, via NC_get_vara → NC3_get_vara(libsrc/nc3dispatch.c:117)
 *        Touches ncx_getn_* and the memcpy(value, gsp->pos, nget) at v1hpg.c:720,
 *       This is the key node of the trust chain "file header length field → copy length".
 *        The repository's own fuzz/fuzz_open.c calls nc_close immediately after open succeeds,
 *        Read path has no coverage at all; this harness fills this gap.
 *
 * Covered sinks: NC_open / NC_infermodel / check_file_type / NC_interpret_magic_number
 *              / v1h_get_NC / v1h_get_NC_string / v1h_get_size_t / NC_computeshapes
 *              / NC_get_vara / NC3_get_vara / ncx_getn_* / v1h_get_NC_attrV(memcpy)
 *
 * Build: done by Environment Agent (linking libnetcdf + -lFuzzingEngine).
 *        This file only needs the include/ directory to pass syntax and object compilation checks.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include <netcdf.h>
#include <netcdf_mem.h>

/*
 * include/ncdispatch.h:38 defines MAGIC_NUMBER_LEN == 8。
 * dfile.c:810 requires size >= MAGIC_NUMBER_LEN, otherwise directly returns NC_EINVAL,
 * Does not enter any parsing path at all. This constant belongs to an internal header; the public header does not export it, so it is defined locally.
 */
#ifndef MAGIC_NUMBER_LEN
#define MAGIC_NUMBER_LEN 8u
#endif

/* ---- Per-iteration resource cap: prevent fuzz slowdown / OOM from malicious length fields ---- */
#define VP_MAX_VARS        16           /* maximum number of variables traversed per round */
#define VP_MAX_ATTS        8            /* maximum number of attributes traversed per variable */
#define VP_MAX_DIMS        32           /* Maximum dimensions processed per variable (NC_MAX_VAR_DIMS=1024, skipped if exceeded) */
#define VP_MAX_READ_BYTES  (1 << 16)    /* single read limit 64 KiB */
#define VP_MAX_TOTAL_BYTES (1 << 18)    /* per-iteration cumulative read limit 256 KiB */

/*
 * Dataset path: must be a local placeholder path without URL scheme.
 * Passing http://, s3://, file://, etc. will make NC_infermodel choose DAP/S3 backend
 * Also initiates real network requests，making fuzz non-deterministic。Keep consistent with the repository's existing fuzz/fuzz_open.c。
 */
static const char VP_PATH[] = "/tmp/fuzz.nc";

/* Get element size of netCDF type; fall back to built-in type table if nc_inq_type fails. */
static size_t
vp_typesize(int ncid, nc_type xtype)
{
    size_t ts = 0;

    if (nc_inq_type(ncid, xtype, NULL, &ts) == NC_NOERR && ts > 0)
        return ts;

    switch (xtype) {
    case NC_BYTE:
    case NC_CHAR:
    case NC_UBYTE:
        return 1;
    case NC_SHORT:
    case NC_USHORT:
        return 2;
    case NC_INT:
    case NC_UINT:
    case NC_FLOAT:
        return 4;
    case NC_INT64:
    case NC_UINT64:
    case NC_DOUBLE:
        return 8;
    default:
        return 0;
    }
}

/*
 * Read the variable's attributes (nc_get_att path).
 * Attribute names and lengths both come from the file and are attacker-controlled values, so lengths must be strictly validated,
 * Never pass an "undersized" buffer to the library (netCDF's C API does not check the caller's buffer size,
 * Insufficient buffer becomes an out-of-bounds write in the harness itself, polluting fuzz results).
 */
static void
vp_probe_atts(int ncid, int varid)
{
    int natts = 0;
    char name[NC_MAX_NAME + 1];

    if (nc_inq_varnatts(ncid, varid, &natts) != NC_NOERR || natts <= 0)
        return;
    if (natts > VP_MAX_ATTS)
        natts = VP_MAX_ATTS;

    for (int a = 0; a < natts; a++) {
        nc_type atype = NC_NAT;
        size_t alen = 0, ts, nbytes;
        void *buf;

        if (nc_inq_attname(ncid, varid, a, name) != NC_NOERR)
            continue;
        if (nc_inq_att(ncid, varid, name, &atype, &alen) != NC_NOERR)
            continue;
        if (atype == NC_NAT || atype == NC_STRING)
            continue;               /* NC_STRING requires nc_free_string; skip to avoid leak */
        if (alen == 0)
            continue;

        ts = vp_typesize(ncid, atype);
        if (ts == 0 || alen > (size_t)VP_MAX_READ_BYTES / ts)
            continue;               /* Overflow/oversize protection: rather not read than provide an insufficient buffer */
        nbytes = alen * ts;

        buf = malloc(nbytes);
        if (buf == NULL)
            continue;
        (void)nc_get_att(ncid, varid, name, buf);
        free(buf);
    }
}

/*
 * Probe a single variable。
 * Read strategy (two complementary forms alternate, depending on the variable's actual byte count):
 *   1) Read small variables in full   —— count = length of each dimension, covering contiguous memcpy / ncx_getn_* batch conversion path
 *   2) Large variable single element —— count = 1，start takes first or last element（determined by input byte），
 *                      Buffer only needs one element size, still covers offset/length calculation and bounds-checking paths
 * In both cases the buffer is allocated according to the actual number of bytes the library needs, avoiding out-of-bounds access in the harness itself.
 */
static void
vp_probe_var(int ncid, int varid, const uint8_t *data, size_t size, size_t *budget)
{
    nc_type xtype = NC_NAT;
    int ndims = 0, nattsp = 0;
    char vname[NC_MAX_NAME + 1];
    int dimids[VP_MAX_DIMS];
    size_t dimlen[VP_MAX_DIMS];
    size_t start[VP_MAX_DIMS];
    size_t count[VP_MAX_DIMS];
    size_t total = 1, ts, fullbytes, nbytes;
    void *buf;

    /* First use nc_inq_varndims to get the number of dimensions, then verify it fits in a stack array before fetching dimids */
    if (nc_inq_varndims(ncid, varid, &ndims) != NC_NOERR)
        return;
    if (ndims < 0 || ndims > VP_MAX_DIMS)
        return;
    if (nc_inq_var(ncid, varid, vname, &xtype, &ndims, dimids, &nattsp) != NC_NOERR)
        return;

    vp_probe_atts(ncid, varid);

    if (xtype == NC_NAT || xtype == NC_STRING)
        return;

    ts = vp_typesize(ncid, xtype);
    if (ts == 0)
        return;

    for (int d = 0; d < ndims; d++) {
        if (nc_inq_dimlen(ncid, dimids[d], &dimlen[d]) != NC_NOERR)
            return;
        if (dimlen[d] == 0)
            return;                     /* empty variable: no readable elements */
        if (total > SIZE_MAX / dimlen[d])
            return;                     /* shape product overflow protection */
        total *= dimlen[d];
    }
    if (total > SIZE_MAX / ts)
        return;
    fullbytes = total * ts;

    if (fullbytes > 0 && fullbytes <= (size_t)VP_MAX_READ_BYTES && fullbytes <= *budget) {
        for (int d = 0; d < ndims; d++) {
            start[d] = 0;
            count[d] = dimlen[d];
        }
        nbytes = fullbytes;
        *budget -= fullbytes;
    } else {
        for (int d = 0; d < ndims; d++) {
            uint8_t sel = ((size_t)d < size) ? data[d] : 0;
            start[d] = (sel & 1u) ? (dimlen[d] - 1u) : 0u;
            count[d] = 1;
        }
        nbytes = ts;
    }

    buf = malloc(nbytes);
    if (buf == NULL)
        return;
    if (ndims == 0)
        (void)nc_get_var(ncid, varid, buf);          /* scalar variables have no start/count semantics */
    else
        (void)nc_get_vara(ncid, varid, start, count, buf);
    free(buf);
}

/* iterate over dataset: variable + attribute */
static void
vp_probe_dataset(int ncid, const uint8_t *data, size_t size)
{
    int nvars = 0, first, n;
    size_t budget = (size_t)VP_MAX_TOTAL_BYTES;

    if (nc_inq_nvars(ncid, &nvars) != NC_NOERR || nvars <= 0)
        return;

    /* Use the last byte of input to choose the starting variable, giving all variables equal coverage opportunity (rather than always touching only the first few). */
    first = (size > 0) ? (int)(data[size - 1] % (unsigned)nvars) : 0;
    n = (nvars < VP_MAX_VARS) ? nvars : VP_MAX_VARS;

    for (int i = 0; i < n; i++) {
        int varid = (first + i) % nvars;
        vp_probe_var(ncid, varid, data, size, &budget);
        if (budget == 0)
            break;
    }
}

/*
 * one-time initialization。
 * netCDF classic path does not require library-level prerequisite state (documented in target_functions.json
 * "no global initialization"), therefore here 【deliberately do not call】 nc_initialize():
 * It loads plugins and DAP/S3 network backends, introducing nondeterminism and real network requests into fuzz.
 */
int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    return 0;
}

/* fuzz entry：shared by libFuzzer / AFL++ */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    void *mem;
    int ncid = -1;

    /* dfile.c:810: size < MAGIC_NUMBER_LEN directly NC_EINVAL, cannot enter any parsing */
    if (data == NULL || size < (size_t)MAGIC_NUMBER_LEN)
        return 0;

    /*
     * Copy one to the heap and have nc_open_mem hold it:
     *  - nc_open_mem references the buffer with NC_MEMIO_LOCKED semantics until nc_close,
     *    and under LOCKED the library does not free it, so this harness is responsible for free;
     *  - Also avoid passing the fuzz engine's input buffer directly to the library.
     * mode must be 0: dfile.c:812 directly returns NC_EINVAL for NC_WRITE/NC_MMAP.
     */
    mem = malloc(size);
    if (mem == NULL)
        return 0;
    memcpy(mem, data, size);

    if (nc_open_mem(VP_PATH, 0, size, mem, &ncid) == NC_NOERR) {
        vp_probe_dataset(ncid, data, size);
        (void)nc_close(ncid);
    }

    free(mem);
    return 0;
}
