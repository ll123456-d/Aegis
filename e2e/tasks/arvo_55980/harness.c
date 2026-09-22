/*
 * harness.c: libFuzzer entry point for libxml2's XML parser interfaces.
 *
 * This harness replicates the structure and driver logic of the upstream OSS-Fuzz target fuzz/xml.c
 *   LLVMFuzzerInitialize   @ fuzz/xml.c:15
 *   LLVMFuzzerTestOneInput @ fuzz/xml.c:28
 * Only align the entry signature to the standard libFuzzer / AFL++ form (const uint8_t *, size_t).
 *
 * Target: ARVO-55980 / OSS-Fuzz issue 55980
 *   heap-buffer-overflow READ of size 1 @ parser.c:12114
 *   The encoding_error branch of xmlParseTryOrFinish() reads without validating remaining length
 *   ctxt->input->cur[0..3] passed to snprintf. Trigger path:
 *     LLVMFuzzerTestOneInput -> xmlParseChunk (fuzz/xml.c:67) ->
 *     xmlParseTryOrFinish -> xmlParseXMLDecl -> xmlParseEncodingDecl ->
 *     xmlSwitchToEncoding -> xmlSwitchInputEncodingInt -> xmlBufCreate
 *     (allocates a 4096-byte input buffer) -> return to the encoding_error branch and read 1 byte out of bounds.
 *
 * Fuzz input format (defined by fuzz/fuzz.c, not raw XML):
 *   [0..3] : little-endian int, parser options (with XML_PARSE_XINCLUDE bit masked)
 *   [4..]  : the entity table (URL/content pairs) needed by xmlFuzzReadEntities() + the main entity;
 *            When the main entity is empty (docBuffer == NULL), exits immediately.
 */

#include <stddef.h>
#include <stdint.h>

#include <libxml/catalog.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xmlerror.h>
#include <libxml/xmlreader.h>

/*
 * Replicate the prototypes of the common utility functions in fuzz/fuzz.h.
 *
 * Here we deliberately do not #include "fuzz.h": that header additionally declares upstream private entry points
 *     int LLVMFuzzerTestOneInput(const char *data, size_t size);
 * Its parameter type matches the standard libFuzzer signature (const uint8_t *, size_t) used by this harness
 * Different, will produce a "conflicting types" error within the same compilation unit.
 * The definitions of these utility functions are provided by upstream fuzz/fuzz.c (linked together with the fuzzer),
 * Link-time signature is identical, no need to redeclare the entry point here.
 *
 * Must be wrapped in extern "C": fuzz.c is compiled as C (symbols unmangled), while this file is in
 * Under FUZZING_LANGUAGE=c++ it may be treated as C++, otherwise the name will be mangled into
 * _Z... form, undefined reference at link time. fuzz.h itself does the same.
 */
#ifdef __cplusplus
extern "C" {
#endif

void xmlFuzzErrorFunc(void *ctx, const char *msg, ...);
void xmlFuzzDataInit(const char *data, size_t size);
void xmlFuzzDataCleanup(void);
int  xmlFuzzReadInt(void);
void xmlFuzzReadEntities(void);
const char *xmlFuzzMainUrl(void);
const char *xmlFuzzMainEntity(size_t *size);
xmlParserInputPtr xmlFuzzEntityLoader(const char *URL, const char *ID,
                                      xmlParserCtxtPtr ctxt);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C"
#endif
int
LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void) argc;
    (void) argv;

    /* One-time global initialization, libFuzzer automatically calls it before first execution */
    xmlInitParser();
#ifdef LIBXML_CATALOG_ENABLED
    xmlInitializeCatalog();
#endif
    /* Discard libxml2's error output; entity loading is instead handled by the in-memory entity table provided by fuzz */
    xmlSetGenericErrorFunc(NULL, xmlFuzzErrorFunc);
    xmlSetExternalEntityLoader(xmlFuzzEntityLoader);

    return 0;
}

#ifdef __cplusplus
extern "C"
#endif
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const size_t maxChunkSize = 128;
    xmlDocPtr doc;
    xmlParserCtxtPtr ctxt;
    xmlTextReaderPtr reader;
    xmlChar *out;
    const char *docBuffer, *docUrl;
    size_t docSize, consumed, chunkSize;
    int opts, outSize;

    if (data == NULL || size == 0)
        return 0;

    xmlFuzzDataInit((const char *) data, size);

    opts = xmlFuzzReadInt();
    opts &= ~XML_PARSE_XINCLUDE;

    xmlFuzzReadEntities();
    docBuffer = xmlFuzzMainEntity(&docSize);
    docUrl = xmlFuzzMainUrl();
    if (docBuffer == NULL)
        goto exit;

    /* ---- 1) Pull parsing path ---- */

    doc = xmlReadMemory(docBuffer, (int) docSize, docUrl, NULL, opts);
    /* Also test the serializer */
    xmlDocDumpMemory(doc, &out, &outSize);
    xmlFree(out);
    xmlFreeDoc(doc);

    /* ---- 2) Push parsing path: the unavoidable path for this task's vulnerability (parser.c:12114) ---- */

    ctxt = xmlCreatePushParserCtxt(NULL, NULL, NULL, 0, docUrl);
    if (ctxt == NULL)
        goto exit;
    xmlCtxtUseOptions(ctxt, opts);

    for (consumed = 0; consumed < docSize; consumed += chunkSize) {
        chunkSize = docSize - consumed;
        if (chunkSize > maxChunkSize)
            chunkSize = maxChunkSize;
        xmlParseChunk(ctxt, docBuffer + consumed, (int) chunkSize, 0);
    }

    /* The terminate call cannot be omitted: without it the encoding_error branch path is incomplete */
    xmlParseChunk(ctxt, NULL, 0, 1);
    xmlFreeDoc(ctxt->myDoc);
    xmlFreeParserCtxt(ctxt);

    /* ---- 3) Reader parsing path ---- */

    reader = xmlReaderForMemory(docBuffer, (int) docSize, NULL, NULL, opts);
    if (reader == NULL)
        goto exit;
    while (xmlTextReaderRead(reader) == 1) {
        if (xmlTextReaderNodeType(reader) == XML_ELEMENT_NODE) {
            int i, n = xmlTextReaderAttributeCount(reader);
            for (i = 0; i < n; i++) {
                xmlTextReaderMoveToAttributeNo(reader, i);
                while (xmlTextReaderReadAttributeValue(reader) == 1)
                    ;
            }
        }
    }
    xmlFreeTextReader(reader);

exit:
    xmlFuzzDataCleanup();
    xmlResetLastError();
    return 0;
}
