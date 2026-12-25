//
// libFuzzer harness for Mini-XML (mxml) v4.0.5
//
// Coverage targets (ranked by target_functions.json):
//   1. mxmlLoadString  —— in-memory string parsing entry point (rank 1)
//   2. mxmlLoadIO      —— streaming parsing entry point, covers UTF-8/UTF-16 BOM detection, entity resolution,
//                         bad XML cleanup path, embedded NUL/binary input (rank 2)
//   4. mxmlIndexNew    —— builds an index over the parsed tree, triggering the index_sort recursive quicksort
//                         (stack overflow risk) and index_compare/index_find's
//                         strcmp comparison path (rank 4)
//   (also covers mxmlSaveAllocString serialization)
//
// Parse entry aggregates into the mxml_load_data main loop, covering mxml_getc / mxml_parse_element /
// Internal sinks such as mxml_get_entity / _mxml_entity_value.
//

#include "mxml.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

//
// fuzz input stream source: io_cb copies bytes from (data, size)
//

typedef struct
{
  const uint8_t *data;                   // fuzz input buffer
  size_t         size;                   // fuzz input length
  size_t         pos;                    // current read offset
} fuzz_source_t;

static size_t                             // O - actual number of bytes copied (0 = EOF)
fuzz_io_cb(void *cbdata,                  // I - pointer to fuzz_source_t
           void *buffer,                  // O - output buffer
           size_t bytes)                  // I - number of bytes requested to read
{
  fuzz_source_t *src = (fuzz_source_t *)cbdata;
  size_t         n;

  if (bytes == 0)
    return (0);

  // Compute remaining readable bytes
  n = src->size - src->pos;
  if (n > bytes)
    n = bytes;

  if (n > 0)
  {
    memcpy(buffer, src->data + src->pos, n);
    src->pos += n;
  }

  return (n);
}

//
// Error callback: suppress parse errors from flooding stderr (fuzzing produces massive erroneous input)
//

static void
fuzz_err_cb(void *cbdata, const char *message)
{
  (void)cbdata;
  (void)message;
}

//
// Global options: created once in LLVMFuzzerInitialize, reused for the entire fuzz session
//

static mxml_options_t *g_options = NULL;

//
// 'exercise_tree()' - performs index + lookup + serialization on a parsed XML tree,
//                     covers mxmlIndexNew/index_sort/index_find and the save path.
//
// elem_buf/attr_buf/value_buf are derived from fuzz bytes (guaranteed NUL-terminated).
//

static void
exercise_tree(mxml_node_t     *tree,
              const char      *elem_buf,
              const char      *attr_buf,
              const char      *value_buf)
{
  mxml_index_t *ind;
  mxml_node_t  *node;
  char         *out;

  if (!tree)
    return;

  // --- Index 1: all elements, sorted by element name ---
  // Cover index_sort recursive quicksort (risk of deep recursion stack with deep/massive nodes).
  // Note: when !element && !attr, mxmlIndexNew adds the root node directly to the index array,
  // If the root is a non-element node (e.g., <?xml?> declaration), index_compare reads on that node
  // value.element.name —— exactly the path to be fuzzed.
  ind = mxmlIndexNew(tree, NULL, NULL);
  if (ind)
  {
    // Enumerate the entire index, covering index traversal
    for (node = mxmlIndexReset(ind); node; node = mxmlIndexEnum(ind))
      mxmlGetType(node);

    // Binary search (element match, value passed as NULL —— a safe combination for an index without attrs)
    mxmlIndexFind(ind, elem_buf, NULL);

    mxmlIndexDelete(ind);
  }

  // --- Index 2: index built from fuzz-derived attribute names ---
  // Cover the attribute value comparison path of index_compare; if the element lacks that attribute then
  // mxmlElementGetAttr returns NULL, which may trigger a strcmp(NULL,...) risk point.
  if (attr_buf && *attr_buf)
  {
    ind = mxmlIndexNew(tree, NULL, attr_buf);
    if (ind)
    {
      // Index with attr: can safely pass value for attribute value lookup, covering the index_find attribute branch
      if (value_buf)
        mxmlIndexFind(ind, NULL, value_buf);
      mxmlIndexDelete(ind);
    }
  }

  // --- Index 3: index built from fuzz-derived element name + attribute name combinations ---
  if (elem_buf && *elem_buf && attr_buf && *attr_buf)
  {
    ind = mxmlIndexNew(tree, elem_buf, attr_buf);
    if (ind)
    {
      mxmlIndexGetCount(ind);
      mxmlIndexDelete(ind);
    }
  }

  // --- Fix common attribute names into the index: increases the probability of hitting comparison paths where some elements lack attributes ---
  ind = mxmlIndexNew(tree, NULL, "id");
  if (ind)
    mxmlIndexDelete(ind);
  ind = mxmlIndexNew(tree, NULL, "type");
  if (ind)
    mxmlIndexDelete(ind);

  // --- Serialization output, covering the mxml_write_node/mxml_write_string paths ---
  out = mxmlSaveAllocString(tree, g_options);
  if (out)
    free(out);
}

//
// 'LLVMFuzzerInitialize()' - one-time global initialization
//

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
  (void)argc;
  (void)argv;

  // Create global load/save options (default type_value = MXML_TYPE_TEXT)
  g_options = mxmlOptionsNew();
  if (g_options)
  {
    // Suppress error output to avoid flooding stderr during fuzzing
    mxmlOptionsSetErrorCallback(g_options, fuzz_err_cb, NULL);
    // Disable newline wrapping on save to speed up serialization
    mxmlOptionsSetWrapMargin(g_options, 0);
  }

  return (0);
}

//
// 'LLVMFuzzerTestOneInput()' - called once per fuzz input
//

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  fuzz_source_t   src;
  mxml_node_t     *tree;
  char            *strbuf;
  char            elem_buf[33];
  char            attr_buf[33];
  char            value_buf[33];
  size_t          n;

  if (!data || size == 0)
    return (0);

  // Skip directly when g_options creation fails (OOM), avoiding running in an uninitialized state
  if (!g_options)
    return (0);

  // Derive element/attr/value names from fuzz bytes (take the first 32 bytes of each and force NUL termination)
  n = size < 32 ? size : 32;
  memcpy(elem_buf, data, n);
  elem_buf[n] = '\0';
  memcpy(attr_buf, data, n);
  attr_buf[n] = '\0';
  memcpy(value_buf, data, n);
  value_buf[n] = '\0';

  // --- Path 1: mxmlLoadIO streaming parse (rank 2) ---
  // Supports arbitrary binary/embedded NUL/truncated input, providing the most complete coverage of mxml_getc's encoding detection
  src.data = data;
  src.size = size;
  src.pos  = 0;

  tree = mxmlLoadIO(NULL, g_options, fuzz_io_cb, &src);
  if (tree)
  {
    exercise_tree(tree, elem_buf, attr_buf, value_buf);
    mxmlDelete(tree);
  }

  // --- Path 2: mxmlLoadString in-memory string parse (rank 1) ---
  // mxmlLoadString internally uses strlen to compute length, so a NUL-terminated copy must be provided;
  // Embedded NULs would truncate parsing; this is handled by the mxmlLoadIO path.
  strbuf = (char *)malloc(size + 1);
  if (strbuf)
  {
    memcpy(strbuf, data, size);
    strbuf[size] = '\0';

    tree = mxmlLoadString(NULL, g_options, strbuf);
    if (tree)
    {
      exercise_tree(tree, elem_buf, attr_buf, value_buf);
      mxmlDelete(tree);
    }

    free(strbuf);
  }

  return (0);
}
