// harness.cpp - Poppler PDF parsing fuzz harness
// Target function: poppler::document::load_from_raw_data
// Signature:     static document *load_from_raw_data(const char *file_data, int file_data_length,
//                                              const std::string &owner_password = std::string(),
//                                              const std::string &user_password = std::string())
#include <cstdint>
#include <climits>

#include <poppler-destination.h>
#include <poppler-document.h>
#include <poppler-global.h>
#include <poppler-page.h>
#include <poppler-page-renderer.h>

// silence poppler's internal error output to avoid polluting fuzzer logs.
static void dummy_error_function(const std::string &, void *) { }

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    // set global error handling once, suppress stderr output of parse errors.
    poppler::set_debug_error_function(dummy_error_function, nullptr);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // load_from_raw_data requires file_data to be non-empty and length >= 10;
    // parameter is int; prevent size from exceeding INT_MAX to avoid truncation/overflow
    if (size < 10 || size > INT_MAX) {
        return 0;
    }

    poppler::document *doc = poppler::document::load_from_raw_data((const char *)data, static_cast<int>(size));
    if (!doc || doc->is_locked()) {
        delete doc;
        return 0;
    }

    // trigger metadata / destination mapping / embedded file / font object parsing.
    doc->metadata();
    doc->create_destination_map();
    doc->embedded_files();
    doc->fonts();

    // Page-by-page rendering + text extraction, covering rendering and text output paths (corresponds to existing pdf_fuzzer.cc coverage mode)
    poppler::page_renderer renderer;
    for (int i = 0; i < doc->pages(); i++) {
        poppler::page *p = doc->create_page(i);
        if (!p) {
            continue;
        }
        renderer.render_page(p);
        p->text_list(poppler::page::text_list_include_font);
        delete p;
    }

    delete doc;
    return 0;
}
