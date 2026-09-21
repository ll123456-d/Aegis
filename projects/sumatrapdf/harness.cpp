/* <system> fuzz harness for SumatraPDF EngineMupdf
   Task: ffe088819ef243cf
   Target: EngineBase* CreateEngineMupdfFromData(Str data, Str nameHint, PasswordUI* pwdUI)
   File: src/EngineMupdf.cpp:6775

   Pure in-memory document parsing entry point: wrap the fuzz bytes into a Str and hand them to mupdf 1.28.0-rc2's
   fz_open_document_with_stream parsing (PDF/XPS/EPUB/MOBI/FB2/SVG/HTML/TXT/XML).
   Passing nullptr for pwdUI is safe (LoadFromStream has an if (!pwdUI) guard at line 3561).
*/

#include <stdint.h>
#include <stddef.h>

#include "base/Base.h"
#include "base/GuessFileType.h"
#include "TreeModel.h"
#include "EngineBase.h"
#include "EngineAll.h"

// Lightweight forward declaration: avoids including Settings.h which pulls in many GUI/Win32 dependencies.
// Symbols are provided by the library linked by the Environment Agent (GlobalPrefs.cpp).
struct GlobalPrefs;
extern GlobalPrefs* gGlobalPrefs;
GlobalPrefs* NewGlobalPrefs(Str);

// mupdf document parsing uses the file extension as a hint. fz_open_document_with_stream combined with content magic bytes
// Format identification with the name hint; LoadFromStream also uses it for branch decisions like EPUB layout.
// Switch the extension based on the first byte of the fuzz input to cover more format branches.
static const char* kNameHints[] = {
    "fuzz.pdf", "fuzz.epub", "fuzz.xps",  "fuzz.svg", "fuzz.html",
    "fuzz.fb2", "fuzz.mobi", "fuzz.txt",  "fuzz.xml", "fuzz.oxps",
};

// One-time global initialization (both libFuzzer / AFL++ call it once at startup)
extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
    (void)argc;
    (void)argv;
    if (!gGlobalPrefs) {
        // Engine creation reads gGlobalPrefs (e.g. disableAntiAlias), test host
        // SumatraTest.cpp's EnsureTestGlobalPrefs also initializes with NewGlobalPrefs(nullptr)
        gGlobalPrefs = NewGlobalPrefs(nullptr);
    }
    // Disable PDF form JavaScript, avoiding driving the mujs interpreter with untrusted input (consistent with the test host)
    EngineMupdfSetDisableJavaScript(true);
    // Do not allow PDF to load external image files, reducing the filesystem attack surface
    EngineMupdfSetAllowExternalImages(false);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || !data) {
        return 0;
    }
    // Str.len is an int; exceeding INT_MAX overflows; actual fuzz inputs are far smaller, defensive truncation
    if (size > (size_t)INT_MAX) {
        size = (size_t)INT_MAX;
    }

    Str input((char*)data, (int)size);
    // Note: cannot use StrL() — it computes length via sizeof(lit)-1, which only works for string literals;
    // sizeof on a const char* variable returns the pointer size 8, which would truncate the extension.
    // Switched to Str(const char*) construction, internal strlen yields the correct length.
    Str nameHint = kNameHints[data[0] % dimofi(kNameHints)];

    // pwdUI passed as nullptr: password-protected documents safely exit via the if (!pwdUI) return false branch in LoadFromStream
    EngineBase* engine = CreateEngineMupdfFromData(input, nameHint, nullptr);
    if (engine) {
        SafeEngineRelease(&engine);
    }
    return 0;
}
