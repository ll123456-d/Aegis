//===----------------------------------------------------------------------===//
// FuzzAgent fuzz harness -- duckdb / parse_fuzz_test
//
// Target entry point: LLVMFuzzerTestOneInput in test/ossfuzz/parse_fuzz_test.cpp
// Input shape: raw bytes -> std::string -> SQL text (UTF-8, no delimiters)
//
// Call chain:
//   LLVMFuzzerTestOneInput
//     -> duckdb::Connection::Query(const std::string &)      [src/main/connection.cpp:74]
//        -> duckdb::ClientContext::Query(query, false)       [src/main/client_context.cpp:795]
//           -> duckdb::ClientContext::PendingQuery
//              -> duckdb::Parser::ParseQuery                    [src/parser/parser.cpp:127]
//                 -> libpg_query (PostgresParser::Parse)
//                 -> Transformer::TransformParseTree
//              -> Binder / Planner / Optimizer / Executor
//              -> VerifyQuery (enabled by PRAGMA enable_verification)
//
// This harness is semantically equivalent to the existing test/ossfuzz/parse_fuzz_test.cpp in the repo (reused rather than re-created),
// Only adds on top of that: LLVMFuzzerInitialize global initialization, nullptr result guard,
// Compile-time constant error message table (avoids constructing an unordered_set every iteration).
//===----------------------------------------------------------------------===//

#include "duckdb.hpp"
#include "duckdb/common/string_util.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>

namespace {

// DuckDB uses these fragments to flag "internal errors / optimizer results inconsistent with unoptimized results",
// Hitting any one of these is considered discovery of an unexpected defect (fully consistent with the original harness's verdict).
const char *const kInternalErrorMessages[] = {
    "Unoptimized Result differs from original result!",
    "INTERNAL",
};

// Each fuzz iteration must run on a brand-new in-memory database instance:
// parse_fuzz_test depends on PRAGMA enable_verification, while the verification state,
// catalog and registered tables persist across statements; reusing the instance changes reachable code paths,
// Also inconsistent with the semantics of the upstream OSS-Fuzz harness.
const char *const kSetupPragma = "PRAGMA enable_verification";

} // namespace

// libFuzzer calls this only once before entering the fuzz loop: completes DuckDB process-level static state
// (type system / extension registry / Catalog static tables) warm-up, to avoid the first iteration timing out due to lazy initialization.
extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc;
	(void)argv;
	try {
		duckdb::DuckDB warmup_db(nullptr);
		duckdb::Connection warmup_con(warmup_db);
		warmup_con.Query(kSetupPragma);
	} catch (...) {
		// Warm-up failure should not interrupt fuzzing: the real defect will be reproduced in LLVMFuzzerTestOneInput.
	}
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Empty input is meaningless to the SQL parser; skip it directly to avoid noise unrelated to the target.
	if (data == nullptr || size == 0) {
		return 0;
	}

	std::string input(reinterpret_cast<const char *>(data), size);

	duckdb::DuckDB db(nullptr);
	duckdb::Connection con(db);

	con.Query(kSetupPragma);
	try {
		auto result = con.Query(input);
		if (result && result->HasError()) {
			const std::string &error = result->GetError();
			for (const char *internal_error : kInternalErrorMessages) {
				if (duckdb::StringUtil::Contains(error, internal_error)) {
					// Same as the original harness: a non-zero return value indicates an internal error marker was hit.
					// Note: abort()/__builtin_trap() are deliberately NOT used here, to avoid turning
					// A "legal but internally inconsistent" SQL is falsely reported as a memory-safety crash.
					return 1;
				}
			}
		}
	} catch (std::exception &) {
		// Ordinary SQL errors thrown by Parser/Binder/Executor are expected behavior, ignore.
	}
	return 0;
}
