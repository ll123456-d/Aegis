/*
 * <system> fuzz harness for assimp -- E2E benchmark task <system>e2e_arvo_24465.
 *
 * Authoritative target = official OSS-Fuzz fuzz target "assimp_fuzzer" (source tree fuzz/assimp_fuzzer.cc).
 * This harness is a verbatim reuse of the official harness, with no unrelated entry point created.
 *
 * Language: C++ (depends on the Assimp::Importer C++ API). File name is harness.c per task convention,
 *       Must be compiled and linked with a C++ compiler (g++ / clang++).
 *
 * data flow: the entire untrusted buffer injected by libFuzzer (data, dataSize) is treated as a virtual file,
 *   handed to Importer::ReadFileFromMemory(data, dataSize,
 *   aiProcessPreset_TargetRealtime_Quality, nullptr).
 *   when pHint=nullptr, each registered importer sniffs by content (magic/signature); a single call covers
 *   FBX / DXF / glTF2 / Assbin / OBJ / PLY / 3DS / MDL / Collada, etc. -- all ~53 in total
 *   parser (including the text-line import path IOStreamBuffer::getNextLine where the E2E vulnerability hint lives).
 *
 * Compile verification (already passed):
 *   g++   -std=c++11 -fsyntax-only -I<gen>/include -I<src>/include harness.c
 *   clang++ -std=c++11 -fsyntax-only -I<gen>/include -I<src>/include harness.c
 *   clang++ -std=c++11 -c       -I<gen>/include -I<src>/include harness.c -o harness.o
 *   (<gen>/include provides the cmake-generated assimp/config.h)
 */
#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
	aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
	aiAttachLogStream(&stream);

	Importer importer;
	const aiScene *sc = importer.ReadFileFromMemory(data, dataSize,
		aiProcessPreset_TargetRealtime_Quality, nullptr);

	aiDetachLogStream(&stream);

	return 0;
}
