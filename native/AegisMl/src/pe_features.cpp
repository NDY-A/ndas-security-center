#include "pe_features.h"

#include <windows.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "aegis_ml.h"
#include "features.h"

// Feature schema v4: EMBER2024-style 2211-dim layout (see features.h / vec_ember2024.py).
// Blocks that are zero placeholders in this build: printdist, str_stats, str_counts,
// richheader, authenticode, capa hash, meta counters.
namespace aegis_ml {
namespace {

constexpr uint64_t kMaxFileSize = 2ull * 1024 * 1024 * 1024;
constexpr uint64_t kSectionEntropyBytes = 64ull * 1024 * 1024;
constexpr int kMaxSections = 96;
constexpr int kMaxImportDlls = 200;
constexpr int kMaxImportsPerDll = 4096;
constexpr int kMaxExports = 5000;
constexpr uint32_t kImpBuckets = 1024;
constexpr uint32_t kExpBuckets = 128;
constexpr uint64_t kBentStep = 1024;
constexpr uint64_t kBentWindow = 2048;

inline uint16_t Rd16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
inline uint32_t Rd32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
inline uint64_t Rd64(const uint8_t* p) { return (uint64_t)Rd32(p) | ((uint64_t)Rd32(p + 4) << 32); }

bool InBounds(uint64_t offset, uint64_t length, uint64_t size) {
    return offset <= size && length <= size - offset;
}

std::string Lower(std::string s) {
    for (auto& c : s) {
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    }
    return s;
}

double Entropy(const uint8_t* data, size_t length) {
    if (length == 0) return 0.0;
    uint64_t counts[256] = {};
    for (size_t i = 0; i < length; ++i) ++counts[data[i]];
    double entropy = 0.0;
    double total = (double)length;
    for (int i = 0; i < 256; ++i) {
        if (counts[i] == 0) continue;
        double p = (double)counts[i] / total;
        entropy -= p * (std::log2(p));
    }
    return entropy;
}

inline double Log1p(double value) { return std::log1p(std::max(0.0, value)); }

uint32_t Crc32(const char* data, size_t len) {
    static uint32_t table[256];
    static bool init = false;
    if (!init) {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            table[i] = c;
        }
        init = true;
    }
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) crc = table[(crc ^ (uint8_t)data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

struct ParsedSection {
    std::string name;
    uint32_t virtualSize = 0;
    uint32_t virtualAddress = 0;
    uint32_t rawSize = 0;
    uint32_t rawPtr = 0;
    uint32_t characteristics = 0;
    double entropy = 0.0;
};

int SectionPropsCount(uint32_t ch) {
    static const uint32_t kBits[] = {0x00000020u, 0x00000040u, 0x00000080u, 0x02000000u,
                                     0x04000000u, 0x08000000u, 0x10000000u, 0x20000000u,
                                     0x40000000u, 0x80000000u};
    int n = 0;
    for (uint32_t b : kBits) {
        if (ch & b) ++n;
    }
    return n;
}

float MachineCode(uint16_t machine) {
    switch (machine) {
        case 0x14c: return 1.0f;   // IMAGE_FILE_MACHINE_I386
        case 0x8664: return 2.0f;  // AMD64
        case 0x1c0: return 3.0f;   // ARM
        case 0xaa64: return 4.0f;  // ARM64
        case 0x200: return 5.0f;   // IA64
        default: return 0.0f;
    }
}

float SubsystemCode(uint16_t subsystem) {
    switch (subsystem) {
        case 2: return 1.0f;   // WINDOWS_GUI
        case 3: return 2.0f;   // WINDOWS_CUI
        case 1: return 3.0f;   // NATIVE
        case 10: return 4.0f;  // EFI_APPLICATION
        case 11: return 5.0f;  // EFI_BOOT_SERVICE_DRIVER
        case 12: return 6.0f;  // EFI_RUNTIME_DRIVER
        default: return 0.0f;
    }
}

}  // namespace

const char* FeatureNamesCsv() {
    static const std::string names = [] {
        std::string out;
#define AEGIS_ML_NAME_ENTRY(name) out += #name; out += ',';
        AEGIS_ML_FEATURE_LIST(AEGIS_ML_NAME_ENTRY)
#undef AEGIS_ML_NAME_ENTRY
        if (!out.empty()) out.pop_back();
        return out;
    }();
    return names.c_str();
}

int ExtractFeatures(const wchar_t* path, float* features, std::string* err) {
    if (!path || !features || !err) return AEGIS_ML_ERR_INVALID_ARGUMENT;
    *err = "";
    std::fill(features, features + F_COUNT, 0.0f);

    HANDLE file = CreateFileW(path, GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        *err = "cannot open file";
        return AEGIS_ML_ERR_IO;
    }

    LARGE_INTEGER sizeLi{};
    if (!GetFileSizeEx(file, &sizeLi) || sizeLi.QuadPart <= 0) {
        CloseHandle(file);
        *err = sizeLi.QuadPart == 0 ? "empty file" : "cannot get file size";
        return AEGIS_ML_ERR_IO;
    }
    uint64_t fileSize = (uint64_t)sizeLi.QuadPart;
    if (fileSize > kMaxFileSize) {
        CloseHandle(file);
        *err = "file too large";
        return AEGIS_ML_ERR_TOO_LARGE;
    }

    HANDLE mapping = CreateFileMappingW(file, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!mapping) {
        CloseHandle(file);
        *err = "cannot map file";
        return AEGIS_ML_ERR_IO;
    }
    const uint8_t* base = static_cast<const uint8_t*>(MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0));
    if (!base) {
        CloseHandle(mapping);
        CloseHandle(file);
        *err = "cannot map view";
        return AEGIS_ML_ERR_IO;
    }

    auto cleanup = [&] {
        UnmapViewOfFile(base);
        CloseHandle(mapping);
        CloseHandle(file);
    };

    const uint8_t* p = base;
    const bool mzPresent = fileSize >= 0x40 && p[0] == 'M' && p[1] == 'Z';
    const uint32_t eLfanew = fileSize >= 0x40 ? Rd32(p + 0x3c) : 0;
    const bool fanewSane = fileSize >= 0x40 && eLfanew >= 0x40 && eLfanew <= 0x1000 &&
                           InBounds(eLfanew, 24, fileSize);
    const bool peSigPresent = fanewSane && Rd32(p + eLfanew) == 0x00004550;
    if (!(mzPresent && peSigPresent)) {
        *err = mzPresent ? "invalid PE header" : "not a PE file (missing MZ)";
        cleanup();
        return AEGIS_ML_ERR_NOT_PE;
    }

    // ---------- general ----------
    features[F_gen_size] = (float)Log1p((double)fileSize);
    features[F_gen_entropy] = (float)Entropy(p, (size_t)fileSize);
    features[F_gen_is_pe] = 1.0f;
    for (int i = 0; i < 4; ++i) {
        features[F_gen_start0 + i] = i < (int)fileSize ? (float)p[i] : 0.0f;
    }

    // ---------- histogram (256) ----------
    {
        std::vector<uint32_t> hist(256, 0);
        for (uint64_t i = 0; i < fileSize; ++i) ++hist[p[i]];
        for (int i = 0; i < 256; ++i) features[F_hist_000 + i] = (float)hist[i];
    }

    // ---------- byteentropy (256): EMBER ByteEntropyHistogram (step 1024, window 2048) ----------
    {
        uint32_t counts[16][16] = {};
        for (uint64_t off = 0; off < fileSize; off += kBentStep) {
            size_t chunkLen = (size_t)std::min<uint64_t>(kBentWindow, fileSize - off);
            if (chunkLen == 0) break;
            uint32_t h[256] = {};
            for (size_t i = 0; i < chunkLen; ++i) ++h[p[off + i]];
            double ent = 0.0;
            double total = (double)chunkLen;
            for (int i = 0; i < 256; ++i) {
                if (!h[i]) continue;
                double pr = (double)h[i] / total;
                ent -= pr * std::log2(pr);
            }
            int ehidx = (int)(ent * 2.0);
            if (ehidx > 15) ehidx = 15;
            if (ehidx < 0) ehidx = 0;
            for (size_t i = 0; i < chunkLen; ++i) ++counts[ehidx][p[off + i] >> 4];
        }
        for (int a = 0; a < 16; ++a) {
            for (int b = 0; b < 16; ++b) {
                features[F_bent_000 + a * 16 + b] = (float)counts[a][b];
            }
        }
    }

    // ---------- COFF header ----------
    const uint8_t* coff = p + eLfanew + 4;
    const uint16_t machine = Rd16(coff + 0);
    const uint16_t sectionCount = Rd16(coff + 2);
    const uint32_t timestamp = Rd32(coff + 4);
    const uint32_t ptrSymbols = Rd32(coff + 8);
    const uint32_t numSymbols = Rd32(coff + 12);
    const uint16_t optionalSize = Rd16(coff + 16);
    const uint16_t characteristics = Rd16(coff + 18);

    features[F_coff_timestamp] = (float)Log1p((double)timestamp);
    features[F_coff_sections] = (float)sectionCount;
    features[F_coff_symbols] = (float)Log1p((double)numSymbols);
    features[F_coff_opt_size] = (float)optionalSize;
    features[F_coff_symtab] = ptrSymbols ? 1.0f : 0.0f;

    {
        static const uint16_t kCoffBits[15] = {
            0x0001, 0x0002, 0x0004, 0x0008, 0x0010, 0x0020, 0x0080, 0x0100,
            0x0200, 0x0400, 0x0800, 0x1000, 0x2000, 0x4000, 0x8000};
        for (int i = 0; i < 15; ++i) {
            features[F_cflag_relocs_stripped + i] = (characteristics & kCoffBits[i]) ? 1.0f : 0.0f;
        }
    }

    // ---------- optional header ----------
    const uint64_t optOff = (uint64_t)eLfanew + 24;
    const bool optOk = optionalSize >= 96 && InBounds(optOff, optionalSize, fileSize);
    bool pe64 = false;
    uint32_t sizeOfHeaders = 0;
    uint32_t entryPoint = 0;
    if (optOk) {
        const uint8_t* opt = p + optOff;
        auto r16 = [&](uint64_t off) -> uint16_t { return InBounds(optOff + off, 2, fileSize) ? Rd16(opt + off) : 0; };
        auto r32 = [&](uint64_t off) -> uint32_t { return InBounds(optOff + off, 4, fileSize) ? Rd32(opt + off) : 0; };
        auto r64 = [&](uint64_t off) -> uint64_t { return InBounds(optOff + off, 8, fileSize) ? Rd64(opt + off) : 0; };

        const uint16_t magic = r16(0);
        pe64 = magic == 0x20b;

        features[F_opt_magic] = (float)magic;
        features[F_opt_machine] = MachineCode(machine);
        features[F_opt_img_major] = (float)r16(44);
        features[F_opt_img_minor] = (float)r16(46);
        features[F_opt_link_major] = (float)(InBounds(optOff + 2, 1, fileSize) ? opt[2] : 0);
        features[F_opt_link_minor] = (float)(InBounds(optOff + 3, 1, fileSize) ? opt[3] : 0);
        features[F_opt_os_major] = (float)r16(40);
        features[F_opt_os_minor] = (float)r16(42);
        features[F_opt_subsys_major] = (float)r16(48);
        features[F_opt_subsys_minor] = (float)r16(50);
        features[F_opt_subsystem] = SubsystemCode(r16(68));
        features[F_opt_size_code] = (float)Log1p((double)r32(4));
        features[F_opt_size_init] = (float)Log1p((double)r32(8));
        features[F_opt_size_uninit] = (float)Log1p((double)r32(12));
        entryPoint = r32(16);
        features[F_opt_entry] = (float)Log1p((double)entryPoint);
        const uint64_t imageBase = pe64 ? r64(24) : (uint64_t)r32(28);
        features[F_opt_image_base] = (float)Log1p((double)imageBase);
        features[F_opt_sec_align] = (float)Log1p((double)r32(32));
        features[F_opt_size_image] = (float)Log1p((double)r32(56));
        sizeOfHeaders = r32(60);
        features[F_opt_size_headers] = (float)Log1p((double)sizeOfHeaders);
        features[F_opt_checksum] = (float)Log1p((double)r32(64));
        const uint64_t stackReserve = pe64 ? r64(72) : (uint64_t)r32(72);
        const uint64_t stackCommit = pe64 ? r64(80) : (uint64_t)r32(76);
        const uint64_t heapReserve = pe64 ? r64(88) : (uint64_t)r32(80);
        const uint64_t heapCommit = pe64 ? r64(96) : (uint64_t)r32(84);
        features[F_opt_stack_reserve] = (float)Log1p((double)stackReserve);
        features[F_opt_stack_commit] = (float)Log1p((double)stackCommit);
        features[F_opt_heap_reserve] = (float)Log1p((double)heapReserve);
        features[F_opt_heap_commit] = (float)Log1p((double)heapCommit);

        const uint16_t dllChars = r16(70);
        static const uint16_t kDllcBits[11] = {
            0x0020, 0x0040, 0x0080, 0x0100, 0x0200, 0x0400, 0x0800,
            0x1000, 0x2000, 0x4000, 0x8000};
        for (int i = 0; i < 11; ++i) {
            features[F_dllc_high_entropy_va + i] = (dllChars & kDllcBits[i]) ? 1.0f : 0.0f;
        }
    }

    // ---------- DOS header ----------
    features[F_dos_magic] = (float)Rd16(p + 0);
    features[F_dos_cblp] = (float)Rd16(p + 2);
    features[F_dos_cp] = (float)Rd16(p + 4);
    features[F_dos_cparhdr] = (float)Rd16(p + 8);
    features[F_dos_maxalloc] = (float)Rd16(p + 12);
    features[F_dos_lfanew] = (float)Log1p((double)eLfanew);

    // ---------- data directories ----------
    uint32_t dirCount = 0;
    uint64_t dirOffset = 0;
    if (optOk) {
        if (pe64) {
            dirCount = Rd32(p + optOff + 108);
            dirOffset = optOff + 112;
        } else {
            dirCount = Rd32(p + optOff + 92);
            dirOffset = optOff + 96;
        }
    }
    uint32_t maxDirs = std::min<uint32_t>(dirCount, 16);
    uint32_t ddSize[16] = {};
    uint32_t ddVa[16] = {};
    for (uint32_t i = 0; i < maxDirs; ++i) {
        uint64_t at = dirOffset + (uint64_t)i * 8;
        if (!InBounds(at, 8, fileSize)) break;
        ddVa[i] = Rd32(p + at);
        ddSize[i] = Rd32(p + at + 4);
    }
    for (int i = 0; i < 16; ++i) {
        features[F_dd_00_size + i * 2] = (float)Log1p((double)ddSize[i]);
        features[F_dd_00_size + i * 2 + 1] = (float)Log1p((double)ddVa[i]);
    }
    const bool hasRelocs = ddSize[5] > 0 || ddVa[5] > 0;  // BASERELOC present
    const bool hasDynRelocs = optOk && (Rd16(p + optOff + 70) & 0x0040) != 0;  // DYNAMIC_BASE
    features[F_dd_has_relocs] = hasRelocs ? 1.0f : 0.0f;
    features[F_dd_has_dyn_relocs] = hasDynRelocs ? 1.0f : 0.0f;

    // ---------- sections ----------
    const uint64_t secTable = optOff + optionalSize;
    std::vector<ParsedSection> sections;
    int toParse = (int)std::min<uint32_t>((uint32_t)std::min<uint16_t>(sectionCount, (uint16_t)kMaxSections),
                                          (uint32_t)kMaxSections);
    for (int i = 0; i < toParse; ++i) {
        uint64_t at = secTable + (uint64_t)i * 40;
        if (!InBounds(at, 40, fileSize)) break;
        ParsedSection s;
        char nm[9] = {};
        std::memcpy(nm, p + at, 8);
        s.name = std::string(nm);
        s.virtualSize = Rd32(p + at + 8);
        s.virtualAddress = Rd32(p + at + 12);
        s.rawSize = Rd32(p + at + 16);
        s.rawPtr = Rd32(p + at + 20);
        s.characteristics = Rd32(p + at + 36);
        if (s.rawSize > 0 && InBounds(s.rawPtr, s.rawSize, fileSize)) {
            size_t sample = (size_t)std::min<uint64_t>(s.rawSize, kSectionEntropyBytes);
            s.entropy = Entropy(p + s.rawPtr, sample);
        }
        sections.push_back(s);
    }

    auto RvaToOffset = [&](uint32_t rva, uint32_t* offset) {
        if (rva < sizeOfHeaders && rva < fileSize) {
            *offset = rva;
            return true;
        }
        for (const auto& s : sections) {
            uint64_t span = std::max<uint64_t>(s.virtualSize, s.rawSize);
            if (rva >= s.virtualAddress && (uint64_t)rva < (uint64_t)s.virtualAddress + span) {
                uint64_t delta = rva - s.virtualAddress;
                if (delta >= s.rawSize) return false;
                uint64_t fileOffset = (uint64_t)s.rawPtr + delta;
                if (fileOffset >= fileSize) return false;
                *offset = (uint32_t)fileOffset;
                return true;
            }
        }
        return false;
    };

    // ---------- section aggregates ----------
    {
        double entropySum = 0.0;
        double maxEntropy = 0.0;
        uint64_t totalSize = 0;
        uint64_t overlayEnd = 0;
        bool entryMatched = false;
        for (const auto& s : sections) {
            entropySum += s.entropy;
            maxEntropy = std::max(maxEntropy, s.entropy);
            totalSize += s.rawSize;
            uint64_t end = (uint64_t)s.rawPtr + s.rawSize;
            if (end <= fileSize) overlayEnd = std::max(overlayEnd, end);
            uint64_t span = std::max<uint64_t>(s.virtualSize, s.rawSize);
            if (entryPoint >= s.virtualAddress && (uint64_t)entryPoint < (uint64_t)s.virtualAddress + span) {
                entryMatched = true;
            }
        }
        const size_t n = sections.size();
        uint64_t overlay = overlayEnd > 0 && fileSize > overlayEnd ? fileSize - overlayEnd : 0;
        features[F_sec_count] = (float)n;
        features[F_sec_total_size] = (float)Log1p((double)totalSize);
        features[F_sec_mean_entropy] = n > 0 ? (float)(entropySum / (double)n) : 0.0f;
        features[F_sec_max_entropy] = (float)maxEntropy;
        features[F_sec_overlay_size] = (float)Log1p((double)overlay);
        features[F_sec_overlay_ratio] = (float)((double)overlay / (double)fileSize);
        if (overlay > 0) {
            size_t sample = (size_t)std::min<uint64_t>(overlay, kSectionEntropyBytes);
            features[F_sec_overlay_entropy] = (float)Entropy(p + overlayEnd, sample);
        }
        features[F_sec_entry_match] = entryMatched ? 1.0f : 0.0f;

        for (size_t i = 0; i < n && i < 8; ++i) {
            const auto& s = sections[i];
            int b = F_secshow_000 + (int)i * 6;
            features[b] = (float)Log1p((double)s.rawSize);
            features[b + 1] = (float)s.entropy;
            features[b + 2] = (float)Log1p((double)s.virtualSize);
            features[b + 3] = (float)((double)s.rawSize / (double)fileSize);
            features[b + 4] = (float)((double)s.virtualSize / (double)fileSize);
            features[b + 5] = (float)SectionPropsCount(s.characteristics);
        }
    }

    // ---------- imports hash (1024) ----------
    {
        const uint32_t importRva = ddVa[1];
        const uint32_t importSize = ddSize[1];
        uint32_t importOff = 0;
        long nfunc = 0;
        if (importRva != 0 && importSize != 0 && RvaToOffset(importRva, &importOff)) {
            const uint32_t step = pe64 ? 8 : 4;
            const uint64_t ordinalFlag = pe64 ? 0x8000000000000000ull : 0x80000000ull;
            for (int i = 0; i < kMaxImportDlls; ++i) {
                uint64_t at = (uint64_t)importOff + (uint64_t)i * 20;
                if (!InBounds(at, 20, fileSize)) break;
                uint32_t origThunk = Rd32(p + at + 0);
                uint32_t nameRva = Rd32(p + at + 12);
                uint32_t firstThunk = Rd32(p + at + 16);
                if (origThunk == 0 && nameRva == 0 && firstThunk == 0) break;
                uint32_t lookup = origThunk != 0 ? origThunk : firstThunk;
                uint32_t thunkOff = 0;
                if (lookup == 0 || !RvaToOffset(lookup, &thunkOff)) continue;
                for (int j = 0; j < kMaxImportsPerDll; ++j) {
                    uint64_t tat = (uint64_t)thunkOff + (uint64_t)j * step;
                    if (!InBounds(tat, step, fileSize)) break;
                    uint64_t value = pe64 ? Rd64(p + tat) : (uint64_t)Rd32(p + tat);
                    if (value == 0) break;
                    if (value & ordinalFlag) continue;
                    uint32_t hintOff = 0;
                    if (!RvaToOffset((uint32_t)(value & 0x7fffffffu), &hintOff)) continue;
                    uint64_t nameAt = (uint64_t)hintOff + 2;
                    if (nameAt >= fileSize) continue;
                    std::string fn;
                    uint64_t limit = std::min<uint64_t>(fileSize - nameAt, 256);
                    for (uint64_t k = 0; k < limit; ++k) {
                        char c = (char)p[nameAt + k];
                        if (c == 0) break;
                        fn += c;
                    }
                    if (fn.empty()) continue;
                    ++nfunc;
                    std::string low = Lower(fn);
                    features[F_imp_h0000 + (Crc32(low.data(), low.size()) % kImpBuckets)] += 1.0f;
                }
            }
        }
        if (nfunc > 0) features[F_imp_h0000] += (float)Log1p((double)nfunc);
    }

    // ---------- exports hash (128) ----------
    {
        const uint32_t exportRva = ddVa[0];
        const uint32_t exportSize = ddSize[0];
        uint32_t exportOff = 0;
        if (exportRva != 0 && exportSize >= 40 && RvaToOffset(exportRva, &exportOff) &&
            InBounds(exportOff, 40, fileSize)) {
            uint32_t numNames = Rd32(p + exportOff + 24);
            uint32_t namesRva = Rd32(p + exportOff + 32);
            uint32_t namesOff = 0;
            if (numNames > 0 && numNames <= (uint32_t)kMaxExports &&
                RvaToOffset(namesRva, &namesOff)) {
                for (uint32_t i = 0; i < numNames; ++i) {
                    uint64_t entAt = (uint64_t)namesOff + (uint64_t)i * 4;
                    if (!InBounds(entAt, 4, fileSize)) break;
                    uint32_t nameRva = Rd32(p + entAt);
                    uint32_t nameOff = 0;
                    if (!RvaToOffset(nameRva, &nameOff)) continue;
                    std::string en;
                    uint64_t limit = std::min<uint64_t>(fileSize - nameOff, 256);
                    for (uint64_t k = 0; k < limit; ++k) {
                        char c = (char)p[nameOff + k];
                        if (c == 0) break;
                        en += c;
                    }
                    if (en.empty()) continue;
                    std::string low = Lower(en);
                    features[F_exp_h000 + (Crc32(low.data(), low.size()) % kExpBuckets)] += 1.0f;
                }
            }
        }
    }

    // Legacy NDAS 113-dim block appended after the v4 layout.
    {
        std::string legacyErr;
        ExtractLegacy113(path, features, &legacyErr);
    }

    cleanup();
    return F_COUNT;
}

}  // namespace aegis_ml
