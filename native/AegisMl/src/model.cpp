#include "model.h"

#include <windows.h>
#include <onnxruntime_c_api.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include "features.h"

namespace aegis_ml {
namespace {

using OrtGetApiBaseFn = const OrtApiBase*(ORT_API_CALL*)(void);

struct ModelSlotState {
    OrtSession* session = nullptr;
    OrtMemoryInfo* memory = nullptr;
    std::string inputName;
    std::string outputName;
    std::string version;
    int featureCount = 0;   // input dim of the loaded model (0 = unknown)
    bool tailSlice = false; // legacy slot: feed the LAST featureCount features of the buffer
    bool loaded = false;
};

const OrtApi* g_api = nullptr;
OrtEnv* g_env = nullptr;
HMODULE g_ortModule = nullptr;
ModelSlotState g_slots[kModelSlotCount];
std::mutex g_mutex;

void ResetSlotLocked(ModelSlotState& slot) {
    if (slot.session) {
        g_api->ReleaseSession(slot.session);
        slot.session = nullptr;
    }
    if (slot.memory) {
        g_api->ReleaseMemoryInfo(slot.memory);
        slot.memory = nullptr;
    }
    slot.inputName.clear();
    slot.outputName.clear();
    slot.version.clear();
    slot.featureCount = 0;
    slot.tailSlice = false;
    slot.loaded = false;
}

bool EnsureOrtRuntime(std::string* err) {
    if (g_api) return true;
    const wchar_t* candidates[] = {L"ndas-ort.dll", L"onnxruntime.dll"};
    for (const wchar_t* name : candidates) {
        HMODULE module = LoadLibraryW(name);
        if (!module) continue;
        auto getApiBase = reinterpret_cast<OrtGetApiBaseFn>(GetProcAddress(module, "OrtGetApiBase"));
        if (!getApiBase) {
            FreeLibrary(module);
            continue;
        }
        const OrtApiBase* apiBase = getApiBase();
        if (!apiBase) {
            FreeLibrary(module);
            continue;
        }
        g_api = apiBase->GetApi(ORT_API_VERSION);
        if (!g_api) {
            FreeLibrary(module);
            continue;
        }
        g_ortModule = module;
        return true;
    }
    *err = "cannot load ndas-ort.dll";
    return false;
}

bool EnsureEnv(std::string* err) {
    if (g_api) return g_env != nullptr;
    if (!EnsureOrtRuntime(err)) return false;
    OrtStatus* status = g_api->CreateEnv(ORT_LOGGING_LEVEL_WARNING, "AegisMl", &g_env);
    if (status) {
        *err = g_api->GetErrorMessage(status);
        g_api->ReleaseStatus(status);
        return false;
    }
    return true;
}

int LoadIntoSlotLocked(ModelSlotState& slot, const wchar_t* path, bool tailSlice, std::string* err) {
    ResetSlotLocked(slot);
    if (!path || !err) return -1;
    *err = "";
    if (!EnsureEnv(err)) return -1;

    OrtSessionOptions* options = nullptr;
    OrtStatus* status = g_api->CreateSessionOptions(&options);
    if (status) {
        *err = g_api->GetErrorMessage(status);
        g_api->ReleaseStatus(status);
        return -1;
    }
    g_api->SetSessionGraphOptimizationLevel(options, ORT_ENABLE_ALL);
    g_api->SetIntraOpNumThreads(options, 1);
    g_api->SetSessionExecutionMode(options, ORT_SEQUENTIAL);

    status = g_api->CreateSession(g_env, path, options, &slot.session);
    g_api->ReleaseSessionOptions(options);
    if (status) {
        *err = g_api->GetErrorMessage(status);
        g_api->ReleaseStatus(status);
        ResetSlotLocked(slot);
        return -1;
    }

    status = g_api->CreateCpuMemoryInfo(OrtArenaAllocator, OrtMemTypeDefault, &slot.memory);
    if (status) {
        *err = g_api->GetErrorMessage(status);
        g_api->ReleaseStatus(status);
        ResetSlotLocked(slot);
        return -1;
    }

    OrtAllocator* allocator = nullptr;
    status = g_api->GetAllocatorWithDefaultOptions(&allocator);
    if (status) {
        *err = g_api->GetErrorMessage(status);
        g_api->ReleaseStatus(status);
        ResetSlotLocked(slot);
        return -1;
    }

    char* inputName = nullptr;
    status = g_api->SessionGetInputName(slot.session, 0, allocator, &inputName);
    if (status) {
        *err = g_api->GetErrorMessage(status);
        g_api->ReleaseStatus(status);
        ResetSlotLocked(slot);
        return -1;
    }
    slot.inputName = inputName;
    g_api->AllocatorFree(allocator, inputName);

    // Feature schema is append-only: remember how many features the model
    // expects so scoring can zero-pad / truncate across schema versions.
    {
        OrtTypeInfo* inputType = nullptr;
        if (g_api->SessionGetInputTypeInfo(slot.session, 0, &inputType) == nullptr && inputType) {
            const OrtTensorTypeAndShapeInfo* tensorInfo = nullptr;
            if (g_api->CastTypeInfoToTensorInfo(inputType, &tensorInfo) == nullptr && tensorInfo) {
                size_t dimensions = 0;
                g_api->GetDimensionsCount(tensorInfo, &dimensions);
                if (dimensions >= 2) {
                    std::vector<int64_t> dims(dimensions);
                    g_api->GetDimensions(tensorInfo, dims.data(), dimensions);
                    if (dims.back() > 0 && dims.back() <= 65536) {
                        slot.featureCount = (int)dims.back();
                    }
                }
            }
            g_api->ReleaseTypeInfo(inputType);
        }
    }

    size_t outputCount = 0;
    status = g_api->SessionGetOutputCount(slot.session, &outputCount);
    if (status) {
        *err = g_api->GetErrorMessage(status);
        g_api->ReleaseStatus(status);
        ResetSlotLocked(slot);
        return -1;
    }

    std::string probabilityOutput;
    std::string firstOutput;
    for (size_t i = 0; i < outputCount; ++i) {
        char* name = nullptr;
        if (g_api->SessionGetOutputName(slot.session, i, allocator, &name) != nullptr) continue;
        std::string candidate = name ? name : "";
        if (name) g_api->AllocatorFree(allocator, name);
        if (firstOutput.empty()) firstOutput = candidate;

        OrtTypeInfo* typeInfo = nullptr;
        if (g_api->SessionGetOutputTypeInfo(slot.session, i, &typeInfo) == nullptr && typeInfo) {
            const OrtTensorTypeAndShapeInfo* tensorInfo = nullptr;
            if (g_api->CastTypeInfoToTensorInfo(typeInfo, &tensorInfo) == nullptr && tensorInfo) {
                ONNXTensorElementDataType elementType = ONNX_TENSOR_ELEMENT_DATA_TYPE_UNDEFINED;
                g_api->GetTensorElementType(tensorInfo, &elementType);
                size_t dimensions = 0;
                g_api->GetDimensionsCount(tensorInfo, &dimensions);
                if (elementType == ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT && dimensions >= 2) {
                    std::vector<int64_t> dims(dimensions);
                    g_api->GetDimensions(tensorInfo, dims.data(), dimensions);
                    if (dims.back() == 2 && probabilityOutput.empty()) {
                        probabilityOutput = candidate;
                    }
                }
            }
            g_api->ReleaseTypeInfo(typeInfo);
        }
    }

    if (probabilityOutput.empty()) probabilityOutput = firstOutput;
    if (probabilityOutput.empty()) {
        *err = "model has no outputs";
        ResetSlotLocked(slot);
        return -1;
    }
    slot.outputName = probabilityOutput;

    const wchar_t* fileName = wcsrchr(path, L'\\');
    fileName = fileName ? fileName + 1 : path;
    int len = WideCharToMultiByte(CP_UTF8, 0, fileName, -1, nullptr, 0, nullptr, nullptr);
    if (len > 0) {
        slot.version.resize((size_t)len - 1);
        WideCharToMultiByte(CP_UTF8, 0, fileName, -1, slot.version.data(), len, nullptr, nullptr);
    }

    slot.tailSlice = tailSlice;
    slot.loaded = true;
    return 0;
}

int ScoreSlotLocked(ModelSlotState& slot, const float* features, int count,
                    float* maliciousProbability, std::string* err) {
    if (!features || !maliciousProbability || !err) return -1;
    *err = "";
    if (!slot.loaded || !slot.session) {
        *err = "model not loaded";
        return -2;
    }
    int target = slot.featureCount > 0 ? slot.featureCount : count;
    if (count <= 0 || target <= 0) {
        *err = "feature count mismatch";
        return -3;
    }

    const float* effective = features;
    std::vector<float> padded;
    if (slot.tailSlice) {
        // Legacy NDAS model (113 features) reads the appended legacy block at the
        // end of the v4.1 buffer: feed the last featureCount values.
        if (count >= target) {
            effective = features + (count - target);
        } else {
            padded.assign((size_t)target, 0.0f);
            std::memcpy(padded.data() + (target - count), features, (size_t)count * sizeof(float));
            effective = padded.data();
        }
    } else if (count < target) {
        padded.assign((size_t)target, 0.0f);
        std::memcpy(padded.data(), features, (size_t)count * sizeof(float));
        effective = padded.data();
    }

    const int64_t shape[2] = {1, target};
    OrtValue* input = nullptr;
    OrtStatus* status = g_api->CreateTensorWithDataAsOrtValue(
        slot.memory, const_cast<float*>(effective), (size_t)target * sizeof(float), shape, 2,
        ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT, &input);
    if (status) {
        *err = g_api->GetErrorMessage(status);
        g_api->ReleaseStatus(status);
        return -4;
    }

    const char* inputNames[1] = {slot.inputName.c_str()};
    const char* outputNames[1] = {slot.outputName.c_str()};
    OrtValue* output = nullptr;
    status = g_api->Run(slot.session, nullptr, inputNames, &input, 1, outputNames, 1, &output);
    g_api->ReleaseValue(input);
    if (status) {
        *err = g_api->GetErrorMessage(status);
        g_api->ReleaseStatus(status);
        return -5;
    }

    OrtTensorTypeAndShapeInfo* info = nullptr;
    status = g_api->GetTensorTypeAndShape(output, &info);
    if (status) {
        *err = g_api->GetErrorMessage(status);
        g_api->ReleaseStatus(status);
        g_api->ReleaseValue(output);
        return -6;
    }

    ONNXTensorElementDataType elementType = ONNX_TENSOR_ELEMENT_DATA_TYPE_UNDEFINED;
    g_api->GetTensorElementType(info, &elementType);
    size_t dimCount = 0;
    g_api->GetDimensionsCount(info, &dimCount);
    int64_t dims[4] = {};
    if (dimCount > 4) dimCount = 4;
    g_api->GetDimensions(info, dims, dimCount);
    size_t elementCount = 1;
    for (size_t i = 0; i < dimCount; ++i) elementCount *= (size_t)std::max<int64_t>(1, dims[i]);
    g_api->ReleaseTensorTypeAndShapeInfo(info);
    if (elementType != ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT) {
        g_api->ReleaseValue(output);
        *err = "model output is not a float tensor";
        return -8;
    }

    float* data = nullptr;
    status = g_api->GetTensorMutableData(output, reinterpret_cast<void**>(&data));
    if (status) {
        *err = g_api->GetErrorMessage(status);
        g_api->ReleaseStatus(status);
        g_api->ReleaseValue(output);
        return -7;
    }

    float probability = 0.0f;
    if (elementCount >= 2) {
        probability = data[1];
    } else if (elementCount == 1) {
        probability = data[0];
    } else {
        g_api->ReleaseValue(output);
        *err = "unexpected model output shape";
        return -8;
    }
    g_api->ReleaseValue(output);

    if (!std::isfinite(probability)) probability = 0.0f;
    *maliciousProbability = std::clamp(probability, 0.0f, 1.0f);
    return 0;
}

}  // namespace

int LoadModelSlot(int slot, const wchar_t* path, std::string* err) {
    std::lock_guard<std::mutex> lock(g_mutex);
    if (slot < 0 || slot >= kModelSlotCount) return -1;
    return LoadIntoSlotLocked(g_slots[slot], path, slot == kModelSlotLegacy, err);
}

void UnloadAllModels() {
    std::lock_guard<std::mutex> lock(g_mutex);
    for (int i = 0; i < kModelSlotCount; ++i) ResetSlotLocked(g_slots[i]);
}

bool ModelLoadedSlot(int slot) {
    std::lock_guard<std::mutex> lock(g_mutex);
    return slot >= 0 && slot < kModelSlotCount && g_slots[slot].loaded;
}

const char* ModelVersionSlot(int slot) {
    std::lock_guard<std::mutex> lock(g_mutex);
    if (slot < 0 || slot >= kModelSlotCount) return "";
    return g_slots[slot].version.c_str();
}

int ScoreBufferSlot(int slot, const float* features, int count, float* maliciousProbability, std::string* err) {
    std::lock_guard<std::mutex> lock(g_mutex);
    if (slot < 0 || slot >= kModelSlotCount) return -1;
    return ScoreSlotLocked(g_slots[slot], features, count, maliciousProbability, err);
}

int ScoreBothSlots(const float* features, int count, float* slot0Probability, float* slot1Probability,
                   std::string* err) {
    std::lock_guard<std::mutex> lock(g_mutex);
    if (!features || !slot0Probability || !slot1Probability || !err) return -1;
    *err = "";
    *slot0Probability = -1.0f;
    *slot1Probability = -1.0f;
    int scored = 0;
    for (int i = 0; i < kModelSlotCount; ++i) {
        if (!g_slots[i].loaded) continue;
        float p = 0.0f;
        std::string slotErr;
        if (ScoreSlotLocked(g_slots[i], features, count, &p, &slotErr) == 0) {
            if (i == 0) *slot0Probability = p;
            else *slot1Probability = p;
            ++scored;
        }
    }
    if (scored == 0) {
        *err = "no model loaded";
        return -2;
    }
    return 0;
}

// ---- legacy single-model API (slot 0 = NDAS 113-dim model) ----

int LoadModel(const wchar_t* path, std::string* err) {
    return LoadModelSlot(kModelSlotLegacy, path, err);
}

void UnloadModel() {
    UnloadAllModels();
}

bool ModelLoaded() {
    return ModelLoadedSlot(kModelSlotLegacy);
}

const char* ModelVersion() {
    return ModelVersionSlot(kModelSlotLegacy);
}

int ScoreBuffer(const float* features, int count, float* maliciousProbability, std::string* err) {
    return ScoreBufferSlot(kModelSlotLegacy, features, count, maliciousProbability, err);
}

}  // namespace aegis_ml
