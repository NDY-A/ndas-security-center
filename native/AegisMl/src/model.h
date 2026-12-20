#pragma once

#include <string>

namespace aegis_ml {

constexpr int kModelSlotLegacy = 0;  // NDAS 113-dim model: reads the trailing legacy features
constexpr int kModelSlotV4 = 1;      // v4.1 2324-dim model: reads the whole feature buffer
constexpr int kModelSlotCount = 2;

int LoadModelSlot(int slot, const wchar_t* path, std::string* err);
void UnloadAllModels();
bool ModelLoadedSlot(int slot);
const char* ModelVersionSlot(int slot);
int ScoreBufferSlot(int slot, const float* features, int count, float* maliciousProbability, std::string* err);
int ScoreBothSlots(const float* features, int count, float* slot0Probability, float* slot1Probability, std::string* err);

// legacy single-model API (slot 0)
int LoadModel(const wchar_t* path, std::string* err);
void UnloadModel();
bool ModelLoaded();
int ScoreBuffer(const float* features, int count, float* maliciousProbability, std::string* err);
const char* ModelVersion();

}  // namespace aegis_ml
