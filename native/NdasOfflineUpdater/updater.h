#pragma once

#include <cstdint>
#include <functional>
#include <string>

struct UpdateOptions {
    std::wstring signatureRoot;  // ...\NDAS\signatures（其下为 current）
    bool quiet = false;
    bool testMode = false;       // /target：用管理安装解包到指定根，不注册产品、不动服务
};

struct UpdateResult {
    bool ok = false;
    std::wstring status;
    std::wstring detail;
    std::wstring version;
};

struct UpdateProgressSink {
    std::function<void(int percent, const std::wstring& text)> report;
};

struct UpdateInfo {
    std::string version;
    std::string productCode;
    uint64_t hashes = 0;
    uint64_t domains = 0;
    uint64_t ips = 0;
    uint64_t msiBytes = 0;
};

bool LoadEmbeddedInfo(UpdateInfo& info);
bool GetInstalledSignatureVersion(const std::wstring& signatureRoot, std::string& version);
UpdateResult RunOfflineUpdate(const UpdateOptions& options, const UpdateProgressSink& progress);
std::wstring DefaultSignatureRoot();
