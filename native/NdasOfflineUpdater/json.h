#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

struct JsonValue {
    enum class Type { Null, Bool, Number, String, Object, Array };

    Type type = Type::Null;
    bool boolean = false;
    double number = 0.0;
    std::string text;
    std::map<std::string, JsonValue> object;
    std::vector<JsonValue> array;

    const JsonValue* Find(const std::string& key) const {
        if (type != Type::Object) {
            return nullptr;
        }
        auto it = object.find(key);
        return it == object.end() ? nullptr : &it->second;
    }
};

bool ParseJson(const std::string& input, JsonValue& out, std::string& error);
