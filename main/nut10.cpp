#include "nut10.hpp"
#include <cJSON.h>

namespace cashu {

bool parse_nut10_secret(const std::string& s, NUT10Secret& out)
{
    cJSON* root = cJSON_Parse(s.c_str());
    if (!root) return false;

    bool ok = false;
    if (cJSON_IsArray(root) && cJSON_GetArraySize(root) == 2) {
        cJSON* kind = cJSON_GetArrayItem(root, 0);
        cJSON* obj  = cJSON_GetArrayItem(root, 1);
        if (cJSON_IsString(kind) && cJSON_IsObject(obj)) {
            cJSON* nonce = cJSON_GetObjectItemCaseSensitive(obj, "nonce");
            cJSON* data  = cJSON_GetObjectItemCaseSensitive(obj, "data");
            if (cJSON_IsString(nonce) && cJSON_IsString(data)) {
                out.kind  = kind->valuestring;
                out.nonce = nonce->valuestring;
                out.data  = data->valuestring;
                out.tags.clear();
                cJSON* tags = cJSON_GetObjectItemCaseSensitive(obj, "tags");
                if (cJSON_IsArray(tags)) {
                    cJSON* row = nullptr;
                    cJSON_ArrayForEach(row, tags) {
                        if (!cJSON_IsArray(row)) continue;
                        std::vector<std::string> vec;
                        cJSON* v = nullptr;
                        cJSON_ArrayForEach(v, row) {
                            if (cJSON_IsString(v))
                                vec.emplace_back(v->valuestring);
                        }
                        if (!vec.empty())
                            out.tags.push_back(std::move(vec));
                    }
                }
                ok = true;
            }
        }
    }
    cJSON_Delete(root);
    return ok;
}

} // namespace cashu


namespace cashu {

static bool p2pk_lower_hex(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

std::string build_p2pk_secret(const std::string& nonce_hex,
                              const std::string& owner_pubkey_hex)
{
    if (nonce_hex.size() != 64 || owner_pubkey_hex.size() != 66)
        return std::string();
    if (owner_pubkey_hex[0] != '0' ||
        (owner_pubkey_hex[1] != '2' && owner_pubkey_hex[1] != '3'))
        return std::string();
    for (char c : nonce_hex)
        if (!p2pk_lower_hex(c)) return std::string();
    for (char c : owner_pubkey_hex)
        if (!p2pk_lower_hex(c)) return std::string();
    return std::string("[\"P2PK\",{\"nonce\":\"") + nonce_hex +
           "\",\"data\":\"" + owner_pubkey_hex + "\",\"tags\":[]}]";
}

} // namespace cashu
