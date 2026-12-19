#include "HimayatiHostPolicy.h"

#include <stddef.h>

static int hg_ascii_equal_ignore_case_n(const char *left,
                                        const char *right,
                                        size_t length) {
    size_t index;

    for (index = 0; index < length; index++) {
        unsigned char a = (unsigned char)left[index];
        unsigned char b = (unsigned char)right[index];

        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + ('a' - 'A'));
        if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + ('a' - 'A'));

        if (a != b) return 0;
    }

    return 1;
}

static size_t hg_bounded_length(const char *value, size_t maximum) {
    size_t length = 0;

    if (value == NULL) return 0;
    while (length <= maximum && value[length] != '\0') length++;
    return length;
}

static int hg_valid_ascii_dns_name(const char *host, size_t length) {
    size_t index;
    size_t label_length = 0;
    unsigned char first_in_label = 0;
    unsigned char last_in_label = 0;

    if (length == 0 || length > 253) return 0;

    for (index = 0; index < length; index++) {
        unsigned char character = (unsigned char)host[index];

        if (character > 0x7f) return 0;

        if (character == '.') {
            if (label_length == 0 || label_length > 63) return 0;
            if (first_in_label == '-' || last_in_label == '-') return 0;
            label_length = 0;
            first_in_label = 0;
            last_in_label = 0;
            continue;
        }

        if (!((character >= 'a' && character <= 'z') ||
              (character >= 'A' && character <= 'Z') ||
              (character >= '0' && character <= '9') ||
              character == '-')) {
            return 0;
        }

        if (label_length == 0) first_in_label = character;
        last_in_label = character;
        label_length++;
        if (label_length > 63) return 0;
    }

    if (label_length == 0 || first_in_label == '-' || last_in_label == '-') {
        return 0;
    }

    return 1;
}

static HGHostClass hg_match_exact(const char *host,
                                  size_t length,
                                  const char *const *entries,
                                  size_t entry_count,
                                  HGHostClass result) {
    size_t index;

    for (index = 0; index < entry_count; index++) {
        size_t entry_length = hg_bounded_length(entries[index], 253);
        if (entry_length == length &&
            hg_ascii_equal_ignore_case_n(host, entries[index], length)) {
            return result;
        }
    }

    return HG_HOST_UNTRUSTED;
}

HGHostClass HGHostClassify(const char *hostname) {
    static const char *const roblox_documented_hosts[] = {
        "www.roblox.com",
        "api.roblox.com",
        "clientsettings.api.roblox.com",
        "versioncompatibility.api.roblox.com",
        "chat.roblox.com",
        "chatsite.roblox.com",
        "assetgame.roblox.com",
        "setup.roblox.com",
        "setup.rbxcdn.com",
        "js.rbxcdn.com",
        "static.rbxcdn.com",
        "captcha.roblox.com"
    };

    static const char *const challenge_vendor_hosts[] = {
        "cdn.arkoselabs.com",
        "roblox-api.arkoselabs.com"
    };

    char normalized[254];
    size_t length;
    size_t index;
    HGHostClass result;

    if (hostname == NULL) return HG_HOST_INVALID;

    length = hg_bounded_length(hostname, 254);
    if (length == 0 || length > 254) return HG_HOST_INVALID;

    /* Copy and lowercase ASCII without allocating memory. */
    for (index = 0; index < length; index++) {
        unsigned char character = (unsigned char)hostname[index];

        if (character > 0x7f) return HG_HOST_INVALID;
        if (character >= 'A' && character <= 'Z') {
            character = (unsigned char)(character + ('a' - 'A'));
        }
        normalized[index] = (char)character;
    }

    /* Accept a single DNS absolute-name trailing dot. */
    if (length > 0 && normalized[length - 1] == '.') {
        length--;
    }

    if (!hg_valid_ascii_dns_name(normalized, length)) return HG_HOST_INVALID;
    normalized[length] = '\0';

    result = hg_match_exact(
        normalized,
        length,
        roblox_documented_hosts,
        sizeof(roblox_documented_hosts) / sizeof(roblox_documented_hosts[0]),
        HG_HOST_ROBLOX_DOCUMENTED_EXACT
    );
    if (result == HG_HOST_ROBLOX_DOCUMENTED_EXACT) return result;

    result = hg_match_exact(
        normalized,
        length,
        challenge_vendor_hosts,
        sizeof(challenge_vendor_hosts) / sizeof(challenge_vendor_hosts[0]),
        HG_HOST_REQUIRED_CHALLENGE_VENDOR_EXACT
    );
    if (result == HG_HOST_REQUIRED_CHALLENGE_VENDOR_EXACT) return result;

    return HG_HOST_UNTRUSTED;
}

const char *HGHostClassName(HGHostClass host_class) {
    switch (host_class) {
        case HG_HOST_INVALID: return "INVALID";
        case HG_HOST_UNTRUSTED: return "UNTRUSTED";
        case HG_HOST_ROBLOX_DOCUMENTED_EXACT: return "ROBLOX_DOCUMENTED_EXACT";
        case HG_HOST_REQUIRED_CHALLENGE_VENDOR_EXACT: return "REQUIRED_CHALLENGE_VENDOR_EXACT";
        default: return "UNKNOWN";
    }
}
