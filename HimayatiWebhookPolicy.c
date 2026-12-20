#include "HimayatiWebhookPolicy.h"

#include <stddef.h>
#include <string.h>

#define HG_WEBHOOK_MAX_HOST_LENGTH 255u
#define HG_WEBHOOK_MAX_PATH_LENGTH 2048u

static size_t hg_webhook_length(const char *value, size_t maximum) {
    size_t length = 0u;
    if (value == NULL) return maximum + 1u;
    while (length <= maximum && value[length] != '\0') length++;
    return length;
}

static unsigned char hg_webhook_lower(unsigned char value) {
    if (value >= 'A' && value <= 'Z') {
        return (unsigned char)(value + ('a' - 'A'));
    }
    return value;
}

static int hg_webhook_host_equal(const char *host, const char *expected) {
    size_t host_length = hg_webhook_length(host, HG_WEBHOOK_MAX_HOST_LENGTH);
    size_t expected_length = hg_webhook_length(expected, HG_WEBHOOK_MAX_HOST_LENGTH);
    size_t index;

    if (host_length == 0u || host_length > HG_WEBHOOK_MAX_HOST_LENGTH ||
        expected_length == 0u || expected_length > HG_WEBHOOK_MAX_HOST_LENGTH) {
        return 0;
    }

    if (host[host_length - 1u] == '.') host_length--;
    if (host_length != expected_length || host_length == 0u) return 0;

    for (index = 0u; index < host_length; index++) {
        if (hg_webhook_lower((unsigned char)host[index]) !=
            (unsigned char)expected[index]) {
            return 0;
        }
    }
    return 1;
}

static int hg_webhook_method_is(const char *method, const char *expected) {
    return method != NULL && strcmp(method, expected) == 0;
}

static int hg_webhook_is_alnum(unsigned char value) {
    return (value >= 'A' && value <= 'Z') ||
           (value >= 'a' && value <= 'z') ||
           (value >= '0' && value <= '9');
}

static int hg_webhook_is_token_char(unsigned char value) {
    return hg_webhook_is_alnum(value) || value == '_' || value == '-' || value == '.';
}

static int hg_webhook_all_digits(const char *value, size_t length) {
    size_t index;
    if (value == NULL || length == 0u) return 0;
    for (index = 0u; index < length; index++) {
        if (value[index] < '0' || value[index] > '9') return 0;
    }
    return 1;
}

/* Reads one non-empty path segment and leaves cursor at '/' or '\0'. */
static int hg_webhook_take_segment(const char **cursor,
                                   const char **segment,
                                   size_t *segment_length) {
    const char *start;
    size_t length = 0u;

    if (cursor == NULL || *cursor == NULL || segment == NULL ||
        segment_length == NULL || **cursor == '\0' || **cursor == '/') {
        return 0;
    }

    start = *cursor;
    while ((*cursor)[length] != '\0' && (*cursor)[length] != '/') {
        length++;
    }
    *segment = start;
    *segment_length = length;
    *cursor += length;
    return length > 0u;
}

static int hg_webhook_valid_snowflake(const char *value, size_t length) {
    return length >= 17u && length <= 20u && hg_webhook_all_digits(value, length);
}

static int hg_webhook_valid_secret(const char *value, size_t length,
                                   size_t minimum_length) {
    size_t index;
    if (value == NULL || length < minimum_length) return 0;
    for (index = 0u; index < length; index++) {
        if (!hg_webhook_is_token_char((unsigned char)value[index])) return 0;
    }
    return 1;
}

static int hg_webhook_is_discord(const char *host,
                                 const char *method,
                                 const char *path) {
    static const char prefix[] = "/api/webhooks/";
    const char *cursor, *id, *token;
    size_t id_length, token_length;

    if (!hg_webhook_method_is(method, "POST") &&
        !hg_webhook_method_is(method, "PATCH")) return 0;
    if (!hg_webhook_host_equal(host, "discord.com") &&
        !hg_webhook_host_equal(host, "discordapp.com")) return 0;
    if (strncmp(path, prefix, sizeof(prefix) - 1u) != 0) return 0;

    cursor = path + sizeof(prefix) - 1u;
    if (!hg_webhook_take_segment(&cursor, &id, &id_length) ||
        !hg_webhook_valid_snowflake(id, id_length) || *cursor != '/') return 0;

    cursor++;
    if (!hg_webhook_take_segment(&cursor, &token, &token_length) ||
        !hg_webhook_valid_secret(token, token_length, 20u)) return 0;

    /* The documented compatibility variants append one fixed suffix. */
    return *cursor == '\0' || strcmp(cursor, "/slack") == 0 ||
           strcmp(cursor, "/github") == 0;
}

static int hg_webhook_valid_slack_id(const char *value, size_t length,
                                    char required_prefix) {
    size_t index;
    if (length < 6u || length > 20u || value[0] != required_prefix) return 0;
    for (index = 1u; index < length; index++) {
        if (!hg_webhook_is_alnum((unsigned char)value[index])) return 0;
    }
    return 1;
}

static int hg_webhook_is_slack(const char *host,
                               const char *method,
                               const char *path) {
    static const char prefix[] = "/services/";
    const char *cursor, *team, *bot, *token;
    size_t team_length, bot_length, token_length;

    if (!hg_webhook_method_is(method, "POST") ||
        !hg_webhook_host_equal(host, "hooks.slack.com") ||
        strncmp(path, prefix, sizeof(prefix) - 1u) != 0) return 0;

    cursor = path + sizeof(prefix) - 1u;
    if (!hg_webhook_take_segment(&cursor, &team, &team_length) ||
        !hg_webhook_valid_slack_id(team, team_length, 'T') || *cursor != '/') return 0;

    cursor++;
    if (!hg_webhook_take_segment(&cursor, &bot, &bot_length) ||
        !hg_webhook_valid_slack_id(bot, bot_length, 'B') || *cursor != '/') return 0;

    cursor++;
    if (!hg_webhook_take_segment(&cursor, &token, &token_length) ||
        !hg_webhook_valid_secret(token, token_length, 20u)) return 0;

    return *cursor == '\0';
}

static int hg_webhook_is_telegram_send_method(const char *method) {
    static const char *const send_methods[] = {
        "sendMessage", "sendPhoto", "sendDocument", "sendVideo",
        "sendAudio", "sendVoice", "sendAnimation", "sendMediaGroup",
        "sendLocation", "sendContact", "sendSticker", "sendPoll",
        "sendVenue", "sendVideoNote"
    };
    size_t index;

    for (index = 0u; index < sizeof(send_methods) / sizeof(send_methods[0]); index++) {
        if (strcmp(method, send_methods[index]) == 0) return 1;
    }
    return 0;
}

static int hg_webhook_valid_telegram_token(const char *value, size_t length) {
    size_t index, colon = length;

    for (index = 0u; index < length; index++) {
        if (value[index] == ':') {
            colon = index;
            break;
        }
    }
    if (colon < 5u || colon > 15u || length - colon - 1u < 20u) return 0;
    if (!hg_webhook_all_digits(value, colon)) return 0;

    for (index = colon + 1u; index < length; index++) {
        unsigned char character = (unsigned char)value[index];
        if (!hg_webhook_is_alnum(character) && character != '_' && character != '-') {
            return 0;
        }
    }
    return 1;
}

static int hg_webhook_is_telegram(const char *host,
                                  const char *method,
                                  const char *path) {
    static const char prefix[] = "/bot";
    const char *cursor, *token, *api_method;
    size_t token_length, method_length, index;
    char method_buffer[32];

    if ((!hg_webhook_method_is(method, "GET") &&
         !hg_webhook_method_is(method, "POST")) ||
        !hg_webhook_host_equal(host, "api.telegram.org") ||
        strncmp(path, prefix, sizeof(prefix) - 1u) != 0) return 0;

    cursor = path + sizeof(prefix) - 1u;
    if (!hg_webhook_take_segment(&cursor, &token, &token_length) ||
        !hg_webhook_valid_telegram_token(token, token_length) || *cursor != '/') return 0;

    cursor++;
    if (!hg_webhook_take_segment(&cursor, &api_method, &method_length) ||
        method_length >= sizeof(method_buffer) || *cursor != '\0') return 0;

    for (index = 0u; index < method_length; index++) {
        method_buffer[index] = api_method[index];
    }
    method_buffer[method_length] = '\0';
    return hg_webhook_is_telegram_send_method(method_buffer);
}

HGWebhookClass HGWebhookPolicyClassify(const char *host,
                                       const char *method,
                                       const char *path) {
    size_t path_length = hg_webhook_length(path, HG_WEBHOOK_MAX_PATH_LENGTH);
    size_t index;

    if (hg_webhook_length(host, HG_WEBHOOK_MAX_HOST_LENGTH) == 0u ||
        hg_webhook_length(host, HG_WEBHOOK_MAX_HOST_LENGTH) > HG_WEBHOOK_MAX_HOST_LENGTH ||
        method == NULL || path_length == 0u ||
        path_length > HG_WEBHOOK_MAX_PATH_LENGTH || path[0] != '/') {
        return HG_WEBHOOK_CLASS_NONE;
    }

    /* The caller must pass the URL path, not a full URL or query string. */
    for (index = 0u; index < path_length; index++) {
        if (path[index] == '?' || path[index] == '#' ||
            (unsigned char)path[index] < 0x21u) {
            return HG_WEBHOOK_CLASS_NONE;
        }
    }

    if (hg_webhook_is_discord(host, method, path)) return HG_WEBHOOK_CLASS_DISCORD;
    if (hg_webhook_is_slack(host, method, path)) return HG_WEBHOOK_CLASS_SLACK;
    if (hg_webhook_is_telegram(host, method, path)) return HG_WEBHOOK_CLASS_TELEGRAM_BOT_API;
    return HG_WEBHOOK_CLASS_NONE;
}

const char *HGWebhookClassName(HGWebhookClass webhook_class) {
    switch (webhook_class) {
        case HG_WEBHOOK_CLASS_NONE: return "none";
        case HG_WEBHOOK_CLASS_DISCORD: return "discord";
        case HG_WEBHOOK_CLASS_SLACK: return "slack";
        case HG_WEBHOOK_CLASS_TELEGRAM_BOT_API: return "telegram-bot-api";
        default: return "unknown";
    }
}
