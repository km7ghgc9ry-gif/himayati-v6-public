#ifndef HIMAYATI_WEBHOOK_POLICY_H
#define HIMAYATI_WEBHOOK_POLICY_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    HG_WEBHOOK_CLASS_NONE = 0,
    HG_WEBHOOK_CLASS_DISCORD,
    HG_WEBHOOK_CLASS_SLACK,
    HG_WEBHOOK_CLASS_TELEGRAM_BOT_API
} HGWebhookClass;

/*
 * Recognizes a small set of high-confidence, service-specific webhook routes.
 * This is a metadata-only classifier: it returns an enum and never returns,
 * stores, or logs the token embedded in a webhook URL.
 *
 * Supported signatures:
 * - Discord execute-webhook path on discord.com / discordapp.com.
 * - Slack incoming-webhook path on hooks.slack.com.
 * - Telegram Bot API send* methods on api.telegram.org.
 *
 * This is not a general URL reputation service and does not prove intent.
 */
HGWebhookClass HGWebhookPolicyClassify(const char *host,
                                       const char *method,
                                       const char *path);

const char *HGWebhookClassName(HGWebhookClass webhook_class);

#ifdef __cplusplus
}
#endif

#endif
