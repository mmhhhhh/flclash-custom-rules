#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/kernel.h>
#include <common.h>
#include <kputils.h>
#include <hook.h>
#include <kallsyms.h>

KPM_NAME("adfr40");
KPM_VERSION("0.4.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("ChatGPT");
KPM_DESCRIPTION("Deferred ADFR hook installation; preserve requests at or above 40Hz");

static void *adfr_target;
static int hook_ready;
static unsigned long last_lookup;

static void adfr_before(hook_fargs3_t *fargs, void *udata)
{
    unsigned int packed = (unsigned int)(unsigned long)fargs->arg1;
    unsigned int mode = packed >> 16;
    unsigned int fps = packed & 0xffff;

    if (mode == 2 && fps >= 1 && fps <= 39) {
        fargs->skip_origin = 1;
        pr_info("adfr40: blocked low request mode=%u fps=%u\n", mode, fps);
    }
}

static int adfr_try_install(const char *reason)
{
    unsigned long addr;

    if (hook_ready && adfr_target)
        return 1;
    if (!kallsyms_lookup_name)
        return 0;

    addr = kallsyms_lookup_name("dsi_panel_set_adfr");
    last_lookup = addr;
    if (!addr) {
        pr_info("adfr40: target not ready; retry later (%s)\n",
                reason ? reason : "unknown");
        return 0;
    }

    if (hook_wrap3((void *)addr, adfr_before, 0, 0)) {
        pr_err("adfr40: hook_wrap3 failed at %px\n", (void *)addr);
        return -1;
    }

    adfr_target = (void *)addr;
    hook_ready = 1;
    pr_info("adfr40: hook installed at %px (%s)\n", adfr_target,
            reason ? reason : "unknown");
    return 1;
}

static long adfr_init(const char *args, const char *event, void *__user reserved)
{
    pr_info("adfr40: loaded event=%s; deferred installation enabled\n",
            event ? event : "(null)");
    adfr_try_install("init");
    return 0;
}

static long adfr_event(const char *event, const char *args, void *__user reserved)
{
    if (!hook_ready)
        adfr_try_install(event ? event : "event");
    return 0;
}

static long adfr_control0(const char *args, char *__user out_msg, int outlen)
{
    char msg[160];
    int n;

    if (args && !strcmp(args, "retry"))
        adfr_try_install("manual-retry");

    n = snprintf(msg, sizeof(msg),
                 "version=0.4.0\nhook_ready=%d\ntarget=%px\nlast_lookup=%lx\n",
                 hook_ready, adfr_target, last_lookup);
    if (n < 0 || outlen <= 0)
        return -1;
    if (n >= outlen)
        n = outlen - 1;
    compat_copy_to_user(out_msg, msg, n + 1);
    return hook_ready ? 1 : 0;
}

static long adfr_exit(void *__user reserved)
{
    if (adfr_target && hook_ready)
        hook_unwrap(adfr_target, adfr_before, 0);
    adfr_target = 0;
    hook_ready = 0;
    pr_info("adfr40: unloaded\n");
    return 0;
}

KPM_INIT(adfr_init);
KPM_EVENT(adfr_event);
KPM_CTL0(adfr_control0);
KPM_EXIT(adfr_exit);
