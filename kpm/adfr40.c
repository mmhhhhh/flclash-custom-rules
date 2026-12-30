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
KPM_VERSION("0.5.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("ChatGPT");
KPM_DESCRIPTION("ADFR40 floor hook using module-aware kallsyms symbol enumeration");

static void *adfr_target;
static int hook_ready;
static unsigned long last_lookup;
static long last_hook_rc;
static char last_event[32];

static int adfr_find_symbol(void *data, const char *name,
                            struct module *mod, unsigned long addr)
{
    unsigned long *found = (unsigned long *)data;

    if (name && !strcmp(name, "dsi_panel_set_adfr") && addr) {
        *found = addr;
        return 1;
    }
    return 0;
}

static void adfr_before(hook_fargs3_t *fargs, void *udata)
{
    unsigned int packed = (unsigned int)(unsigned long)fargs->arg1;
    unsigned int mode = packed >> 16;
    unsigned int fps = packed & 0xffff;

    if (mode == 2 && fps >= 1 && fps <= 39) {
        fargs->skip_origin = 1;
        pr_info("adfr40: blocked mode=%u fps=%u\n", mode, fps);
    }
}

static unsigned long adfr_resolve_target(void)
{
    unsigned long addr = 0;

    /*
     * kallsyms_lookup_name may not expose non-exported module symbols on
     * every vendor kernel. Enumerating kallsyms includes module symbols.
     */
    if (kallsyms_on_each_symbol)
        kallsyms_on_each_symbol(adfr_find_symbol, &addr);

    if (!addr && kallsyms_lookup_name)
        addr = kallsyms_lookup_name("dsi_panel_set_adfr");

    return addr;
}

static int adfr_try_install(const char *reason)
{
    hook_err_t rc;
    unsigned long addr;

    if (hook_ready && adfr_target)
        return 1;

    addr = adfr_resolve_target();
    last_lookup = addr;
    if (!addr) {
        pr_info("adfr40: dsi_panel_set_adfr not found (%s)\n",
                reason ? reason : "unknown");
        return 0;
    }

    rc = hook_wrap3((void *)addr, adfr_before, 0, 0);
    last_hook_rc = (long)rc;
    if (rc != HOOK_NO_ERR) {
        pr_err("adfr40: hook failed rc=%ld target=%px\n",
               last_hook_rc, (void *)addr);
        return -1;
    }

    adfr_target = (void *)addr;
    hook_ready = 1;
    pr_info("adfr40: hook installed target=%px (%s)\n",
            adfr_target, reason ? reason : "unknown");
    return 1;
}

static long adfr_init(const char *args, const char *event, void *__user reserved)
{
    pr_info("adfr40: v0.5.0 loaded event=%s\n",
            event ? event : "(null)");
    adfr_try_install("init");
    return 0;
}

static long adfr_event(const char *event, const char *args, void *__user reserved)
{
    if (event) {
        strlcpy(last_event, event, sizeof(last_event));
        pr_info("adfr40: event=%s\n", event);
    }
    if (!hook_ready)
        adfr_try_install(event ? event : "event");
    return 0;
}

static long adfr_control0(const char *args, char *__user out_msg, int outlen)
{
    char msg[192];
    int n;

    if (args && !strcmp(args, "retry"))
        adfr_try_install("manual-retry");

    n = snprintf(msg, sizeof(msg),
                 "version=0.5.0\nhook_ready=%d\ntarget=%px\nlast_lookup=%lx\nlast_hook_rc=%ld\nlast_event=%s\n",
                 hook_ready, adfr_target, last_lookup, last_hook_rc,
                 last_event[0] ? last_event : "(none)");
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
    pr_info("adfr40: v0.5.0 unloaded\n");
    return 0;
}

KPM_INIT(adfr_init);
KPM_EVENT(adfr_event);
KPM_CTL0(adfr_control0);
KPM_EXIT(adfr_exit);
