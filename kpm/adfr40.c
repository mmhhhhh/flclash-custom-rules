#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <common.h>
#include <kputils.h>
#include <hook.h>
#include <kallsyms.h>

KPM_NAME("adfr40");
KPM_VERSION("0.2.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("ChatGPT");
KPM_DESCRIPTION("Clamp ADFR mode-2 requests below 40Hz to 40Hz on Meizu 20 Pro");

static void *adfr_target;

static void adfr_before(hook_fargs3_t *fargs, void *udata)
{
    unsigned int packed = (unsigned int)(unsigned long)fargs->arg1;
    unsigned int mode = packed >> 16;
    unsigned int fps = packed & 0xffff;

    if (mode == 2 && fps >= 1 && fps <= 39) {
        unsigned int changed = (mode << 16) | 40;
        fargs->arg1 = (void *)(unsigned long)changed;
        pr_info("adfr40: mode=%u fps %u -> 40\n", mode, fps);
    }
}

static long adfr_init(const char *args, const char *event, void *__user reserved)
{
    unsigned long addr = 0;

    pr_info("adfr40: init event=%s args=%s\n", event, args ? args : "(null)");

    if (!kallsyms_lookup_name) {
        pr_err("adfr40: kallsyms_lookup_name unavailable\n");
        return -1;
    }

    addr = kallsyms_lookup_name("dsi_panel_set_adfr");
    if (!addr) {
        pr_err("adfr40: cannot resolve dsi_panel_set_adfr; no hook installed\n");
        return -2;
    }

    adfr_target = (void *)addr;
    if (hook_wrap3(adfr_target, adfr_before, 0, 0)) {
        pr_err("adfr40: hook_wrap3 failed at %px\n", adfr_target);
        adfr_target = 0;
        return -3;
    }

    pr_info("adfr40: hook installed at %px\n", adfr_target);
    return 0;
}

static long adfr_exit(void *__user reserved)
{
    if (adfr_target) {
        hook_unwrap(adfr_target, adfr_before, 0);
        adfr_target = 0;
    }
    pr_info("adfr40: unloaded\n");
    return 0;
}

KPM_INIT(adfr_init);
KPM_EXIT(adfr_exit);
