// SPDX-License-Identifier: GPL-2.0
/* Longene-ng optional kernel shim: IRQ/DMA/timer assistance only.
 * Never loads or executes vendor driver code. See README.md. */
#include <linux/module.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/hrtimer.h>
#include <linux/ktime.h>
#include <linux/sched/signal.h>
#include "longene_uapi.h"

static long longene_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    switch (cmd) {
    case LONGENE_IOC_GET_VERSION: {
        struct longene_version v = {
            .uapi_version = LONGENE_UAPI_VERSION,
            .capabilities = 0x4u, /* hrtimer wait ready; IRQ/DMA via VFIO */
        };
        if (copy_to_user((void __user *)arg, &v, sizeof(v)))
            return -EFAULT;
        return 0;
    }
    case LONGENE_IOC_TIMER_WAIT: {
        struct longene_timer_wait tw;
        ktime_t start, end, target;
        if (copy_from_user(&tw, (void __user *)arg, sizeof(tw)))
            return -EFAULT;
        if (tw.period_ns == 0 || tw.period_ns > 10ULL * NSEC_PER_SEC)
            return -EINVAL;
        start = ktime_get();
        target = ktime_add_ns(start, tw.period_ns);
        set_current_state(TASK_INTERRUPTIBLE);
        if (schedule_hrtimeout(&target, HRTIMER_MODE_ABS) == -EINTR)
            return -ERESTARTSYS;
        end = ktime_get();
        tw.elapsed_ns = (u64)ktime_to_ns(ktime_sub(end, start));
        if (copy_to_user((void __user *)arg, &tw, sizeof(tw)))
            return -EFAULT;
        return 0;
    }
    case LONGENE_IOC_IRQ_BIND:
    case LONGENE_IOC_DMA_ALLOC:
        return -EOPNOTSUPP;
    default:
        return -ENOTTY;
    }
}

static const struct file_operations longene_fops = {
    .owner = THIS_MODULE,
    .unlocked_ioctl = longene_ioctl,
};

static struct miscdevice longene_dev = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = "longene",
    .fops = &longene_fops,
    .mode = 0600,
};

static int __init longene_init(void)
{
    return misc_register(&longene_dev);
}

static void __exit longene_exit(void)
{
    misc_deregister(&longene_dev);
}

module_init(longene_init);
module_exit(longene_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Longene-ng IRQ/DMA/timer shim (no vendor code in ring 0)");
MODULE_VERSION("0.0.1");
