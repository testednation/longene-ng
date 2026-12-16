// SPDX-License-Identifier: GPL-2.0
/* Longene-ng optional kernel shim: IRQ/DMA/timer assistance only.
 * Never loads or executes vendor driver code. See README.md. */
#include <linux/module.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include "longene_uapi.h"

static long longene_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    switch (cmd) {
    case LONGENE_IOC_GET_VERSION: {
        struct longene_version v = { .uapi_version = LONGENE_UAPI_VERSION };
        if (copy_to_user((void __user *)arg, &v, sizeof(v)))
            return -EFAULT;
        return 0;
    }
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
