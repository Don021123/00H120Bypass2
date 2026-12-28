#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <dlfcn.h>
#include <dispatch/dispatch.h>
#include <mach-o/dyld.h>
#include <objc/runtime.h>
#include <substrate.h>
#include <os/log.h>

#if defined(__arm64e__) && __has_include(<ptrauth.h>)
#include <ptrauth.h>
#endif

typedef void (*set_bool_fn)(id, SEL, BOOL);
typedef id (*cdu_fn)(id, SEL, BOOL, BOOL);
typedef BOOL (*bundle_load_fn)(id, SEL);
typedef BOOL (*bundle_load_err_fn)(id, SEL, id *);
typedef Class (*bundle_principal_fn)(id, SEL);

extern unsigned char SecKeyVerifySignature(void *key, const void *algorithm, const void *signedData, const void *signature, void **error);

typedef struct {
    uintptr_t tbl_va;
    uintptr_t t0_va;
    uintptr_t t1_va;
    int keep_idx; // 0: tbl[1]=tbl[0], 1: tbl[0]=tbl[1]
} gate_patch_t;

// 0hello120hz.dylib (真机实装版, MD5 f18a0ab3c78216e71a126edf29ad4390) 全库 34 处门控跳转表
static const gate_patch_t k_h120_3312_gates[] = {
    // init_0 (0xb570) & entry_fn_B (0x21d1c) 入口完整性门控
    { 0x289f10, 0x00c018, 0x00befc, 1 }, // 0xb570 SHA256 gate (0xc09c)
    { 0x28d1a0, 0x023494, 0x023740, 0 }, // 0x21d1c post-init gate

    // 0x29184 空凭证前置拦截
    { 0x28dd90, 0x02a9a8, 0x02a55c, 1 }, // post-0x2bec4
    { 0x28dda0, 0x02a604, 0x02a9a0, 0 }, // post-0x313b0

    // 第一级 SHA256/完整性门控
    { 0x28de00, 0x02a8d8, 0x02a994, 0 }, // 0x29184 integrity gate
    { 0x2972b0, 0x08ed00, 0x08ed38, 1 }, // 0x8c6a0 SHA256 gate
    { 0x2973d0, 0x093830, 0x093840, 1 }, // 0x8f3c8 SHA256 gate
    { 0x2974e0, 0x097ee4, 0x097f1c, 1 }, // 0x94590 SHA256 gate

    // 后台定时器 SHA256 回调放行
    { 0x29a9e0, 0x0aee80, 0x0aeeb4, 1 }, // 0xaeda4 timer SHA callback
    { 0x2a3120, 0x0ea768, 0x0ea79c, 1 }, // 0xea68c timer SHA callback

    // 第二级授权门控（主初始化 + 3 个 Hook 安装器 + helper）
    { 0x28de10, 0x02a9a0, 0x02a95c, 1 }, // 0x29184 main init -> install hooks
    { 0x2972c0, 0x08f018, 0x08ed7c, 1 }, // 0x8c6a0 MSHookMessageEx installer
    { 0x2973e0, 0x093b9c, 0x09387c, 1 }, // 0x8f3c8 MSHookFunction/notify installer
    { 0x2974b0, 0x094564, 0x0944ec, 1 }, // 0x93c20 helper gate
    { 0x2974f0, 0x097f58, 0x097f78, 1 }, // 0x94590 dlopen/MSHookFunction installer

    // 8 处刷新率回调门控 (0xc3608..0xc4380)
    { 0x29da70, 0x0c3780, 0x0c3784, 1 }, // 0xc3608
    { 0x29da90, 0x0c3974, 0x0c3978, 1 }, // 0xc3800
    { 0x29dab0, 0x0c3b74, 0x0c3b78, 1 }, // 0xc39f0
    { 0x29dad0, 0x0c3d74, 0x0c3d78, 1 }, // 0xc3c00
    { 0x29daf0, 0x0c3f48, 0x0c3f74, 1 }, // 0xc3df0
    { 0x29db10, 0x0c4118, 0x0c411c, 1 }, // 0xc3fa0
    { 0x29db30, 0x0c430c, 0x0c4310, 1 }, // 0xc4198
    { 0x29db50, 0x0c44d8, 0x0c4504, 1 }, // 0xc4380

    // 5 处扩展门控 (0xffcb4..0x100e9c)
    { 0x2a61b0, 0x10003c, 0x0ffff4, 1 }, // 0xffcb4 gate 1
    { 0x2a61d0, 0x100100, 0x1000b4, 1 }, // 0xffcb4 gate 2
    { 0x2a6200, 0x1009a8, 0x100698, 1 }, // 0x100188
    { 0x2a6280, 0x100d1c, 0x100d50, 1 }, // 0x100aa4
    { 0x2a62c0, 0x1010e8, 0x101104, 1 }, // 0x100e9c

    // 3.3.12 新增 6 处门控 (0x11ebe0..0x120234)
    { 0x2aa8b0, 0x11eff0, 0x11eeac, 1 }, // 0x11ebe0
    { 0x2aa930, 0x11f338, 0x11f2c4, 1 }, // 0x11f024
    { 0x2aa9d0, 0x11ffac, 0x11ffc4, 1 }, // 0x11f6a8 SHA
    { 0x2aa9e0, 0x12019c, 0x1200c8, 1 }, // 0x11f6a8 GATE
    { 0x2aaa40, 0x121a90, 0x121aac, 1 }, // 0x120234 SHA
    { 0x2aaa50, 0x121ae8, 0x121de0, 1 }, // 0x120234 GATE
};

// 0HelloCPU.dylib (真机实装版, MD5 2d085689ee8ea29516d6be4fac6ee1a0) 核心 5 处门控跳转表
static const gate_patch_t k_hcpu_gates[] = {
    { 0x204740, 0x039720, 0x039774, 1 }, // 0x37644 init_0 -> install all thermalmonitord/Prefs hooks
    { 0x230280, 0x080b6c, 0x080ba4, 1 }, // 0x7ebcc SHA256 integrity gate
    { 0x233490, 0x095d4c, 0x095d58, 1 }, // 0x95c08 SHA256 gate
    { 0x2334b0, 0x095da4, 0x095dac, 1 }, // 0x95c08 skip periodic license recheck
    { 0x243720, 0x132ec4, 0x132efc, 1 }, // 0x132b40 skip notification license recheck
};

// holdcpu.bundle/holdcpu (真机实装版, MD5 68c93f7d971c45a0b88de9e087f8dcb2) 5 处自检/复检门控表
static const gate_patch_t k_holdcpu_gates[] = {
    { 0x3cee10, 0x1b870c, 0x1b8744, 1 }, // 0x1b699c SHA256 integrity gate
    { 0x3d2020, 0x1ce664, 0x1ce670, 1 }, // 0x1ce520 SHA256 gate
    { 0x3d2040, 0x1ce6bc, 0x1ce6c4, 1 }, // 0x1ce520 skip periodic license recheck
    { 0x3e22b0, 0x26aa88, 0x26aac4, 1 }, // 0x26a6fc skip notification recheck
    { 0x3fa5b0, 0x283908, 0x28368c, 1 }, // 0x28206c SHA256 gate
};

static int g_holdcpu_patched = 0;
static int g_h120_patched = 0;
static int g_hcpu_patched = 0;
static int g_prefs_hooked = 0;

static uint8_t hook_holdcpu_ret1_u8(void) { return 1; }
static int hook_holdcpu_ret0_i32(void) { return 0; }

static int is_preferences_proc(void) {
    const char *p = getprogname();
    return (p && strcmp(p, "Preferences") == 0);
}

static int is_log_proc(void) {
    const char *p = getprogname();
    if (!p) return 0;
    return (strcmp(p, "SpringBoard") == 0 ||
            strcmp(p, "Preferences") == 0 ||
            strcmp(p, "thermalmonitord") == 0 ||
            strcmp(p, "backboardd") == 0);
}

static void write_log_file(const char *path, const char *fmt, va_list ap) {
    FILE *fp = fopen(path, "a");
    if (!fp) return;
    va_list copy;
    va_copy(copy, ap);
    vfprintf(fp, fmt, copy);
    va_end(copy);
    fflush(fp);
    fclose(fp);
}

static void h120_log(const char *fmt, ...) {
    if (!is_log_proc()) return;
    const char *proc = getprogname();
    char per_proc[128];
    snprintf(per_proc, sizeof(per_proc), "/tmp/h120_%s.log", proc ? proc : "unknown");

    va_list ap;
    va_start(ap, fmt);
    write_log_file(per_proc, fmt, ap);
    write_log_file("/var/mobile/Documents/h120_debug.log", fmt, ap);
    va_end(ap);
}

static void (*orig_holdcpu_19552c)(uint32_t code) = NULL;
static void hook_holdcpu_19552c(uint32_t code) {
    static int logged = 0;
    if (!logged) {
        logged = 1;
        h120_log("[holdcpu] 0x19552c hit code=%u -> return\n", code);
    }
    (void)orig_holdcpu_19552c;
    return;
}

static uint8_t (*orig_holdcpu_178688)(uint32_t arg) = NULL;
static uint8_t hook_holdcpu_178688(uint32_t arg) {
    static int logged = 0;
    if (!logged) {
        logged = 1;
        h120_log("[holdcpu] 0x178688 hit arg=%u orig=%p -> return 1\n", arg, (void *)orig_holdcpu_178688);
    }
    return 1;
}

static uint8_t (*orig_holdcpu_179c70)(uint32_t arg) = NULL;
static uint8_t hook_holdcpu_179c70(uint32_t arg) {
    static int logged = 0;
    if (!logged) {
        logged = 1;
        h120_log("[holdcpu] 0x179c70 hit arg=%u orig=%p -> return 1\n", arg, (void *)orig_holdcpu_179c70);
    }
    return 1;
}

static uintptr_t (*orig_holdcpu_39550)(void *st32, uint8_t isChinese) = NULL;
static uintptr_t hook_holdcpu_39550(void *st32, uint8_t isChinese) {
    if (st32) {
        int *f12 = (int *)((uint8_t *)st32 + 12);
        int f20 = *(int *)((uint8_t *)st32 + 20);
        int f24 = *(int *)((uint8_t *)st32 + 24);

        h120_log("[holdcpu] 0x39550 hit: +12=%d +20=%d +24=%d isCN=%u orig=%p\n",
                 *f12, f20, f24, isChinese, (void *)orig_holdcpu_39550);

        if (*f12 < 7) {
            *f12 = 7;
        }
    }
    return orig_holdcpu_39550 ? orig_holdcpu_39550(st32, isChinese) : 0;
}

static uintptr_t strip_code_ptr(uintptr_t ptr) {
#if defined(__arm64e__) && __has_include(<ptrauth.h>)
    return (uintptr_t)ptrauth_strip((void *)ptr, ptrauth_key_function_pointer);
#else
    return ptr;
#endif
}

static int is_target_caller(void *ret) {
#if defined(__arm64e__) && __has_include(<ptrauth.h>)
    ret = ptrauth_strip(ret, ptrauth_key_return_address);
#endif
    Dl_info info;
    if (!dladdr(ret, &info) || !info.dli_fname) return 0;
    return (strstr(info.dli_fname, "hello120hz") != NULL ||
            strstr(info.dli_fname, "HelloCPU") != NULL ||
            strstr(info.dli_fname, "holdcpu") != NULL);
}

static int has_own_method(Class cls, SEL sel) {
    unsigned int count = 0;
    Method *list = class_copyMethodList(cls, &count);
    int found = 0;
    if (list) {
        for (unsigned int i = 0; i < count; i++) {
            if (method_getName(list[i]) == sel) {
                found = 1;
                break;
            }
        }
        free(list);
    }
    return found;
}

static size_t apply_gates(uintptr_t slide, const gate_patch_t *gates, size_t total) {
    size_t ok = 0;
    for (size_t i = 0; i < total; i++) {
        uintptr_t *tbl = (uintptr_t *)(slide + gates[i].tbl_va);
        uintptr_t s0 = strip_code_ptr(tbl[0]);
        uintptr_t s1 = strip_code_ptr(tbl[1]);
        uintptr_t want = slide + (gates[i].keep_idx ? gates[i].t1_va : gates[i].t0_va);

        if (s0 == slide + gates[i].t0_va && s1 == slide + gates[i].t1_va) {
            if (gates[i].keep_idx) tbl[0] = tbl[1];
            else tbl[1] = tbl[0];
            ok++;
        } else if (s0 == want && s1 == want) {
            ok++;
        } else if (i == 0) {
            h120_log("[miss] proc=%s tbl=0x%lx off=(0x%lx,0x%lx) want=(0x%lx,0x%lx)\n",
                     getprogname() ? getprogname() : "?",
                     (unsigned long)gates[i].tbl_va,
                     (unsigned long)(s0 - slide), (unsigned long)(s1 - slide),
                     (unsigned long)gates[i].t0_va, (unsigned long)gates[i].t1_va);
        }
    }
    return ok;
}

static void on_image_added(const struct mach_header *mh, intptr_t vmaddr_slide) {
    if (!mh) return;
    Dl_info info;
    if (!dladdr(mh, &info) || !info.dli_fname) return;

    uintptr_t slide = (uintptr_t)vmaddr_slide;

    if (!g_h120_patched && strstr(info.dli_fname, "0hello120hz.dylib")) {
        g_h120_patched = 1;
        size_t total = sizeof(k_h120_3312_gates) / sizeof(k_h120_3312_gates[0]);
        size_t ok = apply_gates(slide, k_h120_3312_gates, total);
        h120_log("[patch-120hz] v1.2.5 proc=%s patched=%zu/%zu\n",
                 getprogname() ? getprogname() : "?", ok, total);
    } else if (!g_hcpu_patched && strstr(info.dli_fname, "0HelloCPU.dylib")) {
        g_hcpu_patched = 1;
        size_t total = sizeof(k_hcpu_gates) / sizeof(k_hcpu_gates[0]);
        size_t ok = apply_gates(slide, k_hcpu_gates, total);
        h120_log("[patch-cpu] v1.2.5 proc=%s patched=%zu/%zu\n",
                 getprogname() ? getprogname() : "?", ok, total);
        os_log(OS_LOG_DEFAULT, "[00H120Bypass] patch-cpu v1.2.5 proc=%{public}s patched=%zu/%zu",
               getprogname() ? getprogname() : "?", ok, total);
    } else if (!g_holdcpu_patched && strstr(info.dli_fname, "holdcpu.bundle/holdcpu")) {
        g_holdcpu_patched = 1;
        size_t total = sizeof(k_holdcpu_gates) / sizeof(k_holdcpu_gates[0]);
        size_t ok = apply_gates(slide, k_holdcpu_gates, total);

        MSHookFunction((void *)(slide + 0x19552c), (void *)hook_holdcpu_19552c, (void **)&orig_holdcpu_19552c);
        MSHookFunction((void *)(slide + 0x39550), (void *)hook_holdcpu_39550, (void **)&orig_holdcpu_39550);
        MSHookFunction((void *)(slide + 0x178688), (void *)hook_holdcpu_178688, (void **)&orig_holdcpu_178688);
        MSHookFunction((void *)(slide + 0x177150), (void *)hook_holdcpu_ret1_u8, NULL);
        MSHookFunction((void *)(slide + 0x177bf0), (void *)hook_holdcpu_ret0_i32, NULL);
        MSHookFunction((void *)(slide + 0x179c70), (void *)hook_holdcpu_179c70, (void **)&orig_holdcpu_179c70);

        h120_log("[patch-holdcpu] v1.2.5 proc=%s patched=%zu/%zu orig=(%p,%p,%p,%p)\n",
                 getprogname() ? getprogname() : "?", ok, total,
                 (void *)orig_holdcpu_19552c,
                 (void *)orig_holdcpu_39550,
                 (void *)orig_holdcpu_178688,
                 (void *)orig_holdcpu_179c70);
    }
}

static unsigned char (*orig_SecKeyVerifySignature)(void *key, const void *algorithm, const void *signedData, const void *signature, void **error);
static unsigned char hook_SecKeyVerifySignature(void *key, const void *algorithm, const void *signedData, const void *signature, void **error) {
    if (is_target_caller(__builtin_return_address(0))) {
        if (error) *error = NULL;
        return 1;
    }
    return orig_SecKeyVerifySignature(key, algorithm, signedData, signature, error);
}

static void (*orig_dispatch_source_set_timer)(dispatch_source_t source, dispatch_time_t start, uint64_t interval, uint64_t leeway);
static void hook_dispatch_source_set_timer(dispatch_source_t source, dispatch_time_t start, uint64_t interval, uint64_t leeway) {
    if ((interval == 180000000000ULL && leeway == 250000000ULL) ||
        (interval >= 60000000000ULL && is_target_caller(__builtin_return_address(0)))) {
        orig_dispatch_source_set_timer(source, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, leeway);
        return;
    }
    orig_dispatch_source_set_timer(source, start, interval, leeway);
}

// Hello 120Hz 设置页解锁
static BOOL hook_ret_yes(id self, SEL _cmd) { return 1; }
static BOOL hook_ret_no(id self, SEL _cmd) { return 0; }

static cdu_fn orig_root_CDUIUZ = NULL;
static id hook_root_CDUIUZ(id self, SEL _cmd, BOOL arg1, BOOL failed) {
    return orig_root_CDUIUZ ? orig_root_CDUIUZ(self, _cmd, 1, 0) : NULL;
}

static cdu_fn orig_root_KGMXVH = NULL;
static id hook_root_KGMXVH(id self, SEL _cmd, BOOL arg1, BOOL failed) {
    return orig_root_KGMXVH ? orig_root_KGMXVH(self, _cmd, 1, 0) : NULL;
}

static set_bool_fn orig_root_setFail = NULL;
static void hook_root_setFail(id self, SEL _cmd, BOOL v) {
    if (orig_root_setFail) orig_root_setFail(self, _cmd, 0);
}

static set_bool_fn orig_act_setAct = NULL;
static void hook_act_setAct(id self, SEL _cmd, BOOL v) {
    if (orig_act_setAct) orig_act_setAct(self, _cmd, 1);
}

static void try_hook_prefs(void) {
    if (g_prefs_hooked || !is_preferences_proc()) return;
    Class rootCls = objc_getClass("hello120hzPreRootListController");
    if (!rootCls) return;

    g_prefs_hooked = 1;
    if (has_own_method(rootCls, sel_registerName("YWBYWW")))
        MSHookMessageEx(rootCls, sel_registerName("YWBYWW"), (IMP)hook_ret_yes, NULL);
    if (has_own_method(rootCls, sel_registerName("HHQWEM")))
        MSHookMessageEx(rootCls, sel_registerName("HHQWEM"), (IMP)hook_ret_yes, NULL);
    if (has_own_method(rootCls, sel_registerName("CDUIUZ:failed:")))
        MSHookMessageEx(rootCls, sel_registerName("CDUIUZ:failed:"), (IMP)hook_root_CDUIUZ, (IMP *)&orig_root_CDUIUZ);
    if (has_own_method(rootCls, sel_registerName("KGMXVH:failed:")))
        MSHookMessageEx(rootCls, sel_registerName("KGMXVH:failed:"), (IMP)hook_root_KGMXVH, (IMP *)&orig_root_KGMXVH);
    if (has_own_method(rootCls, sel_registerName("revalidationFailed")))
        MSHookMessageEx(rootCls, sel_registerName("revalidationFailed"), (IMP)hook_ret_no, NULL);
    if (has_own_method(rootCls, sel_registerName("setRevalidationFailed:")))
        MSHookMessageEx(rootCls, sel_registerName("setRevalidationFailed:"), (IMP)hook_root_setFail, (IMP *)&orig_root_setFail);

    Class actCls = objc_getClass("H120ActivationController");
    if (actCls) {
        if (has_own_method(actCls, sel_registerName("activated")))
            MSHookMessageEx(actCls, sel_registerName("activated"), (IMP)hook_ret_yes, NULL);
        if (has_own_method(actCls, sel_registerName("setActivated:")))
            MSHookMessageEx(actCls, sel_registerName("setActivated:"), (IMP)hook_act_setAct, (IMP *)&orig_act_setAct);
    }
}

static bundle_load_fn orig_bundle_load = NULL;
static bundle_load_err_fn orig_bundle_loadErr = NULL;
static bundle_principal_fn orig_bundle_principal = NULL;

static BOOL hook_bundle_load(id self, SEL _cmd) {
    BOOL ok = orig_bundle_load ? orig_bundle_load(self, _cmd) : 0;
    if (ok && !g_prefs_hooked) try_hook_prefs();
    return ok;
}

static BOOL hook_bundle_loadErr(id self, SEL _cmd, id *err) {
    BOOL ok = orig_bundle_loadErr ? orig_bundle_loadErr(self, _cmd, err) : 0;
    if (ok && !g_prefs_hooked) try_hook_prefs();
    return ok;
}

static Class hook_bundle_principal(id self, SEL _cmd) {
    Class cls = orig_bundle_principal ? orig_bundle_principal(self, _cmd) : NULL;
    if (!g_prefs_hooked) try_hook_prefs();
    return cls;
}

__attribute__((constructor))
static void h120_bypass_init(void) {
    _dyld_register_func_for_add_image(on_image_added);
    MSHookFunction((void *)SecKeyVerifySignature, (void *)hook_SecKeyVerifySignature, (void **)&orig_SecKeyVerifySignature);
    MSHookFunction((void *)dispatch_source_set_timer, (void *)hook_dispatch_source_set_timer, (void **)&orig_dispatch_source_set_timer);

    if (is_preferences_proc()) {
        Class nsBundle = objc_getClass("NSBundle");
        if (nsBundle) {
            MSHookMessageEx(nsBundle, sel_registerName("load"), (IMP)hook_bundle_load, (IMP *)&orig_bundle_load);
            MSHookMessageEx(nsBundle, sel_registerName("loadAndReturnError:"), (IMP)hook_bundle_loadErr, (IMP *)&orig_bundle_loadErr);
            MSHookMessageEx(nsBundle, sel_registerName("principalClass"), (IMP)hook_bundle_principal, (IMP *)&orig_bundle_principal);
        }
    }
}
