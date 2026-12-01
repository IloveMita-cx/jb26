// jb26 :: stage5 —— 有 r/w 之后要干的事
//
// 顺序不能乱：
//   1. 给自己提权（改 ucred）——否则后面写文件全是 permission denied
//   2. 打 AMFI / trustcache ——否则你拷进 /var/jb 的 dylib 全部拒绝加载
//   3. 准备 /var/jb + 拉起 launchd job ——这样重启后（重新越狱时）能自动起环境
//
// 这里全部依赖 kread/kwrite，所以本文件在 stage4 完成前只会打印 TODO 并返回 -1。
#include "exploit.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

extern uint64_t kread64(uint64_t addr);
extern void kwrite32(uint64_t addr, uint32_t val);
extern uint64_t kread32(uint64_t addr);

// 从 amfi 的实现里挑一个"信任未签名代码"的开关；名字随版本漂，靠 offsets.json 传
#define CS_PLATFORM_BINARY 0x04000000
#define CS_GET_TASK_ALLOW  0x00000004
#define CS_DEBUGGED        0x10000000

int jb_patch_self(void)
{
    if (g_jb26_state != JB26_RW_READY) {
        jb26_log("patch_self: 还没有 r/w，先过 stage4");
        return -1;
    }

    // 路线：current_task -> bsd_info(proc) -> p_ucred -> cr_uid/cr_ruid/cr_svuid
    // 结构体偏移从 offsets.json 来（off_task_bsd_info 等），不同 26.x 小版本会变。
    jb26_log("patch_self: TODO 用 kernel.py/ipsw 的符号填 offsets.json 再实现");
    return -1;
}

int jb_patch_amfi(void)
{
    if (g_jb26_state != JB26_RW_READY) {
        jb26_log("patch_amfi: 还没有 r/w");
        return -1;
    }
    // 两条常见路径：
    //   a) 改 amfi 的全局开关（找到 amfi_ops 后面那个 bool，通常是 0x1 → 0x0）
    //   b) 往 trustcache 里插自己的 CDHash（更稳，因为不动全局状态）
    // 26.x 上 b) 更稳，但需要先拿到 trustcache 的 append 例程地址。
    jb26_log("patch_amfi: TODO（建议走 trustcache 插 CDHash）");
    return -1;
}

int jb_mount_jbroot(void)
{
    // /var/jb 是 rootless 的约定位置。Data 卷本来可写，问题在于
    // /private/var 顶层需要 root 权限才能 mkdir —— 所以必须先 patch_self 成功。
    const char *jb = "/var/jb";
    struct stat st;
    if (stat(jb, &st) == 0) {
        jb26_log("/var/jb 已存在");
        return 0;
    }
    if (mkdir(jb, 0755) != 0) {
        jb26_log("mkdir %s 失败: %s", jb, strerror(errno));
        return -1;
    }
    jb26_log("/var/jb 已建好，等 jbinit.sh 铺 bootstrap");
    return 0;
}
