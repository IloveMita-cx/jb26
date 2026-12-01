#!/bin/sh
# jb26 :: 越狱后初始化（拿到 root + 写完 /var/jb 之后跑）
#
# 用法（设备上，root）:
#   sh jbinit.sh                 # 用同目录的 bootstrap.tar 铺环境
#   sh jbinit.sh --tar /path/bootstrap.tar
#   sh jbinit.sh --status        # 只看现状
set -u

JB="/var/jb"
TAR=""
MODE="install"

while [ $# -gt 0 ]; do
  case "$1" in
    --tar) TAR="${2:-}"; shift 2 ;;
    --status) MODE="status"; shift ;;
    *) shift ;;
  esac
done

say()  { printf '[jbinit] %s\n' "$*"; }
fail() { printf '[jbinit][fail] %s\n' "$*" >&2; }

status() {
  say "jailbreak root : $([ -d "$JB" ] && echo yes || echo no)"
  say "dpkg           : $([ -x "$JB/usr/bin/dpkg" ] && echo "$("$JB/usr/bin/dpkg" --version | head -n1)" || echo missing)"
  say "包数量         : $([ -x "$JB/usr/bin/dpkg" ] && "$JB/usr/bin/dpkg" -l 2>/dev/null | grep -c '^ii' || echo 0)"
  say "ellekit        : $([ -e "$JB/usr/lib/libellekit.dylib" ] && echo yes || echo no)"
  say "Sileo          : $([ -d "$JB/Applications/Sileo.app" ] && echo yes || echo no)"
  say "sshd 进程      : $(pgrep -x sshd >/dev/null 2>&1 && echo running || echo -)"
}

if [ "$MODE" = "status" ]; then
  status
  exit 0
fi

# --- 0. 前置 --------------------------------------------------------------
if [ "$(id -u)" != "0" ]; then
  fail "要用 root 跑（先让链把 cred 打上去）"
  exit 1
fi
if [ ! -d "$JB" ]; then
  fail "$JB 不存在：先跑 jb26 的 stage5（jb_mount_jbroot）"
  exit 1
fi

# --- 1. 铺 bootstrap ------------------------------------------------------
if [ -x "$JB/usr/bin/dpkg" ]; then
  say "bootstrap 已在位，跳过解包"
else
  if [ -z "$TAR" ]; then
    for cand in ./bootstrap.tar ./bootstrap-*.tar /var/mobile/Documents/bootstrap.tar; do
      [ -f "$cand" ] && TAR="$cand" && break
    done
  fi
  if [ -z "$TAR" ] || [ ! -f "$TAR" ]; then
    fail "找不到 bootstrap.tar。从 Procursus 的 release 下一份，scp 到设备再来"
    fail "  https://github.com/ProcursusTeam/Procursus/releases"
    exit 1
  fi
  say "解包 $TAR → $JB"
  tar -xpf "$TAR" -C "$JB" --strip-components=0 || { fail "解包失败"; exit 1; }
fi

export PATH="$JB/usr/bin:$JB/usr/sbin:$JB/bin:$JB/sbin:$PATH"
export DPKG_ROOT="$JB"
DPKG="$JB/usr/bin/dpkg"
APT="$JB/usr/bin/apt-get"

# --- 2. 包管理器 ----------------------------------------------------------
if [ ! -x "$APT" ]; then
  fail "$JB/usr/bin/apt-get 不在，bootstrap 不完整"
  exit 1
fi

say "apt update"
"$APT" update 2>&1 | tail -n 3 || say "update 有报错，源可能不通（不影响下面继续）"

for pkg in ellekit openssh sileo; do
  if "$DPKG" -s "$pkg" >/dev/null 2>&1; then
    say "$pkg 已装"
  else
    say "装 $pkg"
    "$APT" -y install "$pkg" >/dev/null 2>&1 && say "$pkg ok" || say "$pkg 装失败（源问题，手动开 Sileo 装）"
  fi
done

# --- 3. 启动 sshd / dropbear ---------------------------------------------
for plist in "$JB/Library/LaunchDaemons/com.openssh.sshd.plist" \
             "$JB/Library/LaunchDaemons/com.jb26.dropbear.plist"; do
  [ -f "$plist" ] || continue
  launchctl load -w "$plist" >/dev/null 2>&1 || \
    launchctl bootstrap system "$plist" >/dev/null 2>&1 || true
  say "已加载 $(basename "$plist")"
done

# --- 4. 固化：让 jbinit 自己在每次重新越狱后跑一遍 ------------------------
LAUNCHD="$JB/Library/LaunchDaemons/com.jb26.jbinit.plist"
if [ -f "$(dirname "$0")/com.jb26.jbinit.plist" ]; then
  cp "$(dirname "$0")/com.jb26.jbinit.plist" "$LAUNCHD"
  launchctl load -w "$LAUNCHD" >/dev/null 2>&1 || true
  say "jbinit 自启已装"
fi

# --- 5. 收尾 --------------------------------------------------------------
status
say "完成。root 密码默认 alpine，先改：passwd root"
